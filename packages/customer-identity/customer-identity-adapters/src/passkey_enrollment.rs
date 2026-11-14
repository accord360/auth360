//! Existing-owner first enrollment with fresh password proof and final rechecks.
use crate::{
    challenge_store::PgChallengeStore,
    identity_store::audit,
    passkey_signup::{browser_context, flow_context},
};
use customer_identity_application::passkey::{
    CustomerPasskeyError as Error, CustomerPasskeyPasswordEnrollment, PasskeyEnrollmentGrant,
};
use identity_core_application::{
    authentication::input::{AttemptSource, LoginIdentifier, Password, PasswordHash},
    ports::{
        authentication::{AttemptError, AttemptLimiter, PasswordVerifier},
        envelope::SecretEnvelope,
        opaque_token::OpaqueTokenProtector,
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityScope};
use uuid::Uuid;

/// Request-local own-account enrollment. The submitted password never enters storage.
pub struct PgPasskeyPasswordEnrollment<'a, E, P> {
    /// Product custody and current security gate.
    pub challenges: &'a PgChallengeStore<E>,
    /// Configured bounded password verifier.
    pub passwords: &'a P,
    /// Directory selected by trusted routing.
    pub directory: IdentityDirectoryId,
    /// Current own-account session, not a caller-supplied identity selector.
    pub session: &'a SessionToken,
    /// Native BFF browser proof.
    pub browser: &'a SessionToken,
    /// Trusted source bucket.
    pub source: &'a AttemptSource,
    /// Current pinned operator configuration generation.
    pub configuration_revision: u64,
}

impl<E: SecretEnvelope, P: PasswordVerifier + Sync> CustomerPasskeyPasswordEnrollment
    for PgPasskeyPasswordEnrollment<'_, E, P>
{
    /// Expensive password work occurs outside the serialized mutation gate.
    async fn authorize(&self, password: Password) -> Result<PasskeyEnrollmentGrant, Error> {
        let scope = IdentityScope::Application {
            directory_id: self.directory,
        };
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = self
            .challenges
            .identities
            .actor(&mut tx, scope, self.session, false)
            .await?;
        let credential: Option<(String, i64)> = sqlx::query_as("SELECT password_hash,revision FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2").bind(self.directory.as_uuid()).bind(actor.owner).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        self.challenges
            .identities
            .consume(
                scope,
                &LoginIdentifier::new(actor.owner.to_string()).map_err(|_| Error::Invalid)?,
                self.source,
            )
            .await
            .map_err(|e| match e {
                AttemptError::Denied => Error::RateLimited,
                AttemptError::Unavailable => Error::Unavailable,
            })?;
        let Some((encoded, revision)) = credential else {
            self.passwords
                .verify_dummy(&password)
                .await
                .map_err(|_| Error::Unavailable)?;
            return Err(Error::Unauthenticated);
        };
        let hash = PasswordHash::new(encoded).map_err(|_| Error::Unavailable)?;
        if !self
            .passwords
            .verify(&password, &hash)
            .await
            .map_err(|_| Error::Unavailable)?
        {
            return Err(Error::Unauthenticated);
        }
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let current = self
            .challenges
            .identities
            .actor(&mut tx, scope, self.session, false)
            .await?;
        if current.id != actor.id
            || current.owner != actor.owner
            || current.current_revision != actor.current_revision
        {
            return Err(Error::Conflict);
        }
        let eligible: Option<i64> = sqlx::query_scalar("SELECT d.revision FROM identity_directories d JOIN customer_users u ON u.identity_directory_id=d.id JOIN customer_user_credentials c ON (c.identity_directory_id,c.user_id)=(u.identity_directory_id,u.id) CROSS JOIN customer_passkey_rp r WHERE d.id=$1 AND u.id=$2 AND d.status='active' AND d.passkeys_allowed AND d.passwords_allowed AND NOT d.passkey_required AND NOT u.passkey_reauthentication_required AND c.revision=$3 AND c.password_hash=$4 AND r.singleton AND r.revision=$5 AND NOT EXISTS(SELECT 1 FROM customer_passkeys p WHERE (p.identity_directory_id,p.user_id)=(u.identity_directory_id,u.id) AND p.status='active')").bind(self.directory.as_uuid()).bind(actor.owner).bind(revision).bind(hash.expose_secret()).bind(self.configuration_revision as i64).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let policy = eligible.ok_or(Error::Conflict)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let outstanding:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkey_flows WHERE identity_directory_id=$1 AND user_id=$2 AND phase NOT IN ('completed','expired') AND expires_at_seconds>$3").bind(self.directory.as_uuid()).bind(actor.owner).bind(now).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if outstanding >= 5 {
            return Err(Error::RateLimited);
        }
        sqlx::query("INSERT INTO customer_passkey_users(identity_directory_id,user_id,user_handle) VALUES($1,$2,$3) ON CONFLICT(identity_directory_id,user_id) DO NOTHING").bind(self.directory.as_uuid()).bind(actor.owner).bind(Uuid::new_v4()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let id = Uuid::new_v4();
        let secret = self
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let verifier = self
            .challenges
            .protector
            .derive(flow_context(self.directory, id), &secret);
        let browser = self
            .challenges
            .protector
            .derive(browser_context(self.directory), self.browser);
        sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,source_session_id,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'enrollment',$4,$5,$6,$7,$8,$9,'authorized',$10,$11,$12)").bind(self.directory.as_uuid()).bind(id).bind(actor.owner).bind(Uuid::new_v4()).bind(verifier.expose_bytes().as_slice()).bind(browser.expose_bytes().as_slice()).bind(actor.current_revision).bind(policy).bind(self.configuration_revision as i64).bind(actor.id).bind(now).bind(now+600).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            scope,
            actor.owner,
            "passkey.enrollment_authorized",
            id,
            actor.current_revision,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(PasskeyEnrollmentGrant {
            token: SessionToken::new(format!("{id}.{}", secret.expose_secret()))
                .map_err(|_| Error::Unavailable)?,
            expires_at_seconds: now + 600,
        })
    }
}

/// Action-bound upstream proof for an existing external-only owner.
pub struct PgPasskeyExternalEnrollment<'a, E> {
    /// Independent challenge custody and product security gate.
    pub challenges: &'a PgChallengeStore<E>,
    /// Configured upstream custody/network adapter.
    pub federation: &'a crate::provider_store::PgFederationStore,
    /// Trusted route boundary.
    pub directory: IdentityDirectoryId,
    /// Current owner session.
    pub session: &'a SessionToken,
    /// BFF-owned browser proof.
    pub browser: &'a SessionToken,
    /// Trusted source for bounded attempts.
    pub source: &'a AttemptSource,
    /// Pinned current RP generation.
    pub configuration_revision: u64,
}
impl<E: SecretEnvelope> customer_identity_application::passkey::CustomerPasskeyExternalEnrollment
    for PgPasskeyExternalEnrollment<'_, E>
{
    /// Creates a pending action and forces fresh upstream authentication, with no JIT linking.
    async fn start(
        &self,
        provider: identity_core_domain::identity::IdentityId,
    ) -> Result<customer_identity_application::passkey::ExternalPasskeyEnrollment, Error> {
        use crate::federation_store::PasskeyReauthentication;
        let scope = IdentityScope::Application {
            directory_id: self.directory,
        };
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = self
            .challenges
            .identities
            .actor(&mut tx, scope, self.session, false)
            .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        self.challenges
            .identities
            .consume(
                scope,
                &LoginIdentifier::new(actor.owner.to_string()).map_err(|_| Error::Invalid)?,
                self.source,
            )
            .await
            .map_err(|e| match e {
                AttemptError::Denied => Error::RateLimited,
                AttemptError::Unavailable => Error::Unavailable,
            })?;
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let current = self
            .challenges
            .identities
            .actor(&mut tx, scope, self.session, false)
            .await?;
        if current.id != actor.id || current.current_revision != actor.current_revision {
            return Err(Error::Conflict);
        }
        let policy:Option<i64>=sqlx::query_scalar("SELECT d.revision FROM identity_directories d JOIN customer_users u ON u.identity_directory_id=d.id JOIN customer_external_links l ON (l.identity_directory_id,l.user_id)=(u.identity_directory_id,u.id) JOIN customer_identity_providers p ON (p.identity_directory_id,p.id)=(l.identity_directory_id,l.provider_id) CROSS JOIN customer_passkey_rp r WHERE d.id=$1 AND u.id=$2 AND l.provider_id=$3 AND l.active AND p.enabled AND NOT p.retired AND l.issuer=p.issuer AND d.status='active' AND d.passkeys_allowed AND NOT d.passkey_required AND NOT u.passkey_reauthentication_required AND r.singleton AND r.revision=$4 AND NOT EXISTS(SELECT 1 FROM customer_passkeys k WHERE (k.identity_directory_id,k.user_id)=(u.identity_directory_id,u.id) AND k.status='active')").bind(self.directory.as_uuid()).bind(actor.owner).bind(provider.as_uuid()).bind(self.configuration_revision as i64).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let policy = policy.ok_or(Error::Conflict)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkey_flows WHERE identity_directory_id=$1 AND user_id=$2 AND phase NOT IN ('completed','expired') AND expires_at_seconds>$3").bind(self.directory.as_uuid()).bind(actor.owner).bind(now).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 5 {
            return Err(Error::RateLimited);
        }
        sqlx::query("INSERT INTO customer_passkey_users(identity_directory_id,user_id,user_handle) VALUES($1,$2,$3) ON CONFLICT(identity_directory_id,user_id) DO NOTHING").bind(self.directory.as_uuid()).bind(actor.owner).bind(Uuid::new_v4()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let flow = Uuid::new_v4();
        let secret = self
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let verifier = self
            .challenges
            .protector
            .derive(flow_context(self.directory, flow), &secret);
        let browser = self
            .challenges
            .protector
            .derive(browser_context(self.directory), self.browser);
        sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,source_session_id,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'enrollment',$4,$5,$6,$7,$8,$9,'reauth_pending',$10,$11,$12)").bind(self.directory.as_uuid()).bind(flow).bind(actor.owner).bind(Uuid::new_v4()).bind(verifier.expose_bytes().as_slice()).bind(browser.expose_bytes().as_slice()).bind(actor.current_revision).bind(policy).bind(self.configuration_revision as i64).bind(actor.id).bind(now).bind(now+600).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            scope,
            actor.owner,
            "passkey.external_enrollment_started",
            flow,
            actor.current_revision,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let redirect = self
            .federation
            .start_external_mode(
                self.directory,
                provider,
                None,
                true,
                Some(PasskeyReauthentication {
                    owner: actor.owner,
                    flow,
                    started: now,
                }),
            )
            .await?;
        Ok(
            customer_identity_application::passkey::ExternalPasskeyEnrollment {
                grant: PasskeyEnrollmentGrant {
                    token: SessionToken::new(format!("{flow}.{}", secret.expose_secret()))
                        .map_err(|_| Error::Unavailable)?,
                    expires_at_seconds: now + 600,
                },
                redirect,
            },
        )
    }
}
