//! Password-free pending signup and email-bound restricted enrollment transactions.
use crate::{
    challenge_store::{PgChallengeStore, challenge_context},
    identity_store::audit,
};
use customer_identity_application::passkey::{
    CustomerPasskeyError as Error, CustomerPasskeySignup, PasskeyEnrollmentGrant,
    PasskeySignupProof, RequestPasskeySignup, VerifyPasskeySignup,
};
use customer_identity_domain::{
    challenge::ChallengePurpose,
    customer::{normalize_identifier, validate_display_name},
};
use identity_core_application::{
    authentication::input::{AttemptSource, LoginIdentifier},
    ports::{
        authentication::{AttemptError, AttemptLimiter},
        envelope::SecretEnvelope,
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use uuid::Uuid;

/// Current signup proof and product eligibility; no Debug or serialization.
#[derive(sqlx::FromRow)]
struct SignupEmailRow {
    /// Exact directory-local recipient.
    user_id: Uuid,
    /// Stored verifier, never a bearer.
    token_verifier: Vec<u8>,
    /// Security generation bound to the email proof.
    challenge_security_revision: i64,
    /// Exclusive proof expiry.
    expires_at_seconds: i64,
    /// Single-use lifecycle state.
    consumed: bool,
    /// Pending is required; existing active users use owner enrollment.
    user_status: String,
    /// Current subject security generation.
    security_revision: i64,
    /// Current directory policy generation.
    policy_revision: i64,
    /// Current local passkey availability.
    passkeys_allowed: bool,
    /// Current public admission rule.
    signup_policy: String,
}

/// Request-local adapter; scope/source/configuration originate in trusted routing.
pub struct PgPasskeySignup<'a, E> {
    /// Existing independent challenge custody and security transaction gate.
    pub challenges: &'a PgChallengeStore<E>,
    /// Trusted attempt source, never supplied as an arbitrary forwarded-header value.
    pub source: &'a AttemptSource,
    /// Operator RP generation selected at startup and rechecked in each transaction.
    pub configuration_revision: u64,
}

/// Purpose-separated restricted flow verifier context, not normal session authority.
pub(crate) fn flow_context(directory: IdentityDirectoryId, flow: Uuid) -> TokenContext {
    TokenContext {
        scope: IdentityScope::Application {
            directory_id: directory,
        },
        subject: IdentityId::from_uuid(flow),
        purpose: TokenPurpose::PasskeyFlow,
    }
}
/// Browser MAC has its own purpose and directory namespace, independent of user IDs.
pub(crate) fn browser_context(directory: IdentityDirectoryId) -> TokenContext {
    TokenContext {
        scope: IdentityScope::Application {
            directory_id: directory,
        },
        subject: IdentityId::from_uuid(*directory.as_uuid()),
        purpose: TokenPurpose::PasskeyBrowser,
    }
}

impl<E: SecretEnvelope> PgPasskeySignup<'_, E> {
    /// Limits before profile lookup, email proof verification or cryptographic work.
    async fn limit(&self, directory: IdentityDirectoryId, identifier: &str) -> Result<(), Error> {
        let login = LoginIdentifier::new(identifier.into()).map_err(|_| Error::Invalid)?;
        self.challenges
            .identities
            .consume(
                IdentityScope::Application {
                    directory_id: directory,
                },
                &login,
                self.source,
            )
            .await
            .map_err(|error| match error {
                AttemptError::Denied => Error::RateLimited,
                AttemptError::Unavailable => Error::Unavailable,
            })
    }
}

impl<E: SecretEnvelope> CustomerPasskeySignup for PgPasskeySignup<'_, E> {
    /// Reserves only a credential-free pending identity; no password is manufactured.
    async fn request(&self, input: RequestPasskeySignup) -> Result<(), Error> {
        let identifier = normalize_identifier(&input.identifier).map_err(|_| Error::Invalid)?;
        validate_display_name(&input.display_name).map_err(|_| Error::Invalid)?;
        self.limit(input.directory, &identifier).await?;
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let allowed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_directories d CROSS JOIN customer_passkey_rp r WHERE d.id=$1 AND d.status='active' AND d.signup_policy='open' AND d.passkeys_allowed AND r.singleton AND r.revision=$2)").bind(input.directory.as_uuid()).bind(self.configuration_revision as i64).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let existing:Option<(Uuid,String,i64,bool)>=sqlx::query_as("SELECT u.id,u.status,u.security_revision,EXISTS(SELECT 1 FROM customer_passkey_users p WHERE (p.identity_directory_id,p.user_id)=(u.identity_directory_id,u.id)) FROM customer_user_identifiers i JOIN customer_users u ON (u.identity_directory_id,u.id)=(i.identity_directory_id,i.user_id) WHERE i.identity_directory_id=$1 AND i.normalized_identifier=$2").bind(input.directory.as_uuid()).bind(&identifier).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if !allowed {
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(());
        }
        let (user, security) = match existing {
            Some((id, status, security, true)) if status == "pending" => {
                (IdentityId::from_uuid(id), security)
            }
            Some(_) => {
                tx.commit().await.map_err(|_| Error::Unavailable)?;
                return Ok(());
            }
            None => {
                let user = IdentityId::from_uuid(Uuid::new_v4());
                sqlx::query("INSERT INTO customer_users(identity_directory_id,id,display_name,status) VALUES($1,$2,$3,'pending')").bind(input.directory.as_uuid()).bind(user.as_uuid()).bind(&input.display_name).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                sqlx::query("INSERT INTO customer_user_identifiers(identity_directory_id,user_id,normalized_identifier) VALUES($1,$2,$3)").bind(input.directory.as_uuid()).bind(user.as_uuid()).bind(&identifier).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                sqlx::query("INSERT INTO customer_passkey_users(identity_directory_id,user_id,user_handle) VALUES($1,$2,$3)").bind(input.directory.as_uuid()).bind(user.as_uuid()).bind(Uuid::new_v4()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                (user, 1)
            }
        };
        // Resend expires older unverified markers without changing the profile or
        // invalidating a verified enrollment grant before a new email is proved.
        sqlx::query("UPDATE customer_passkey_flows SET phase='expired' WHERE identity_directory_id=$1 AND user_id=$2 AND purpose='signup' AND phase='email_pending'").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let receipt = self
            .challenges
            .enqueue(
                &mut tx,
                input.directory,
                user,
                ChallengePurpose::PasskeySignup,
                security,
                identifier,
            )
            .await?;
        let browser = self
            .challenges
            .protector
            .derive(browser_context(input.directory), &input.browser);
        // The email itself is still required. This marker only binds its eventual
        // consumption to the initiating browser and current product/configuration.
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let policy: i64 =
            sqlx::query_scalar("SELECT revision FROM identity_directories WHERE id=$1")
                .bind(input.directory.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let flow = Uuid::new_v4();
        let unused = self
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let verifier = self
            .challenges
            .protector
            .derive(flow_context(input.directory, flow), &unused);
        sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,email_challenge_id,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'signup',$4,$5,$6,$7,$8,$9,'email_pending',$10,$11,$12)").bind(input.directory.as_uuid()).bind(flow).bind(user.as_uuid()).bind(Uuid::new_v4()).bind(verifier.expose_bytes().as_slice()).bind(browser.expose_bytes().as_slice()).bind(security).bind(policy).bind(self.configuration_revision as i64).bind(receipt.id.as_uuid()).bind(now).bind(now+1800).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            IdentityScope::Application {
                directory_id: input.directory,
            },
            *user.as_uuid(),
            "passkey.signup_requested",
            *user.as_uuid(),
            security,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }

    /// Confirms intended mail proof and grants only browser-bound registration.
    async fn verify(&self, input: VerifyPasskeySignup) -> Result<PasskeyEnrollmentGrant, Error> {
        let (selector, raw) = input
            .token
            .expose_secret()
            .split_once('.')
            .ok_or(Error::Unauthenticated)?;
        let id = Uuid::parse_str(selector).map_err(|_| Error::Unauthenticated)?;
        self.limit(input.directory, &id.to_string()).await?;
        let secret = SessionToken::new(raw.into()).map_err(|_| Error::Unauthenticated)?;
        let purpose = match input.kind {
            PasskeySignupProof::Signup => ChallengePurpose::PasskeySignup,
            PasskeySignupProof::Invitation => ChallengePurpose::Invitation,
        };
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row:Option<SignupEmailRow>=sqlx::query_as("SELECT c.user_id,c.token_verifier,c.security_revision AS challenge_security_revision,c.expires_at_seconds,c.consumed,u.status AS user_status,u.security_revision,d.revision AS policy_revision,d.passkeys_allowed,d.signup_policy FROM customer_user_challenges c JOIN customer_users u ON (u.identity_directory_id,u.id)=(c.identity_directory_id,c.user_id) JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.id=$2 AND c.purpose=$3 AND d.status='active'").bind(input.directory.as_uuid()).bind(id).bind(purpose.as_str()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let SignupEmailRow {
            user_id: user,
            token_verifier: verifier,
            challenge_security_revision: issued_security,
            expires_at_seconds: expires,
            consumed,
            user_status: status,
            security_revision: security,
            policy_revision: policy,
            passkeys_allowed: allowed,
            signup_policy: signup,
        } = row.ok_or(Error::Unauthenticated)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let current_rp: Option<i64> =
            sqlx::query_scalar("SELECT revision FROM customer_passkey_rp WHERE singleton")
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        if consumed
            || expires <= now
            || status != "pending"
            || security != issued_security
            || !allowed
            || current_rp != Some(self.configuration_revision as i64)
            || (input.kind == PasskeySignupProof::Signup && signup != "open")
        {
            return Err(Error::Unauthenticated);
        }
        let user = IdentityId::from_uuid(user);
        let verifier =
            TokenVerifier::from_bytes(verifier.try_into().map_err(|_| Error::Unavailable)?);
        if !self.challenges.protector.verify(
            challenge_context(input.directory, user, purpose, IdentityId::from_uuid(id)).token,
            &secret,
            &verifier,
        ) {
            return Err(Error::Unauthenticated);
        }
        let browser = self
            .challenges
            .protector
            .derive(browser_context(input.directory), &input.browser);
        if input.kind == PasskeySignupProof::Signup {
            let bound:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_passkey_flows WHERE identity_directory_id=$1 AND user_id=$2 AND email_challenge_id=$3 AND browser_verifier=$4 AND phase='email_pending' AND security_revision=$5 AND policy_revision=$6 AND configuration_revision=$7 AND expires_at_seconds>$8)").bind(input.directory.as_uuid()).bind(user.as_uuid()).bind(id).bind(browser.expose_bytes().as_slice()).bind(security).bind(policy).bind(self.configuration_revision as i64).bind(now).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !bound {
                return Err(Error::Unauthenticated);
            }
        }
        sqlx::query("INSERT INTO customer_passkey_users(identity_directory_id,user_id,user_handle) VALUES($1,$2,$3) ON CONFLICT(identity_directory_id,user_id) DO NOTHING").bind(input.directory.as_uuid()).bind(user.as_uuid()).bind(Uuid::new_v4()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_user_identifiers SET verified=true WHERE identity_directory_id=$1 AND user_id=$2").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_users SET security_revision=security_revision+1,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_user_challenges SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND NOT consumed").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_delivery_outbox SET encrypted_payload=NULL,status='expired',lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND status IN ('pending','leased')").bind(input.directory.as_uuid()).bind(user.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let flow = Uuid::new_v4();
        let token = self
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let verifier = self
            .challenges
            .protector
            .derive(flow_context(input.directory, flow), &token);
        sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'signup',$4,$5,$6,$7,$8,$9,'authorized',$10,$11)").bind(input.directory.as_uuid()).bind(flow).bind(user.as_uuid()).bind(Uuid::new_v4()).bind(verifier.expose_bytes().as_slice()).bind(browser.expose_bytes().as_slice()).bind(security+1).bind(policy).bind(self.configuration_revision as i64).bind(now).bind(now+600).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            IdentityScope::Application {
                directory_id: input.directory,
            },
            *user.as_uuid(),
            "passkey.signup_verified",
            flow,
            security + 1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(PasskeyEnrollmentGrant {
            token: SessionToken::new(format!("{flow}.{}", token.expose_secret()))
                .map_err(|_| Error::Unavailable)?,
            expires_at_seconds: now + 600,
        })
    }
}
