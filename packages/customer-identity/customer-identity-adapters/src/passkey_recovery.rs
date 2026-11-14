//! Code-plus-existing-email recovery; no email-only, session or administrator bypass.
use crate::{
    challenge_store::{PgChallengeStore, challenge_context},
    identity_store::audit,
    passkey_signup::{browser_context, flow_context},
};
use customer_identity_application::passkey::{
    CustomerPasskeyError as Error, CustomerPasskeyRecovery, PasskeyEnrollmentGrant,
    RequestPasskeyRecovery, VerifyPasskeyRecovery,
};
use customer_identity_domain::challenge::ChallengePurpose;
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

/// Request-local replacement capability with operator-owned custody and limiting.
pub struct PgPasskeyRecovery<'a, E> {
    /// Customer-owned proof custody and transactional security gate.
    pub challenges: &'a PgChallengeStore<E>,
    /// Trusted network source.
    pub source: &'a AttemptSource,
    /// Current pinned RP generation.
    pub configuration_revision: u64,
}
/// Bounded current-kit code projection; no raw saved code is stored.
#[derive(sqlx::FromRow)]
struct Code {
    /// Scoped record selector.
    id: Uuid,
    /// Current recovery generation.
    kit_id: Uuid,
    /// Purpose-bound keyed verifier only.
    code_verifier: Vec<u8>,
    /// Permanent spend state.
    consumed: bool,
    /// Temporary reservation deadline before email confirmation.
    reserved_until_seconds: Option<i64>,
}
/// Pending recovery with both stored proof bindings and current product state.
#[derive(sqlx::FromRow)]
struct Recovery {
    /// Pending browser transaction.
    id: Uuid,
    /// Exact owning account.
    user_id: Uuid,
    /// Reserved offline proof selector.
    source_code_id: Uuid,
    /// Email verifier only.
    token_verifier: Vec<u8>,
    /// Initiating browser verifier only.
    browser_verifier: Vec<u8>,
    /// Bound subject generation.
    security_revision: i64,
    /// Bound product policy generation.
    policy_revision: i64,
    /// Bound RP generation.
    configuration_revision: i64,
    /// Earliest allowed completion time.
    issued_at_seconds: i64,
    /// Exclusive transaction/proof expiry.
    expires_at_seconds: i64,
    /// Current subject generation.
    current_security: i64,
    /// Current product policy generation.
    current_policy: i64,
}
impl<E: SecretEnvelope> PgPasskeyRecovery<'_, E> {
    /// Applies shared limits before lookup or MAC validation.
    async fn limit(&self, directory: IdentityDirectoryId, identifier: &str) -> Result<(), Error> {
        self.challenges
            .identities
            .consume(
                IdentityScope::Application {
                    directory_id: directory,
                },
                &LoginIdentifier::new(identifier.into()).map_err(|_| Error::Invalid)?,
                self.source,
            )
            .await
            .map_err(|error| match error {
                AttemptError::Denied => Error::RateLimited,
                AttemptError::Unavailable => Error::Unavailable,
            })
    }
}
impl<E: SecretEnvelope> CustomerPasskeyRecovery for PgPasskeyRecovery<'_, E> {
    /// A valid saved code reserves a transaction and queues an independent email proof.
    async fn request(&self, input: RequestPasskeyRecovery) -> Result<(), Error> {
        let identifier =
            customer_identity_domain::customer::normalize_identifier(&input.identifier)
                .map_err(|_| Error::Invalid)?;
        self.limit(input.directory, &identifier).await?;
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let owner:Option<(Uuid,i64,i64)>=sqlx::query_as("SELECT u.id,u.security_revision,d.revision FROM customer_user_identifiers i JOIN customer_users u ON (u.identity_directory_id,u.id)=(i.identity_directory_id,i.user_id) JOIN identity_directories d ON d.id=u.identity_directory_id CROSS JOIN customer_passkey_rp r WHERE i.identity_directory_id=$1 AND i.normalized_identifier=$2 AND i.verified AND u.status='active' AND d.status='active' AND d.passkeys_allowed AND r.singleton AND r.revision=$3 AND EXISTS(SELECT 1 FROM customer_passkeys p WHERE (p.identity_directory_id,p.user_id)=(u.identity_directory_id,u.id) AND p.status='active')").bind(input.directory.as_uuid()).bind(&identifier).bind(self.configuration_revision as i64).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let Some((user, security, policy)) = owner else {
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(());
        };
        let codes:Vec<Code>=sqlx::query_as("SELECT c.id,c.kit_id,c.code_verifier,c.consumed,c.reserved_until_seconds FROM customer_passkey_recovery_codes c JOIN customer_passkey_recovery_kits k ON (k.identity_directory_id,k.id,k.user_id)=(c.identity_directory_id,c.kit_id,c.user_id) WHERE c.identity_directory_id=$1 AND c.user_id=$2 AND k.status='active' ORDER BY c.id LIMIT 8").bind(input.directory.as_uuid()).bind(user).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut selected = None;
        for code in codes {
            let verifier = TokenVerifier::from_bytes(
                code.code_verifier
                    .try_into()
                    .map_err(|_| Error::Unavailable)?,
            );
            let matches = self.challenges.protector.verify(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: input.directory,
                    },
                    subject: IdentityId::from_uuid(code.kit_id),
                    purpose: TokenPurpose::PasskeyRecoveryCode,
                },
                &input.code,
                &verifier,
            );
            if matches
                && !code.consumed
                && code.reserved_until_seconds.is_none_or(|until| until <= now)
            {
                selected = Some(code.id);
            }
        }
        let Some(code) = selected else {
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(());
        };
        let flow = Uuid::new_v4();
        let unused = self
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let flow_verifier = self
            .challenges
            .protector
            .derive(flow_context(input.directory, flow), &unused);
        let browser = self
            .challenges
            .protector
            .derive(browser_context(input.directory), &input.browser);
        let receipt = self
            .challenges
            .enqueue(
                &mut tx,
                input.directory,
                IdentityId::from_uuid(user),
                ChallengePurpose::PasskeyRecovery,
                security,
                identifier,
            )
            .await?;
        sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,email_challenge_id,source_code_id,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'recovery',$4,$5,$6,$7,$8,$9,'email_pending',$10,$11,$12,$13)").bind(input.directory.as_uuid()).bind(flow).bind(user).bind(Uuid::new_v4()).bind(flow_verifier.expose_bytes().as_slice()).bind(browser.expose_bytes().as_slice()).bind(security).bind(policy).bind(self.configuration_revision as i64).bind(receipt.id.as_uuid()).bind(code).bind(now).bind(now+1800).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_passkey_recovery_codes SET reserved_flow_id=$3,reserved_until_seconds=$4 WHERE identity_directory_id=$1 AND id=$2 AND NOT consumed").bind(input.directory.as_uuid()).bind(code).bind(flow).bind(now+1800).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            IdentityScope::Application {
                directory_id: input.directory,
            },
            user,
            "passkey.recovery_requested",
            flow,
            security,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
    /// Only a current reserved code and confirmed existing-email proof can create a grant.
    async fn verify(&self, input: VerifyPasskeyRecovery) -> Result<PasskeyEnrollmentGrant, Error> {
        let (selector, raw) = input
            .token
            .expose_secret()
            .split_once('.')
            .ok_or(Error::Unauthenticated)?;
        let selector = Uuid::parse_str(selector).map_err(|_| Error::Unauthenticated)?;
        self.limit(input.directory, &selector.to_string()).await?;
        let secret = SessionToken::new(raw.into()).map_err(|_| Error::Unauthenticated)?;
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let recovery:Recovery=sqlx::query_as("SELECT f.id,f.user_id,f.source_code_id,c.token_verifier,f.browser_verifier,f.security_revision,f.policy_revision,f.configuration_revision,f.issued_at_seconds,LEAST(f.expires_at_seconds,c.expires_at_seconds) AS expires_at_seconds,u.security_revision AS current_security,d.revision AS current_policy FROM customer_passkey_flows f JOIN customer_user_challenges c ON (c.identity_directory_id,c.id,c.user_id)=(f.identity_directory_id,f.email_challenge_id,f.user_id) JOIN customer_users u ON (u.identity_directory_id,u.id)=(f.identity_directory_id,f.user_id) JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=f.identity_directory_id JOIN customer_passkey_recovery_codes code ON (code.identity_directory_id,code.id,code.user_id)=(f.identity_directory_id,f.source_code_id,f.user_id) JOIN customer_passkey_recovery_kits k ON (k.identity_directory_id,k.id,k.user_id)=(code.identity_directory_id,code.kit_id,code.user_id) CROSS JOIN customer_passkey_rp r WHERE f.identity_directory_id=$1 AND c.id=$2 AND c.purpose='passkey_recovery' AND NOT c.consumed AND c.security_revision=u.security_revision AND f.purpose='recovery' AND f.phase='email_pending' AND u.status='active' AND i.verified AND d.status='active' AND d.passkeys_allowed AND NOT code.consumed AND code.reserved_flow_id=f.id AND code.reserved_until_seconds>$3 AND k.status='active' AND r.singleton AND r.revision=f.configuration_revision").bind(input.directory.as_uuid()).bind(selector).bind(now).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Unauthenticated)?;
        if now < recovery.issued_at_seconds
            || now >= recovery.expires_at_seconds
            || recovery.security_revision != recovery.current_security
            || recovery.policy_revision != recovery.current_policy
            || recovery.configuration_revision as u64 != self.configuration_revision
        {
            return Err(Error::Unauthenticated);
        }
        let browser = TokenVerifier::from_bytes(
            recovery
                .browser_verifier
                .try_into()
                .map_err(|_| Error::Unavailable)?,
        );
        let email = TokenVerifier::from_bytes(
            recovery
                .token_verifier
                .try_into()
                .map_err(|_| Error::Unavailable)?,
        );
        if !self.challenges.protector.verify(
            browser_context(input.directory),
            &input.browser,
            &browser,
        ) || !self.challenges.protector.verify(
            challenge_context(
                input.directory,
                IdentityId::from_uuid(recovery.user_id),
                ChallengePurpose::PasskeyRecovery,
                IdentityId::from_uuid(selector),
            )
            .token,
            &secret,
            &email,
        ) {
            return Err(Error::Unauthenticated);
        }
        let spent=sqlx::query("UPDATE customer_passkey_recovery_codes SET consumed=true,reserved_flow_id=NULL,reserved_until_seconds=NULL WHERE identity_directory_id=$1 AND id=$2 AND reserved_flow_id=$3 AND NOT consumed").bind(input.directory.as_uuid()).bind(recovery.source_code_id).bind(recovery.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if spent.rows_affected() != 1 {
            return Err(Error::Unauthenticated);
        }
        sqlx::query("UPDATE customer_user_challenges SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(input.directory.as_uuid()).bind(selector).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_passkey_flows SET phase='completed' WHERE identity_directory_id=$1 AND id=$2").bind(input.directory.as_uuid()).bind(recovery.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_delivery_outbox SET encrypted_payload=NULL,status='expired',lease_id=NULL,lease_expires_at_seconds=NULL,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2 AND status IN ('pending','leased')").bind(input.directory.as_uuid()).bind(selector).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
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
        sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,source_code_id,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'recovery',$4,$5,$6,$7,$8,$9,'authorized',$10,$11,$12)").bind(input.directory.as_uuid()).bind(flow).bind(recovery.user_id).bind(Uuid::new_v4()).bind(verifier.expose_bytes().as_slice()).bind(browser.expose_bytes().as_slice()).bind(recovery.current_security).bind(recovery.current_policy).bind(self.configuration_revision as i64).bind(recovery.source_code_id).bind(now).bind(now+600).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            IdentityScope::Application {
                directory_id: input.directory,
            },
            recovery.user_id,
            "passkey.recovery_verified",
            flow,
            recovery.current_security,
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
