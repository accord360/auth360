//! Restricted registration through shared ceremony orchestration and atomic storage.
use crate::{
    challenge_store::PgChallengeStore,
    identity_store::audit,
    passkey_signup::{browser_context, flow_context},
};
use customer_identity_application::passkey::{
    CustomerPasskeyRegistration, PasskeyEnrollmentGrant, PasskeyRegistrationOptions, StagedPasskey,
};
use customer_identity_domain::passkey::{MAX_PASSKEYS, PasskeyName, RECOVERY_CODES};
use identity_core_adapters::{clock::SystemClock, passkey::WebauthnPasskeys};
use identity_core_application::{
    authentication::input::{AttemptSource, LoginIdentifier},
    passkey::{
        self, BeginSnapshot, CeremonySnapshot, CompletePasskey, CredentialResponse,
        PasskeyAttempts, PasskeyError as Error, PasskeyStore, ServerData, VerifiedCredential,
    },
    ports::{
        authentication::{AttemptError, AttemptLimiter},
        envelope::SecretEnvelope,
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::{
    identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope},
    passkey::{Ceremony, CeremonyBinding, CeremonyPurpose},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Customer product namespace; no workforce/admin identity is accepted here.
const CUSTOMER_PRODUCT: Uuid = Uuid::from_u128(0x617574683336302d637573746f6d6572);

/// Request-local restricted authority, kept entirely on the API/BFF side.
pub struct PgPasskeyRegistration<'a, E> {
    /// Independent deployment challenge custody and security transaction gate.
    pub challenges: &'a PgChallengeStore<E>,
    /// Trusted directory selected by routing.
    pub directory: IdentityDirectoryId,
    /// Restricted flow bearer, never a normal session.
    pub grant: &'a SessionToken,
    /// Initiating browser proof, never controller JSON.
    pub browser: &'a SessionToken,
    /// Trusted network source for replica-wide limiting.
    pub source: &'a AttemptSource,
    /// Maintained verifier selected by validated runtime configuration.
    pub verifier: &'a WebauthnPasskeys,
    /// Persisted installation identity, not a request field.
    pub deployment: Uuid,
    /// Current pinned RP/origin configuration generation.
    pub configuration_revision: u64,
}

/// Scoped flow and current owner/policy projection; deliberately no Debug.
#[derive(sqlx::FromRow)]
struct Flow {
    /// Flow record selector.
    id: Uuid,
    /// Scoped owner.
    user_id: Uuid,
    /// Permitted registration purpose.
    purpose: String,
    /// Preallocated public credential record.
    target_id: Uuid,
    /// Flow bearer verifier.
    token_verifier: Vec<u8>,
    /// Browser proof verifier.
    browser_verifier: Vec<u8>,
    /// Accepted subject generation.
    security_revision: i64,
    /// Accepted product policy generation.
    policy_revision: i64,
    /// Accepted RP generation.
    configuration_revision: i64,
    /// One-way product transition state.
    phase: String,
    /// Staged credential if registration succeeded.
    staged_passkey_id: Option<Uuid>,
    /// Staged recovery generation if registration succeeded.
    recovery_kit_id: Option<Uuid>,
    /// Spent source proof required for a recovery replacement, never a session.
    source_code_id: Option<Uuid>,
    /// Original current actor session for owner-initiated enrollment.
    source_session_id: Option<Uuid>,
    /// Existing freshly verified key for backup enrollment.
    source_passkey_id: Option<Uuid>,
    /// Accepted proving-key security generation.
    source_passkey_revision: Option<i64>,
    /// Chosen safe label.
    credential_name: Option<String>,
    /// Inclusive issuance boundary.
    issued_at_seconds: i64,
    /// Exclusive authority expiry.
    expires_at_seconds: i64,
    /// Current product status.
    user_status: String,
    /// Current subject generation.
    current_security: i64,
    /// Current policy generation.
    current_policy: i64,
    /// Current directory lifecycle.
    directory_status: String,
    /// Current feature availability.
    passkeys_allowed: bool,
    /// Current identifier verification.
    verified: bool,
    /// Non-PII authenticator owner handle.
    user_handle: Uuid,
    /// Authenticator display identifier only.
    normalized_identifier: String,
    /// Authenticator display profile only.
    display_name: String,
}

/// Server-owned ceremony projection; raw state is never logged or serialized publicly.
#[derive(sqlx::FromRow)]
struct CeremonyRow {
    /// Public selector.
    id: Uuid,
    /// Scoped pending or active owner.
    user_id: Uuid,
    /// Registration workflow purpose.
    purpose: String,
    /// Owning restricted flow selector.
    target_id: Uuid,
    /// Initiating browser verifier.
    browser_verifier: Vec<u8>,
    /// Accepted subject generation.
    security_revision: i64,
    /// Accepted policy generation.
    policy_revision: i64,
    /// Accepted RP generation.
    configuration_revision: i64,
    /// Opaque verifier state; None means consumed.
    server_state: Option<Vec<u8>>,
    /// Terminal completion flag.
    consumed: bool,
    /// Inclusive issuance.
    issued_at_seconds: i64,
    /// Exclusive expiry.
    expires_at_seconds: i64,
}

impl<E: SecretEnvelope> PgPasskeyRegistration<'_, E> {
    /// Always uses current database time inside the security transaction.
    async fn now(tx: &mut Transaction<'_, Postgres>) -> Result<i64, Error> {
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| Error::Unavailable)
    }
    /// Resolves a bearer only through its directory/purpose/subject-bound verifier.
    async fn flow(&self, tx: &mut Transaction<'_, Postgres>, phase: &str) -> Result<Flow, Error> {
        let (selector, raw) = self
            .grant
            .expose_secret()
            .split_once('.')
            .ok_or(Error::Invalid)?;
        let selector = Uuid::parse_str(selector).map_err(|_| Error::Invalid)?;
        let secret = SessionToken::new(raw.into()).map_err(|_| Error::Invalid)?;
        let flow:Flow=sqlx::query_as("SELECT f.id,f.user_id,f.purpose,f.target_id,f.token_verifier,f.browser_verifier,f.security_revision,f.policy_revision,f.configuration_revision,f.phase,f.staged_passkey_id,f.recovery_kit_id,f.source_code_id,f.source_session_id,f.source_passkey_id,f.source_passkey_revision,f.credential_name,f.issued_at_seconds,f.expires_at_seconds,u.status AS user_status,u.security_revision AS current_security,d.revision AS current_policy,d.status AS directory_status,d.passkeys_allowed,i.verified,p.user_handle,i.normalized_identifier,u.display_name FROM customer_passkey_flows f JOIN customer_users u ON (u.identity_directory_id,u.id)=(f.identity_directory_id,f.user_id) JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN customer_passkey_users p ON (p.identity_directory_id,p.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=f.identity_directory_id WHERE f.identity_directory_id=$1 AND f.id=$2").bind(self.directory.as_uuid()).bind(selector).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Invalid)?;
        let now = Self::now(tx).await?;
        let configuration: Option<i64> =
            sqlx::query_scalar("SELECT revision FROM customer_passkey_rp WHERE singleton")
                .fetch_optional(&mut **tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let verifier = TokenVerifier::from_bytes(
            flow.token_verifier
                .as_slice()
                .try_into()
                .map_err(|_| Error::Unavailable)?,
        );
        let browser = TokenVerifier::from_bytes(
            flow.browser_verifier
                .as_slice()
                .try_into()
                .map_err(|_| Error::Unavailable)?,
        );
        if !self.challenges.protector.verify(
            flow_context(self.directory, flow.id),
            &secret,
            &verifier,
        ) || !self.challenges.protector.verify(
            browser_context(self.directory),
            self.browser,
            &browser,
        ) || flow.phase != phase
            || now < flow.issued_at_seconds
            || now >= flow.expires_at_seconds
            || flow.security_revision != flow.current_security
            || flow.policy_revision != flow.current_policy
            || flow.configuration_revision as u64 != self.configuration_revision
            || configuration != Some(flow.configuration_revision)
            || flow.directory_status != "active"
            || !flow.passkeys_allowed
            || !flow.verified
            || (flow.purpose == "signup" && flow.user_status != "pending")
            || (flow.purpose != "signup" && flow.user_status != "active")
        {
            return Err(Error::Invalid);
        }
        if flow.purpose == "enrollment" {
            let session = flow.source_session_id.ok_or(Error::Invalid)?;
            let valid: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_user_sessions WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND NOT revoked AND security_revision=$4 AND issued_at_seconds<=$5 AND expires_at_seconds>$5)").bind(self.directory.as_uuid()).bind(session).bind(flow.user_id).bind(flow.security_revision).bind(now).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
            if !valid {
                return Err(Error::StateChanged);
            }
            crate::session_evidence::validate(tx, self.directory, session)
                .await
                .map_err(|_| Error::StateChanged)?;
        }
        if let Some(source) = flow.source_passkey_id {
            let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_passkeys WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND revision=$4 AND status='active')").bind(self.directory.as_uuid()).bind(source).bind(flow.user_id).bind(flow.source_passkey_revision).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
            if flow.purpose != "enrollment" || !valid {
                return Err(Error::StateChanged);
            }
        }
        Ok(flow)
    }
    /// Converts only explicitly supported registration purposes.
    fn purpose(value: &str) -> Result<CeremonyPurpose, Error> {
        match value {
            "signup" => Ok(CeremonyPurpose::Signup),
            "enrollment" => Ok(CeremonyPurpose::Enrollment),
            "recovery" => Ok(CeremonyPurpose::Recovery),
            _ => Err(Error::Invalid),
        }
    }
    /// Stable context from trusted product storage, not response claims.
    fn binding(&self, flow: &Flow) -> Result<CeremonyBinding, Error> {
        Ok(CeremonyBinding {
            deployment: self.deployment,
            product: CUSTOMER_PRODUCT,
            owner: IdentityRef::new(
                IdentityId::from_uuid(flow.user_id),
                IdentityScope::Application {
                    directory_id: self.directory,
                },
            ),
            purpose: Self::purpose(&flow.purpose)?,
            browser_verifier: flow
                .browser_verifier
                .as_slice()
                .try_into()
                .map_err(|_| Error::Unavailable)?,
            target: flow.id,
            security_revision: flow.security_revision as u64,
            policy_revision: flow.policy_revision as u64,
            configuration_revision: flow.configuration_revision as u64,
        })
    }
    /// Reads only the selected directory's bounded server-side challenge state.
    async fn ceremony(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<CeremonyRow, Error> {
        sqlx::query_as("SELECT id,user_id,purpose,target_id,browser_verifier,security_revision,policy_revision,configuration_revision,server_state,consumed,issued_at_seconds,expires_at_seconds FROM customer_passkey_ceremonies WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(id).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Invalid)
    }
    /// Reconstructs immutable context, rejecting inconsistent stored formats.
    fn metadata(&self, row: &CeremonyRow) -> Result<Ceremony, Error> {
        Ok(Ceremony {
            id: row.id,
            binding: CeremonyBinding {
                deployment: self.deployment,
                product: CUSTOMER_PRODUCT,
                owner: IdentityRef::new(
                    IdentityId::from_uuid(row.user_id),
                    IdentityScope::Application {
                        directory_id: self.directory,
                    },
                ),
                purpose: Self::purpose(&row.purpose)?,
                browser_verifier: row
                    .browser_verifier
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Unavailable)?,
                target: row.target_id,
                security_revision: row.security_revision as u64,
                policy_revision: row.policy_revision as u64,
                configuration_revision: row.configuration_revision as u64,
            },
            created_at: jiff::Timestamp::from_second(row.issued_at_seconds)
                .map_err(|_| Error::Unavailable)?,
            expires_at: jiff::Timestamp::from_second(row.expires_at_seconds)
                .map_err(|_| Error::Unavailable)?,
        })
    }
}

impl<E: SecretEnvelope> PasskeyAttempts for PgPasskeyRegistration<'_, E> {
    /// Shares existing replica-wide global/scope/source/identity attempt buckets.
    async fn consume(&self, binding: CeremonyBinding) -> Result<(), Error> {
        let login = LoginIdentifier::new(format!(
            "passkey:{:?}:{}",
            binding.purpose,
            binding.owner.id().as_uuid()
        ))
        .map_err(|_| Error::Invalid)?;
        self.challenges
            .identities
            .consume(
                IdentityScope::Application {
                    directory_id: self.directory,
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

impl<E: SecretEnvelope> PasskeyStore for PgPasskeyRegistration<'_, E> {
    type Output = StagedPasskey;
    /// Rechecks flow, current eligibility and limits before public options escape.
    async fn begin(&self, snapshot: &BeginSnapshot, state: &ServerData) -> Result<(), Error> {
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let flow = self.flow(&mut tx, "authorized").await?;
        let now = Self::now(&mut tx).await?;
        if self.binding(&flow)? != snapshot.ceremony.binding
            || !snapshot.ceremony.permits(
                self.binding(&flow)?,
                jiff::Timestamp::from_second(now).map_err(|_| Error::Unavailable)?,
            )
            || snapshot.user_handle != *flow.user_handle.as_bytes()
            || flow.credential_name.is_none()
        {
            return Err(Error::StateChanged);
        }
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkey_ceremonies WHERE identity_directory_id=$1 AND user_id=$2 AND purpose=$3 AND NOT consumed AND expires_at_seconds>$4").bind(self.directory.as_uuid()).bind(flow.user_id).bind(&flow.purpose).bind(now).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 5 {
            return Err(Error::RateLimited);
        }
        sqlx::query("INSERT INTO customer_passkey_ceremonies(identity_directory_id,id,user_id,purpose,target_id,browser_verifier,security_revision,policy_revision,configuration_revision,credential_revisions,server_state,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'{}',$10,$11,$12)").bind(self.directory.as_uuid()).bind(snapshot.ceremony.id).bind(flow.user_id).bind(&flow.purpose).bind(flow.id).bind(&flow.browser_verifier).bind(flow.security_revision).bind(flow.policy_revision).bind(flow.configuration_revision).bind(state.expose()).bind(snapshot.ceremony.created_at.as_second()).bind(snapshot.ceremony.expires_at.as_second()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
    /// Only registration snapshots may pass this product capability.
    async fn load(
        &self,
        id: &[u8; 16],
        binding: CeremonyBinding,
        credential_id: &[u8],
    ) -> Result<CeremonySnapshot, Error> {
        if !credential_id.is_empty() {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let flow = self.flow(&mut tx, "authorized").await?;
        let row = self.ceremony(&mut tx, Uuid::from_bytes(*id)).await?;
        let ceremony = self.metadata(&row)?;
        if row.consumed || ceremony.binding != binding || binding != self.binding(&flow)? {
            return Err(Error::Invalid);
        }
        let state = ServerData::new(row.server_state.ok_or(Error::Invalid)?)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(CeremonySnapshot {
            ceremony,
            state,
            credential: None,
            user_handle: *flow.user_handle.as_bytes(),
            credential_revision: 0,
        })
    }
    /// Invalid terminal proofs consume only their correctly bound own ceremony.
    async fn reject(
        &self,
        snapshot: &CeremonySnapshot,
        binding: CeremonyBinding,
    ) -> Result<(), Error> {
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let flow = self.flow(&mut tx, "authorized").await?;
        let row = self.ceremony(&mut tx, snapshot.ceremony.id).await?;
        if row.consumed
            || self.metadata(&row)?.binding != binding
            || binding != self.binding(&flow)?
        {
            return Err(Error::StateChanged);
        }
        sqlx::query("UPDATE customer_passkey_ceremonies SET consumed=true,server_state=NULL WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(row.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            binding.owner.scope(),
            flow.user_id,
            "passkey.registration_failed",
            row.id,
            flow.security_revision,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
    /// Cryptography has completed outside the transaction; commit repeats every
    /// authority/ownership/time check and stages the credential and code verifiers.
    async fn commit(
        &self,
        snapshot: &CeremonySnapshot,
        binding: CeremonyBinding,
        verified: &VerifiedCredential,
    ) -> Result<StagedPasskey, Error> {
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let flow = self.flow(&mut tx, "authorized").await?;
        let row = self.ceremony(&mut tx, snapshot.ceremony.id).await?;
        let now = Self::now(&mut tx).await?;
        let current = self.metadata(&row)?;
        if row.consumed
            || current != snapshot.ceremony
            || binding != self.binding(&flow)?
            || !current.permits(
                binding,
                jiff::Timestamp::from_second(now).map_err(|_| Error::Unavailable)?,
            )
        {
            return Err(Error::StateChanged);
        }
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active'").bind(self.directory.as_uuid()).bind(flow.user_id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= MAX_PASSKEYS as i64 {
            return Err(Error::StateChanged);
        }
        // Backup enrollment is activated through its dedicated existing-passkey
        // proof path; this capability stages a first or recovery credential only.
        if count > 0 && flow.purpose != "recovery" && flow.source_passkey_id.is_none() {
            return Err(Error::StateChanged);
        }
        let name = PasskeyName::new(flow.credential_name.clone().ok_or(Error::Invalid)?)
            .ok_or(Error::Invalid)?;
        let counter = verified.counter.ok_or(Error::Invalid)?;
        let eligible = verified.backup_eligible.ok_or(Error::Invalid)?;
        let backed = verified.backup_state.ok_or(Error::Invalid)?;
        sqlx::query("INSERT INTO customer_passkeys(identity_directory_id,id,user_id,credential_id,public_credential,name,status,counter,backup_eligible,backup_state) VALUES($1,$2,$3,$4,$5,$6,'staged',$7,$8,$9)").bind(self.directory.as_uuid()).bind(flow.target_id).bind(flow.user_id).bind(&verified.credential_id).bind(verified.credential.expose()).bind(name.as_str()).bind(counter as i64).bind(eligible).bind(backed).execute(&mut *tx).await.map_err(|error|if error.as_database_error().and_then(|e|e.code()).is_some_and(|code|code=="23505") {Error::StateChanged}else{Error::Unavailable})?;
        let mut codes = Vec::with_capacity(RECOVERY_CODES);
        let kit = if flow.source_passkey_id.is_some() {
            None
        } else {
            let kit = Uuid::new_v4();
            sqlx::query("INSERT INTO customer_passkey_recovery_kits(identity_directory_id,id,user_id,status) VALUES($1,$2,$3,'staged')").bind(self.directory.as_uuid()).bind(kit).bind(flow.user_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            let context = TokenContext {
                scope: binding.owner.scope(),
                subject: IdentityId::from_uuid(kit),
                purpose: TokenPurpose::PasskeyRecoveryCode,
            };
            for _ in 0..RECOVERY_CODES {
                let code = self
                    .challenges
                    .protector
                    .generate()
                    .map_err(|_| Error::Unavailable)?;
                let verifier = self.challenges.protector.derive(context, &code);
                sqlx::query("INSERT INTO customer_passkey_recovery_codes(identity_directory_id,id,user_id,kit_id,code_verifier) VALUES($1,$2,$3,$4,$5)").bind(self.directory.as_uuid()).bind(Uuid::new_v4()).bind(flow.user_id).bind(kit).bind(verifier.expose_bytes().as_slice()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                codes.push(code);
            }
            Some(kit)
        };
        let token = self
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let verifier = self
            .challenges
            .protector
            .derive(flow_context(self.directory, flow.id), &token);
        sqlx::query("UPDATE customer_passkey_flows SET phase='credential_staged',staged_passkey_id=$3,recovery_kit_id=$4,token_verifier=$5 WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(flow.id).bind(flow.target_id).bind(kit).bind(verifier.expose_bytes().as_slice()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_passkey_ceremonies SET consumed=true,server_state=NULL WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(row.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            binding.owner.scope(),
            flow.user_id,
            "passkey.registration_staged",
            flow.target_id,
            1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(StagedPasskey {
            grant: PasskeyEnrollmentGrant {
                token: SessionToken::new(format!("{}.{}", flow.id, token.expose_secret()))
                    .map_err(|_| Error::Unavailable)?,
                expires_at_seconds: flow.expires_at_seconds,
            },
            recovery_codes: codes,
        })
    }
}

impl<E: SecretEnvelope> CustomerPasskeyRegistration for PgPasskeyRegistration<'_, E> {
    /// Names the credential within its existing restricted grant, then uses shared begin.
    async fn begin(&self, name: PasskeyName) -> Result<PasskeyRegistrationOptions, Error> {
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let flow = self.flow(&mut tx, "authorized").await?;
        sqlx::query("UPDATE customer_passkey_flows SET credential_name=$3 WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(flow.id).bind(name.as_str()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let now = Self::now(&mut tx).await?;
        let expires = (now + 300).min(flow.expires_at_seconds);
        let id = Uuid::new_v4();
        let credentials:Vec<Vec<u8>>=sqlx::query_scalar("SELECT public_credential FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active' ORDER BY id LIMIT 20").bind(self.directory.as_uuid()).bind(flow.user_id).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let snapshot = BeginSnapshot {
            ceremony: Ceremony {
                id,
                binding: self.binding(&flow)?,
                created_at: jiff::Timestamp::from_second(now).map_err(|_| Error::Unavailable)?,
                expires_at: jiff::Timestamp::from_second(expires)
                    .map_err(|_| Error::Unavailable)?,
            },
            user_handle: *flow.user_handle.as_bytes(),
            account_name: flow.normalized_identifier,
            display_name: flow.display_name,
            credentials: credentials
                .into_iter()
                .map(ServerData::new)
                .collect::<Result<Vec<_>, _>>()?,
        };
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let public_options =
            passkey::begin(self.verifier, self, self, &SystemClock, snapshot).await?;
        Ok(PasskeyRegistrationOptions {
            ceremony_id: *id.as_bytes(),
            public_options,
        })
    }
    /// Completion remains restricted, with no session issuance or account activation.
    async fn complete(
        &self,
        ceremony: [u8; 16],
        response: CredentialResponse,
    ) -> Result<StagedPasskey, Error> {
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let flow = self.flow(&mut tx, "authorized").await?;
        let binding = self.binding(&flow)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        passkey::complete(
            self.verifier,
            self,
            self,
            &SystemClock,
            CompletePasskey {
                id: &ceremony,
                binding,
                credential_id: &[],
                response,
            },
        )
        .await
    }
    /// Confirms the saved kit before the account/first credential becomes usable.
    async fn confirm(&self, saved: bool) -> Result<(), Error> {
        if !saved {
            return Err(Error::Invalid);
        }
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let flow = self.flow(&mut tx, "credential_staged").await?;
        if !matches!(flow.purpose.as_str(), "signup" | "enrollment" | "recovery") {
            return Err(Error::Invalid);
        }
        let key = flow.staged_passkey_id.ok_or(Error::Invalid)?;
        let backup = flow.source_passkey_id.is_some();
        let kit = flow.recovery_kit_id;
        if backup {
            if kit.is_some() {
                return Err(Error::StateChanged);
            }
        } else {
            let kit = kit.ok_or(Error::Invalid)?;
            let codes:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkey_recovery_codes WHERE identity_directory_id=$1 AND kit_id=$2 AND user_id=$3 AND NOT consumed").bind(self.directory.as_uuid()).bind(kit).bind(flow.user_id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if codes != RECOVERY_CODES as i64 {
                return Err(Error::StateChanged);
            }
        }
        let recovery = flow.purpose == "recovery";
        if recovery {
            let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_passkey_recovery_codes c JOIN customer_passkey_recovery_kits k ON (k.identity_directory_id,k.id,k.user_id)=(c.identity_directory_id,c.kit_id,c.user_id) WHERE c.identity_directory_id=$1 AND c.id=$2 AND c.user_id=$3 AND c.consumed AND k.status='active')").bind(self.directory.as_uuid()).bind(flow.source_code_id.ok_or(Error::Invalid)?).bind(flow.user_id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !valid {
                return Err(Error::StateChanged);
            }
            sqlx::query("UPDATE customer_passkeys SET status='revoked',revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND id<>$3 AND status<>'revoked'").bind(self.directory.as_uuid()).bind(flow.user_id).bind(key).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            sqlx::query("UPDATE customer_passkey_recovery_kits SET status='revoked' WHERE identity_directory_id=$1 AND user_id=$2 AND id<>$3 AND status<>'revoked'").bind(self.directory.as_uuid()).bind(flow.user_id).bind(kit).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            sqlx::query("UPDATE customer_passkey_recovery_codes SET consumed=true,reserved_flow_id=NULL,reserved_until_seconds=NULL WHERE identity_directory_id=$1 AND user_id=$2 AND kit_id<>$3").bind(self.directory.as_uuid()).bind(flow.user_id).bind(kit).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        } else if !backup {
            let active:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active'").bind(self.directory.as_uuid()).bind(flow.user_id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if active != 0 {
                return Err(Error::StateChanged);
            }
        }
        let changed=sqlx::query("UPDATE customer_passkeys SET status='active' WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND status='staged'").bind(self.directory.as_uuid()).bind(key).bind(flow.user_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if changed.rows_affected() != 1 {
            return Err(Error::StateChanged);
        }
        if !backup {
            let changed=sqlx::query("UPDATE customer_passkey_recovery_kits SET status='active' WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND status='staged'").bind(self.directory.as_uuid()).bind(kit).bind(flow.user_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if changed.rows_affected() != 1 {
                return Err(Error::StateChanged);
            }
        }
        // A pending password seeded before email ownership was proved must never
        // survive the owner's explicit password-free account activation.
        if flow.purpose == "signup" {
            sqlx::query(
            "DELETE FROM customer_user_credentials WHERE identity_directory_id=$1 AND user_id=$2",
        )
        .bind(self.directory.as_uuid())
        .bind(flow.user_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?;
        }
        sqlx::query("UPDATE customer_users SET status='active',security_revision=security_revision+1,revision=revision+1,passkey_reauthentication_required=$3 WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(flow.user_id).bind(recovery).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND NOT revoked").bind(self.directory.as_uuid()).bind(flow.user_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_passkey_flows SET phase=CASE WHEN id=$3 THEN 'completed' ELSE 'expired' END WHERE identity_directory_id=$1 AND user_id=$2 AND phase NOT IN ('completed','expired')").bind(self.directory.as_uuid()).bind(flow.user_id).bind(flow.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_passkey_ceremonies SET consumed=true,server_state=NULL WHERE identity_directory_id=$1 AND user_id=$2 AND NOT consumed").bind(self.directory.as_uuid()).bind(flow.user_id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            IdentityScope::Application {
                directory_id: self.directory,
            },
            flow.user_id,
            match flow.purpose.as_str() {
                "signup" => "passkey.signup_activated",
                "recovery" => "passkey.recovered",
                _ => "passkey.enrolled",
            },
            key,
            flow.security_revision + 1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        if flow.purpose != "signup" {
            use customer_identity_application::delivery::DeliveryPurpose;
            let purpose = DeliveryPurpose::PasskeySecurityNotice;
            let context = crate::notification_store::notification_context(
                IdentityScope::Application {
                    directory_id: self.directory,
                },
                IdentityId::from_uuid(flow.user_id),
                purpose,
                IdentityId::from_uuid(Uuid::new_v4()),
            );
            let notification = self
                .challenges
                .prepare_notification(context, purpose, flow.normalized_identifier)
                .await
                .map_err(|_| Error::Unavailable)?;
            let expires = Self::now(&mut tx).await? + 86400;
            crate::notification_store::enqueue(
                &mut tx,
                context,
                purpose,
                notification.payload,
                expires,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        }
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
}
