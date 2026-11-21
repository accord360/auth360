//! Identifier-first passkey authentication with shared verification and atomic issuance.
use crate::{
    challenge_store::PgChallengeStore,
    identity_store::{audit, context},
    passkey_signup::browser_context,
};
use customer_identity_application::passkey::{
    CustomerPasskeyAuthentication, PasskeyLogin, PasskeyRegistrationOptions,
};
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
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose},
    },
    session::token::SessionToken,
};
use identity_core_domain::{
    identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope},
    passkey::{Ceremony, CeremonyBinding, CeremonyPurpose},
};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Customer authentication namespace, independent of all other products/planes.
const CUSTOMER_PRODUCT: Uuid = Uuid::from_u128(0x617574683336302d637573746f6d6572);
/// Browser-bound, request-local authentication infrastructure.
pub struct PgPasskeyAuthentication<'a, E> {
    /// Independent customer security transactions and challenge custody.
    pub challenges: &'a PgChallengeStore<E>,
    /// Trusted route directory.
    pub directory: IdentityDirectoryId,
    /// Browser proof held by the BFF, never the WebAuthn controller.
    pub browser: &'a SessionToken,
    /// Validated network source.
    pub source: &'a AttemptSource,
    /// Exact-origin verifier selected at startup.
    pub verifier: &'a WebauthnPasskeys,
    /// Trusted installation identity.
    pub deployment: Uuid,
    /// Persisted RP generation.
    pub configuration_revision: u64,
    /// Optional product-issued action authority; ordinary login always uses None.
    pub management: Option<crate::passkey_management::ManagementAuthority<'a>>,
}

/// Current eligible owner, without passwords, bearers or identifying browser claims.
#[derive(sqlx::FromRow)]
struct Owner {
    /// Scoped account identity.
    id: Uuid,
    /// Stable opaque authenticator handle.
    user_handle: Uuid,
    /// Current account invalidation generation.
    security_revision: i64,
    /// Current authentication policy generation.
    policy_revision: i64,
}
/// Public credential plus its current security/verification state.
#[derive(sqlx::FromRow)]
struct Key {
    /// Public record reference.
    id: Uuid,
    /// Public authenticator credential identifier.
    credential_id: Vec<u8>,
    /// Validated vendor public-key representation.
    public_credential: Vec<u8>,
    /// Security generation, unchanged by counter/last-use metadata updates.
    revision: i64,
    /// Current accepted assertion counter.
    counter: i64,
    /// Immutable backup eligibility.
    backup_eligible: bool,
}
/// Persisted authentication ceremony; server state is never publicly serialized.
#[derive(sqlx::FromRow)]
struct AuthenticationRow {
    /// Scoped selector.
    id: Uuid,
    /// Immutable ceremony action family.
    purpose: String,
    /// Immutable action flow binding.
    target_id: Uuid,
    /// Scoped owner.
    user_id: Uuid,
    /// Initiating browser verifier.
    browser_verifier: Vec<u8>,
    /// Bound subject generation.
    security_revision: i64,
    /// Bound policy generation.
    policy_revision: i64,
    /// Bound RP generation.
    configuration_revision: i64,
    /// Credential security generations authorized at begin.
    credential_revisions: serde_json::Value,
    /// Opaque challenge verification state.
    server_state: Option<Vec<u8>>,
    /// Terminal lifecycle state.
    consumed: bool,
    /// Inclusive start.
    issued_at_seconds: i64,
    /// Exclusive expiry.
    expires_at_seconds: i64,
}

impl<E: SecretEnvelope> PgPasskeyAuthentication<'_, E> {
    /// Limits public/invalid selectors before account lookup or crypto.
    async fn limit(&self, identifier: &str) -> Result<(), Error> {
        let login = LoginIdentifier::new(identifier.into()).map_err(|_| Error::Invalid)?;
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
    /// Uses authoritative transaction time, including the final commit boundary.
    async fn now(tx: &mut Transaction<'_, Postgres>) -> Result<i64, Error> {
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| Error::Unavailable)
    }
    /// Rechecks current directory/subject verification and RP readiness.
    async fn owner(&self, tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<Owner, Error> {
        let owner: Owner = sqlx::query_as("SELECT u.id,p.user_handle,u.security_revision,d.revision AS policy_revision FROM customer_users u JOIN customer_passkey_users p ON (p.identity_directory_id,p.user_id)=(u.identity_directory_id,u.id) JOIN customer_user_identifiers i ON (i.identity_directory_id,i.user_id)=(u.identity_directory_id,u.id) JOIN identity_directories d ON d.id=u.identity_directory_id CROSS JOIN customer_passkey_rp r WHERE u.identity_directory_id=$1 AND u.id=$2 AND u.status='active' AND i.verified AND d.status='active' AND d.passkeys_allowed AND r.singleton AND r.revision=$3").bind(self.directory.as_uuid()).bind(id).bind(self.configuration_revision as i64).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Invalid)?;
        if let Some(authority) = &self.management {
            crate::passkey_management::validate(self, tx, authority, owner.id).await?;
        }
        Ok(owner)
    }
    /// All key lookups retain both directory and owner predicates.
    async fn keys(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: Uuid,
    ) -> Result<Vec<Key>, Error> {
        sqlx::query_as("SELECT id,credential_id,public_credential,revision,counter,backup_eligible FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active' ORDER BY id LIMIT 20").bind(self.directory.as_uuid()).bind(owner).fetch_all(&mut **tx).await.map_err(|_|Error::Unavailable)
    }
    /// Trusted binding combines startup, browser and current persisted identity state.
    fn binding(&self, owner: &Owner) -> CeremonyBinding {
        let browser = self
            .challenges
            .protector
            .derive(browser_context(self.directory), self.browser);
        CeremonyBinding {
            deployment: self.deployment,
            product: CUSTOMER_PRODUCT,
            owner: IdentityRef::new(
                IdentityId::from_uuid(owner.id),
                IdentityScope::Application {
                    directory_id: self.directory,
                },
            ),
            purpose: if self.management.is_some() {
                CeremonyPurpose::Management
            } else {
                CeremonyPurpose::Authentication
            },
            browser_verifier: *browser.expose_bytes(),
            target: self.management.as_ref().map_or(Uuid::nil(), |a| a.flow),
            security_revision: owner.security_revision as u64,
            policy_revision: owner.policy_revision as u64,
            configuration_revision: self.configuration_revision,
        }
    }
    /// Reads only an authentication ceremony in the current directory.
    async fn row(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<AuthenticationRow, Error> {
        sqlx::query_as("SELECT id,purpose,target_id,user_id,browser_verifier,security_revision,policy_revision,configuration_revision,credential_revisions,server_state,consumed,issued_at_seconds,expires_at_seconds FROM customer_passkey_ceremonies WHERE identity_directory_id=$1 AND id=$2 AND purpose=$3").bind(self.directory.as_uuid()).bind(id).bind(if self.management.is_some() {"management"} else {"authentication"}).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Invalid)
    }
    /// Reconstructs stored immutable context without substituting current revisions.
    fn metadata(&self, row: &AuthenticationRow) -> Result<Ceremony, Error> {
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
                purpose: match row.purpose.as_str() {
                    "authentication" => CeremonyPurpose::Authentication,
                    "management" => CeremonyPurpose::Management,
                    _ => return Err(Error::Invalid),
                },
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
    /// Adds stable keyed decoys and removes transport/count differences from public
    /// options. Padding is a privacy mitigation, not a claim of perfect timing privacy.
    fn pad(&self, identifier: &str, options: Vec<u8>) -> Result<Vec<u8>, Error> {
        let seed = self.challenges.protector.derive(
            TokenContext {
                scope: IdentityScope::Application {
                    directory_id: self.directory,
                },
                subject: IdentityId::from_uuid(*self.directory.as_uuid()),
                purpose: TokenPurpose::PasskeyDecoy,
            },
            &SessionToken::new(identifier.into()).map_err(|_| Error::Invalid)?,
        );
        let mut options: serde_json::Value =
            serde_json::from_slice(&options).map_err(|_| Error::Unavailable)?;
        let descriptors = options["publicKey"]["allowCredentials"]
            .as_array_mut()
            .ok_or(Error::Unavailable)?;
        for descriptor in descriptors.iter_mut() {
            let id = descriptor["id"].clone();
            *descriptor = serde_json::json!({"type":"public-key","id":id});
        }
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        for id in self.verifier.fake_credential_ids(seed.expose_bytes())? {
            if descriptors.len() >= 20 {
                break;
            }
            descriptors
                .push(serde_json::json!({"type":"public-key","id":URL_SAFE_NO_PAD.encode(id)}));
        }
        descriptors.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        serde_json::to_vec(&options).map_err(|_| Error::Unavailable)
    }
}

impl<E: SecretEnvelope> PasskeyAttempts for PgPasskeyAuthentication<'_, E> {
    /// Final attempts also use a stable owner bucket so aliases cannot bypass limits.
    async fn consume(&self, binding: CeremonyBinding) -> Result<(), Error> {
        self.limit(&format!(
            "passkey:{:?}:{}",
            binding.purpose,
            binding.owner.id().as_uuid()
        ))
        .await
    }
}

impl<E: SecretEnvelope> PasskeyStore for PgPasskeyAuthentication<'_, E> {
    type Output = AssertionOutcome;
    /// Checks snapshot freshness and stores server state before options are returned.
    async fn begin(&self, snapshot: &BeginSnapshot, state: &ServerData) -> Result<(), Error> {
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let owner = self
            .owner(&mut tx, *snapshot.ceremony.binding.owner.id().as_uuid())
            .await?;
        let now = Self::now(&mut tx).await?;
        let keys = self.keys(&mut tx, owner.id).await?;
        if self.binding(&owner) != snapshot.ceremony.binding
            || snapshot.user_handle != *owner.user_handle.as_bytes()
            || !snapshot.ceremony.permits(
                self.binding(&owner),
                jiff::Timestamp::from_second(now).map_err(|_| Error::Unavailable)?,
            )
            || keys.len() != snapshot.credentials.len()
            || keys
                .iter()
                .zip(&snapshot.credentials)
                .any(|(key, stored)| key.public_credential != stored.expose())
        {
            return Err(Error::StateChanged);
        }
        let pending:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkey_ceremonies WHERE identity_directory_id=$1 AND user_id=$2 AND purpose IN ('authentication','management') AND NOT consumed AND expires_at_seconds>$3").bind(self.directory.as_uuid()).bind(owner.id).bind(now).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if pending >= 5 {
            return Err(Error::RateLimited);
        }
        let revisions: serde_json::Map<String, serde_json::Value> = keys
            .iter()
            .map(|key| (key.id.to_string(), serde_json::json!(key.revision)))
            .collect();
        sqlx::query("INSERT INTO customer_passkey_ceremonies(identity_directory_id,id,user_id,purpose,target_id,browser_verifier,security_revision,policy_revision,configuration_revision,credential_revisions,server_state,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,$13,$4,$5,$6,$7,$8,$9,$10,$11,$12)").bind(self.directory.as_uuid()).bind(snapshot.ceremony.id).bind(owner.id).bind(snapshot.ceremony.binding.target).bind(snapshot.ceremony.binding.browser_verifier.as_slice()).bind(owner.security_revision).bind(owner.policy_revision).bind(self.configuration_revision as i64).bind(serde_json::Value::Object(revisions)).bind(state.expose()).bind(snapshot.ceremony.created_at.as_second()).bind(snapshot.ceremony.expires_at.as_second()).bind(if self.management.is_some() {"management"} else {"authentication"}).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
    /// Selects a current owner-bound credential only from the ceremony's original set.
    async fn load(
        &self,
        id: &[u8; 16],
        binding: CeremonyBinding,
        credential_id: &[u8],
    ) -> Result<CeremonySnapshot, Error> {
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row = self.row(&mut tx, Uuid::from_bytes(*id)).await?;
        let owner = self.owner(&mut tx, row.user_id).await?;
        let ceremony = self.metadata(&row)?;
        if row.consumed || ceremony.binding != binding || binding != self.binding(&owner) {
            return Err(Error::Invalid);
        }
        let selected = self
            .keys(&mut tx, owner.id)
            .await?
            .into_iter()
            .find(|key| key.credential_id == credential_id);
        if selected.as_ref().is_none_or(|key| {
            row.credential_revisions[&key.id.to_string()].as_i64() != Some(key.revision)
        }) {
            // The initiating browser/owner binding was verified above. A wrong
            // credential is a terminal failure for this attempt, never a reason
            // to keep an otherwise reusable challenge alive.
            sqlx::query("UPDATE customer_passkey_ceremonies SET consumed=true,server_state=NULL WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(row.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            audit(
                &mut tx,
                binding.owner.scope(),
                owner.id,
                "passkey.authentication_failed",
                row.id,
                owner.security_revision,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Err(Error::Invalid);
        }
        let key = selected.ok_or(Error::Invalid)?;
        let snapshot = CeremonySnapshot {
            ceremony,
            state: ServerData::new(row.server_state.ok_or(Error::Invalid)?)?,
            credential: Some(ServerData::new(key.public_credential)?),
            user_handle: *owner.user_handle.as_bytes(),
            credential_revision: key.revision as u64,
        };
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(snapshot)
    }
    /// Failed assertions consume only the current browser/owner's own challenge.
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
        let row = self.row(&mut tx, snapshot.ceremony.id).await?;
        let owner = self.owner(&mut tx, row.user_id).await?;
        if row.consumed
            || self.metadata(&row)?.binding != binding
            || binding != self.binding(&owner)
        {
            return Err(Error::StateChanged);
        }
        sqlx::query("UPDATE customer_passkey_ceremonies SET consumed=true,server_state=NULL WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(row.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            binding.owner.scope(),
            owner.id,
            "passkey.authentication_failed",
            row.id,
            owner.security_revision,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
    /// Rechecks current counter, eligibility and revisions before credential state,
    /// session and audit commit together. No plaintext session is ever persisted.
    async fn commit(
        &self,
        snapshot: &CeremonySnapshot,
        binding: CeremonyBinding,
        verified: &VerifiedCredential,
    ) -> Result<AssertionOutcome, Error> {
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row = self.row(&mut tx, snapshot.ceremony.id).await?;
        let owner = self.owner(&mut tx, row.user_id).await?;
        let now = Self::now(&mut tx).await?;
        if row.consumed
            || self.metadata(&row)? != snapshot.ceremony
            || binding != self.binding(&owner)
            || !snapshot.ceremony.permits(
                binding,
                jiff::Timestamp::from_second(now).map_err(|_| Error::Unavailable)?,
            )
        {
            return Err(Error::StateChanged);
        }
        let key = self
            .keys(&mut tx, owner.id)
            .await?
            .into_iter()
            .find(|key| key.credential_id == verified.credential_id)
            .ok_or(Error::StateChanged)?;
        let counter = verified.counter.ok_or(Error::Invalid)? as i64;
        if key.revision as u64 != snapshot.credential_revision
            || row.credential_revisions[&key.id.to_string()].as_i64() != Some(key.revision)
            || verified.backup_eligible != Some(key.backup_eligible)
            || (counter <= key.counter && (counter > 0 || key.counter > 0))
        {
            return Err(Error::StateChanged);
        }
        let backed = verified.backup_state.ok_or(Error::Invalid)?;
        sqlx::query("UPDATE customer_passkeys SET public_credential=$3,counter=$4,backup_state=$5,last_used_at=clock_timestamp() WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(key.id).bind(verified.credential.expose()).bind(counter).bind(backed).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if let Some(authority) = &self.management {
            let outcome = crate::passkey_management::execute(
                self,
                &mut tx,
                authority,
                owner.id,
                key.id,
                key.revision,
            )
            .await?;
            sqlx::query("UPDATE customer_passkey_ceremonies SET consumed=true,server_state=NULL WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(row.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(AssertionOutcome::Management(outcome));
        }
        sqlx::query("UPDATE customer_users SET passkey_reauthentication_required=false WHERE identity_directory_id=$1 AND id=$2 AND passkey_reauthentication_required").bind(self.directory.as_uuid()).bind(owner.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let id = Uuid::new_v4();
        let secret = self
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let verifier = self
            .challenges
            .identities
            .protector(binding.owner.scope())
            .derive(context(binding.owner.scope(), owner.id), &secret);
        sqlx::query("INSERT INTO customer_user_sessions(identity_directory_id,id,user_id,token_verifier,security_revision,issued_at_seconds,expires_at_seconds,passkey_credential_id,passkey_revision,passkey_policy_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)").bind(self.directory.as_uuid()).bind(id).bind(owner.id).bind(verifier.expose_bytes().as_slice()).bind(owner.security_revision).bind(now).bind(now+3600).bind(key.id).bind(key.revision).bind(owner.policy_revision).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_passkey_ceremonies SET consumed=true,server_state=NULL WHERE identity_directory_id=$1 AND id=$2").bind(self.directory.as_uuid()).bind(row.id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            binding.owner.scope(),
            owner.id,
            "passkey.authenticated",
            id,
            owner.security_revision,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(AssertionOutcome::Login(PasskeyLogin {
            token: SessionToken::new(format!("{id}.{}", secret.expose_secret()))
                .map_err(|_| Error::Unavailable)?,
            expires_at_seconds: now + 3600,
        }))
    }
}

impl<E: SecretEnvelope> CustomerPasskeyAuthentication for PgPasskeyAuthentication<'_, E> {
    /// Known/unknown/ineligible identifiers share public option shape and count.
    async fn begin(&self, identifier: String) -> Result<PasskeyRegistrationOptions, Error> {
        if self.management.is_some() {
            return Err(Error::Invalid);
        }
        let identifier = customer_identity_domain::customer::normalize_identifier(&identifier)
            .map_err(|_| Error::Invalid)?;
        self.limit(&identifier).await?;
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let user:Option<Uuid>=sqlx::query_scalar("SELECT user_id FROM customer_user_identifiers WHERE identity_directory_id=$1 AND normalized_identifier=$2").bind(self.directory.as_uuid()).bind(&identifier).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let owner = match user {
            Some(id) => match self.owner(&mut tx, id).await {
                Ok(owner) => Some(owner),
                Err(Error::Invalid) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        let id = Uuid::new_v4();
        let keys = match &owner {
            Some(owner) => self.keys(&mut tx, owner.id).await?,
            None => Vec::new(),
        };
        let now = Self::now(&mut tx).await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let options = if let Some(owner) = owner.filter(|_| !keys.is_empty()) {
            let snapshot = BeginSnapshot {
                ceremony: Ceremony {
                    id,
                    binding: self.binding(&owner),
                    created_at: jiff::Timestamp::from_second(now)
                        .map_err(|_| Error::Unavailable)?,
                    expires_at: jiff::Timestamp::from_second(now + 300)
                        .map_err(|_| Error::Unavailable)?,
                },
                user_handle: *owner.user_handle.as_bytes(),
                account_name: String::new(),
                display_name: String::new(),
                credentials: keys
                    .into_iter()
                    .map(|key| ServerData::new(key.public_credential))
                    .collect::<Result<Vec<_>, _>>()?,
            };
            passkey::begin(self.verifier, self, self, &SystemClock, snapshot).await?
        } else {
            self.verifier.decoy_authentication()?
        };
        Ok(PasskeyRegistrationOptions {
            ceremony_id: *id.as_bytes(),
            public_options: self.pad(&identifier, options)?,
        })
    }
    /// Ordinary authentication cannot return a management capability.
    async fn complete(
        &self,
        ceremony: [u8; 16],
        credential_id: Vec<u8>,
        response: CredentialResponse,
    ) -> Result<PasskeyLogin, Error> {
        if self.management.is_some() {
            return Err(Error::Invalid);
        }
        match self
            .complete_assertion(ceremony, credential_id, response)
            .await?
        {
            AssertionOutcome::Login(login) => Ok(login),
            AssertionOutcome::Management(_) => Err(Error::Invalid),
        }
    }
}

/// Internal assertion results remain distinct even though they share verification.
pub enum AssertionOutcome {
    /// Fresh normal passkey session.
    Login(PasskeyLogin),
    /// A committed action result, never usable as a session.
    Management(customer_identity_application::passkey::PasskeyManagementResult),
}
impl<E: SecretEnvelope> PgPasskeyAuthentication<'_, E> {
    /// Shared cryptographic completion with purpose-specific audited effects.
    pub(crate) async fn complete_assertion(
        &self,
        ceremony: [u8; 16],
        credential_id: Vec<u8>,
        response: CredentialResponse,
    ) -> Result<AssertionOutcome, Error> {
        self.limit(&Uuid::from_bytes(ceremony).to_string()).await?;
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row = self.row(&mut tx, Uuid::from_bytes(ceremony)).await?;
        let owner = self.owner(&mut tx, row.user_id).await?;
        let binding = self.binding(&owner);
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        passkey::complete(
            self.verifier,
            self,
            self,
            &SystemClock,
            CompletePasskey {
                id: &ceremony,
                binding,
                credential_id: &credential_id,
                response,
            },
        )
        .await
    }
}

impl<E: SecretEnvelope> PgPasskeyAuthentication<'_, E> {
    /// Begins a UV assertion for the exact current actor and stored action.
    pub(crate) async fn begin_management(
        &self,
        owner_id: Uuid,
    ) -> Result<PasskeyRegistrationOptions, Error> {
        if self.management.is_none() {
            return Err(Error::Invalid);
        }
        self.limit(&owner_id.to_string()).await?;
        let mut tx = self
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let owner = self.owner(&mut tx, owner_id).await?;
        let keys = self.keys(&mut tx, owner.id).await?;
        if keys.is_empty() {
            return Err(Error::Invalid);
        }
        let now = Self::now(&mut tx).await?;
        let id = Uuid::new_v4();
        let snapshot = BeginSnapshot {
            ceremony: Ceremony {
                id,
                binding: self.binding(&owner),
                created_at: jiff::Timestamp::from_second(now).map_err(|_| Error::Unavailable)?,
                expires_at: jiff::Timestamp::from_second(now + 300)
                    .map_err(|_| Error::Unavailable)?,
            },
            user_handle: *owner.user_handle.as_bytes(),
            account_name: String::new(),
            display_name: String::new(),
            credentials: keys
                .into_iter()
                .map(|key| ServerData::new(key.public_credential))
                .collect::<Result<Vec<_>, _>>()?,
        };
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(PasskeyRegistrationOptions {
            ceremony_id: *id.as_bytes(),
            public_options: passkey::begin(self.verifier, self, self, &SystemClock, snapshot)
                .await?,
        })
    }
}
