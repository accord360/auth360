//! Own-account mutations bound to a single-use, freshly verified UV assertion.
use crate::{
    identity_store::audit,
    passkey_authentication::{AssertionOutcome, PgPasskeyAuthentication},
    passkey_signup::{browser_context, flow_context},
};
use customer_identity_application::passkey::{
    OwnPasskey, PasskeyAction, PasskeyEnrollmentGrant, PasskeyManagementResult,
    PasskeyRegistrationOptions,
};
use identity_core_application::{
    passkey::{CredentialResponse, PasskeyError as Error},
    ports::{
        envelope::SecretEnvelope,
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityId, IdentityScope};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Internal authority can only be constructed after trusted flow/session selection.
pub struct ManagementAuthority<'a> {
    /// Immutable flow selector in ceremony bindings.
    pub(crate) flow: Uuid,
    /// Independent action capability, never public controller state.
    grant: &'a SessionToken,
    /// Current own-account actor.
    session: &'a SessionToken,
}
/// Browser options with a separate BFF-only action grant.
pub struct PasskeyManagementOptions {
    /// Retained only by the trusted BFF.
    pub grant: PasskeyEnrollmentGrant,
    /// Public authenticator options.
    pub options: PasskeyRegistrationOptions,
}
/// Current own-account passkey operations; no administrator session is accepted.
pub struct PgPasskeyManagement<'a, E> {
    /// Shared verifier, configuration, browser and source; management must be None.
    pub authentication: PgPasskeyAuthentication<'a, E>,
    /// Current customer actor token, always resolved server-side.
    pub session: &'a SessionToken,
}
#[derive(sqlx::FromRow)]
/// Persisted action; completion inputs cannot change any action decision.
pub(crate) struct Action {
    /// Stored action kind.
    action: String,
    /// Exact target selected before proof.
    target_id: Uuid,
    /// Expected target security generation.
    target_revision: Option<i64>,
    /// Validated new display name only for rename.
    credential_name: Option<String>,
    /// Independent action verifier.
    token_verifier: Vec<u8>,
    /// Initiating BFF browser verifier.
    browser_verifier: Vec<u8>,
}
/// Checks all current actor, policy, time and action bindings inside each security transaction.
pub(crate) async fn validate<E: SecretEnvelope>(
    base: &PgPasskeyAuthentication<'_, E>,
    tx: &mut Transaction<'_, Postgres>,
    authority: &ManagementAuthority<'_>,
    owner: Uuid,
) -> Result<Action, Error> {
    let scope = IdentityScope::Application {
        directory_id: base.directory,
    };
    let actor = base
        .challenges
        .identities
        .actor(tx, scope, authority.session, false)
        .await
        .map_err(|_| Error::Invalid)?;
    if actor.owner != owner {
        return Err(Error::Invalid);
    }
    let (selector, secret) = authority
        .grant
        .expose_secret()
        .split_once('.')
        .ok_or(Error::Invalid)?;
    if Uuid::parse_str(selector).map_err(|_| Error::Invalid)? != authority.flow {
        return Err(Error::Invalid);
    }
    let secret = SessionToken::new(secret.into()).map_err(|_| Error::Invalid)?;
    let action:Action=sqlx::query_as("SELECT f.action,f.target_id,f.target_revision,f.credential_name,f.token_verifier,f.browser_verifier FROM customer_passkey_flows f JOIN customer_users u ON (u.identity_directory_id,u.id)=(f.identity_directory_id,f.user_id) JOIN identity_directories d ON d.id=f.identity_directory_id CROSS JOIN customer_passkey_rp r WHERE f.identity_directory_id=$1 AND f.id=$2 AND f.user_id=$3 AND f.source_session_id=$4 AND f.purpose='management' AND f.phase='authorized' AND f.security_revision=u.security_revision AND f.policy_revision=d.revision AND f.configuration_revision=r.revision AND r.revision=$5 AND r.singleton AND d.passkeys_allowed AND d.status='active' AND u.status='active' AND NOT u.passkey_reauthentication_required AND f.issued_at_seconds<=floor(extract(epoch FROM clock_timestamp()))::bigint AND f.expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint").bind(base.directory.as_uuid()).bind(authority.flow).bind(owner).bind(actor.id).bind(base.configuration_revision as i64).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Invalid)?;
    let token = TokenVerifier::from_bytes(
        action
            .token_verifier
            .as_slice()
            .try_into()
            .map_err(|_| Error::Unavailable)?,
    );
    let browser = TokenVerifier::from_bytes(
        action
            .browser_verifier
            .as_slice()
            .try_into()
            .map_err(|_| Error::Unavailable)?,
    );
    if !base.challenges.protector.verify(
        flow_context(base.directory, authority.flow),
        &secret,
        &token,
    ) || !base.challenges.protector.verify(
        browser_context(base.directory),
        base.browser,
        &browser,
    ) {
        return Err(Error::Invalid);
    }
    Ok(action)
}
impl<'a, E: SecretEnvelope> PgPasskeyManagement<'a, E> {
    /// Projects only safe active credential metadata for the current owner.
    pub async fn list(&self) -> Result<Vec<OwnPasskey>, Error> {
        let base = &self.authentication;
        let mut tx = base
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = base
            .challenges
            .identities
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: base.directory,
                },
                self.session,
                false,
            )
            .await
            .map_err(|_| Error::Invalid)?;
        let rows:Vec<(Uuid,i64,String,bool,bool,Option<i64>)>=sqlx::query_as("SELECT id,revision,name,backup_eligible,backup_state,floor(extract(epoch FROM last_used_at))::bigint FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active' ORDER BY created_at,id LIMIT 20").bind(base.directory.as_uuid()).bind(actor.owner).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(
                |(id, revision, name, backup_eligible, backed_up, last_used_at_seconds)| {
                    OwnPasskey {
                        id: *id.as_bytes(),
                        revision: revision as u64,
                        name,
                        backup_eligible,
                        backed_up,
                        last_used_at_seconds,
                    }
                },
            )
            .collect())
    }
    /// Persists the exact requested operation before issuing its fresh UV challenge.
    pub async fn begin(&self, input: PasskeyAction) -> Result<PasskeyManagementOptions, Error> {
        let base = &self.authentication;
        if base.management.is_some() {
            return Err(Error::Invalid);
        }
        let (action, target, revision, name) = match input {
            PasskeyAction::AddBackup => ("add_backup", Uuid::new_v4(), None, None),
            PasskeyAction::RotateRecoveryKit => ("rotate_kit", Uuid::new_v4(), None, None),
            PasskeyAction::Rename { id, revision, name } => {
                ("rename", Uuid::from_bytes(id), Some(revision), Some(name))
            }
            PasskeyAction::Remove { id, revision } => {
                ("remove", Uuid::from_bytes(id), Some(revision), None)
            }
        };
        if revision.is_some_and(|r| r == 0 || r > i64::MAX as u64) {
            return Err(Error::Invalid);
        }
        let mut tx = base
            .challenges
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let scope = IdentityScope::Application {
            directory_id: base.directory,
        };
        let actor = base
            .challenges
            .identities
            .actor(&mut tx, scope, self.session, false)
            .await
            .map_err(|_| Error::Invalid)?;
        let policy:Option<i64>=sqlx::query_scalar("SELECT d.revision FROM identity_directories d JOIN customer_users u ON u.identity_directory_id=d.id CROSS JOIN customer_passkey_rp r WHERE d.id=$1 AND u.id=$2 AND d.status='active' AND d.passkeys_allowed AND NOT u.passkey_reauthentication_required AND r.singleton AND r.revision=$3").bind(base.directory.as_uuid()).bind(actor.owner).bind(base.configuration_revision as i64).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let policy = policy.ok_or(Error::Invalid)?;
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND status='active'").bind(base.directory.as_uuid()).bind(actor.owner).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count == 0 || (action == "add_backup" && count >= 20) {
            return Err(Error::StateChanged);
        }
        if let Some(revision) = revision {
            let own:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND id=$3 AND revision=$4 AND status='active')").bind(base.directory.as_uuid()).bind(actor.owner).bind(target).bind(revision as i64).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !own {
                return Err(Error::StateChanged);
            }
        }
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkey_flows WHERE identity_directory_id=$1 AND user_id=$2 AND purpose='management' AND phase='authorized' AND expires_at_seconds>$3").bind(base.directory.as_uuid()).bind(actor.owner).bind(now).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 5 {
            return Err(Error::RateLimited);
        }
        let flow = Uuid::new_v4();
        let secret = base
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let verifier = base
            .challenges
            .protector
            .derive(flow_context(base.directory, flow), &secret);
        let browser = base
            .challenges
            .protector
            .derive(browser_context(base.directory), base.browser);
        sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,target_revision,credential_name,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,source_session_id,action,issued_at_seconds,expires_at_seconds) VALUES($1,$2,$3,'management',$4,$5,$6,$7,$8,$9,$10,$11,'authorized',$12,$13,$14,$15)").bind(base.directory.as_uuid()).bind(flow).bind(actor.owner).bind(target).bind(revision.map(|r|r as i64)).bind(name.as_ref().map(|n|n.as_str())).bind(verifier.expose_bytes().as_slice()).bind(browser.expose_bytes().as_slice()).bind(actor.current_revision).bind(policy).bind(base.configuration_revision as i64).bind(actor.id).bind(action).bind(now).bind(now+300).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            scope,
            actor.owner,
            "passkey.management_started",
            flow,
            actor.current_revision,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let grant = PasskeyEnrollmentGrant {
            token: SessionToken::new(format!("{flow}.{}", secret.expose_secret()))
                .map_err(|_| Error::Unavailable)?,
            expires_at_seconds: now + 300,
        };
        let managed = self.bound(flow, &grant.token);
        let options = managed.begin_management(actor.owner).await?;
        Ok(PasskeyManagementOptions { grant, options })
    }
    /// Completes only the stored action; the request cannot choose a replacement target.
    pub async fn complete(
        &self,
        grant: &SessionToken,
        ceremony: [u8; 16],
        credential_id: Vec<u8>,
        response: CredentialResponse,
    ) -> Result<PasskeyManagementResult, Error> {
        let (id, _) = grant
            .expose_secret()
            .split_once('.')
            .ok_or(Error::Invalid)?;
        let managed = self.bound(Uuid::parse_str(id).map_err(|_| Error::Invalid)?, grant);
        match managed
            .complete_assertion(ceremony, credential_id, response)
            .await?
        {
            AssertionOutcome::Management(result) => Ok(result),
            AssertionOutcome::Login(_) => Err(Error::Invalid),
        }
    }
    /// Composes a purpose-specific verifier using the same cryptographic engine.
    fn bound<'b>(&'b self, flow: Uuid, grant: &'b SessionToken) -> PgPasskeyAuthentication<'b, E> {
        let b = &self.authentication;
        PgPasskeyAuthentication {
            challenges: b.challenges,
            directory: b.directory,
            browser: b.browser,
            source: b.source,
            verifier: b.verifier,
            deployment: b.deployment,
            configuration_revision: b.configuration_revision,
            management: Some(ManagementAuthority {
                flow,
                grant,
                session: self.session,
            }),
        }
    }
}

/// Executes the immutable action only after shared signature/UV/replay checks.
pub(crate) async fn execute<E: SecretEnvelope>(
    base: &PgPasskeyAuthentication<'_, E>,
    tx: &mut Transaction<'_, Postgres>,
    authority: &ManagementAuthority<'_>,
    owner: Uuid,
    proving_key: Uuid,
    proving_revision: i64,
) -> Result<PasskeyManagementResult, Error> {
    let action = validate(base, tx, authority, owner).await?;
    let scope = IdentityScope::Application {
        directory_id: base.directory,
    };
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut **tx)
            .await
            .map_err(|_| Error::Unavailable)?;
    let result = if action.action == "add_backup" {
        let id = Uuid::new_v4();
        let secret = base
            .challenges
            .protector
            .generate()
            .map_err(|_| Error::Unavailable)?;
        let verifier = base
            .challenges
            .protector
            .derive(flow_context(base.directory, id), &secret);
        sqlx::query("INSERT INTO customer_passkey_flows(identity_directory_id,id,user_id,purpose,target_id,token_verifier,browser_verifier,security_revision,policy_revision,configuration_revision,phase,source_session_id,source_passkey_id,source_passkey_revision,issued_at_seconds,expires_at_seconds) SELECT identity_directory_id,$3,user_id,'enrollment',$4,$5,browser_verifier,security_revision,policy_revision,configuration_revision,'authorized',source_session_id,$6,$7,$8,$9 FROM customer_passkey_flows WHERE identity_directory_id=$1 AND id=$2").bind(base.directory.as_uuid()).bind(authority.flow).bind(id).bind(Uuid::new_v4()).bind(verifier.expose_bytes().as_slice()).bind(proving_key).bind(proving_revision).bind(now).bind(now+600).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        PasskeyManagementResult::Enrollment(PasskeyEnrollmentGrant {
            token: SessionToken::new(format!("{id}.{}", secret.expose_secret()))
                .map_err(|_| Error::Unavailable)?,
            expires_at_seconds: now + 600,
        })
    } else {
        match action.action.as_str() {
            "rename" => {
                let name = customer_identity_domain::passkey::PasskeyName::new(
                    action.credential_name.ok_or(Error::Invalid)?,
                )
                .ok_or(Error::Invalid)?;
                let changed=sqlx::query("UPDATE customer_passkeys SET name=$5,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND id=$3 AND revision=$4 AND status='active'").bind(base.directory.as_uuid()).bind(owner).bind(action.target_id).bind(action.target_revision.ok_or(Error::Invalid)?).bind(name.as_str()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                if changed.rows_affected() != 1 {
                    return Err(Error::StateChanged);
                }
                PasskeyManagementResult::Completed
            }
            "remove" => {
                let remaining:i64=sqlx::query_scalar("SELECT count(*) FROM customer_passkeys WHERE identity_directory_id=$1 AND user_id=$2 AND id<>$3 AND status='active'").bind(base.directory.as_uuid()).bind(owner).bind(action.target_id).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                if remaining == 0 {
                    let fallback:bool=sqlx::query_scalar("SELECT NOT d.passkey_required AND (EXISTS(SELECT 1 FROM customer_user_credentials c WHERE c.identity_directory_id=d.id AND c.user_id=$2 AND d.passwords_allowed) OR EXISTS(SELECT 1 FROM customer_external_links l JOIN customer_identity_providers p ON (p.identity_directory_id,p.id)=(l.identity_directory_id,l.provider_id) WHERE l.identity_directory_id=d.id AND l.user_id=$2 AND l.active AND p.enabled AND NOT p.retired AND p.encrypted_secret IS NOT NULL AND l.issuer=p.issuer)) FROM identity_directories d WHERE d.id=$1").bind(base.directory.as_uuid()).bind(owner).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                    if !fallback {
                        return Err(Error::StateChanged);
                    }
                    let clients:Vec<Uuid>=sqlx::query_scalar("SELECT id FROM customer_clients WHERE identity_directory_id=$1 AND enabled AND NOT retired AND authorization_code AND passkey_required ORDER BY id LIMIT 1001").bind(base.directory.as_uuid()).fetch_all(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                    if clients.len() > 1000 {
                        return Err(Error::Unavailable);
                    }
                    for client in clients {
                        let authority = crate::authority_store::resolve(
                            tx,
                            base.directory,
                            IdentityId::from_uuid(owner),
                            IdentityId::from_uuid(client),
                        )
                        .await
                        .map_err(|_| Error::Unavailable)?;
                        if authority.eligible && authority.assigned {
                            return Err(Error::StateChanged);
                        }
                    }

                    sqlx::query("UPDATE customer_passkey_recovery_kits SET status='revoked' WHERE identity_directory_id=$1 AND user_id=$2 AND status<>'revoked'").bind(base.directory.as_uuid()).bind(owner).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                    sqlx::query("UPDATE customer_passkey_recovery_codes SET consumed=true,reserved_flow_id=NULL,reserved_until_seconds=NULL WHERE identity_directory_id=$1 AND user_id=$2").bind(base.directory.as_uuid()).bind(owner).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                }
                let changed=sqlx::query("UPDATE customer_passkeys SET status='revoked',revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND id=$3 AND revision=$4 AND status='active'").bind(base.directory.as_uuid()).bind(owner).bind(action.target_id).bind(action.target_revision.ok_or(Error::Invalid)?).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                if changed.rows_affected() != 1 {
                    return Err(Error::StateChanged);
                }
                PasskeyManagementResult::Completed
            }
            "rotate_kit" => {
                sqlx::query("UPDATE customer_passkey_recovery_kits SET status='revoked' WHERE identity_directory_id=$1 AND user_id=$2 AND status<>'revoked'").bind(base.directory.as_uuid()).bind(owner).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                sqlx::query("UPDATE customer_passkey_recovery_codes SET consumed=true,reserved_flow_id=NULL,reserved_until_seconds=NULL WHERE identity_directory_id=$1 AND user_id=$2").bind(base.directory.as_uuid()).bind(owner).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                let kit = Uuid::new_v4();
                sqlx::query("INSERT INTO customer_passkey_recovery_kits(identity_directory_id,id,user_id,status) VALUES($1,$2,$3,'active')").bind(base.directory.as_uuid()).bind(kit).bind(owner).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                let mut codes = Vec::with_capacity(8);
                for _ in 0..8 {
                    let code = base
                        .challenges
                        .protector
                        .generate()
                        .map_err(|_| Error::Unavailable)?;
                    let verifier = base.challenges.protector.derive(
                        TokenContext {
                            scope,
                            subject: IdentityId::from_uuid(kit),
                            purpose: TokenPurpose::PasskeyRecoveryCode,
                        },
                        &code,
                    );
                    sqlx::query("INSERT INTO customer_passkey_recovery_codes(identity_directory_id,id,user_id,kit_id,code_verifier) VALUES($1,$2,$3,$4,$5)").bind(base.directory.as_uuid()).bind(Uuid::new_v4()).bind(owner).bind(kit).bind(verifier.expose_bytes().as_slice()).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
                    codes.push(code);
                }
                PasskeyManagementResult::RecoveryCodes(codes)
            }
            _ => return Err(Error::Invalid),
        }
    };
    sqlx::query("UPDATE customer_passkey_flows SET phase='completed' WHERE identity_directory_id=$1 AND id=$2").bind(base.directory.as_uuid()).bind(authority.flow).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
    if action.action != "add_backup" {
        sqlx::query("UPDATE customer_users SET security_revision=security_revision+1,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(base.directory.as_uuid()).bind(owner).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_user_sessions SET revoked=true,revision=revision+1 WHERE identity_directory_id=$1 AND user_id=$2 AND NOT revoked").bind(base.directory.as_uuid()).bind(owner).execute(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        // The subject revision also invalidates all pending recovery/enrollment grants.
    }
    if action.action != "add_backup" {
        use customer_identity_application::delivery::DeliveryPurpose;
        let recipient:String=sqlx::query_scalar("SELECT normalized_identifier FROM customer_user_identifiers WHERE identity_directory_id=$1 AND user_id=$2 AND verified").bind(base.directory.as_uuid()).bind(owner).fetch_one(&mut **tx).await.map_err(|_|Error::Unavailable)?;
        let purpose = DeliveryPurpose::PasskeySecurityNotice;
        let context = crate::notification_store::notification_context(
            scope,
            IdentityId::from_uuid(owner),
            purpose,
            IdentityId::from_uuid(Uuid::new_v4()),
        );
        let notification = base
            .challenges
            .prepare_notification(context, purpose, recipient)
            .await
            .map_err(|_| Error::Unavailable)?;
        crate::notification_store::enqueue(tx, context, purpose, notification.payload, now + 86400)
            .await
            .map_err(|_| Error::Unavailable)?;
    }
    audit(
        tx,
        scope,
        owner,
        match action.action.as_str() {
            "add_backup" => "passkey.backup_authorized",
            "rename" => "passkey.renamed",
            "remove" => "passkey.removed",
            _ => "passkey.recovery_kit_rotated",
        },
        action.target_id,
        action.target_revision.unwrap_or(1),
    )
    .await
    .map_err(|_| Error::Unavailable)?;
    Ok(result)
}
