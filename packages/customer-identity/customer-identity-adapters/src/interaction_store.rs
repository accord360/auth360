//! Short-lived browser state, exact registration bindings and transactional consent.
use crate::signing_store::PgSigningStore;
use customer_identity_application::{
    interaction::{
        AuthenticationEligibility, BeginAuthorization, BrowserInteractions, ConsentDecision,
        InteractionProof, InteractionView,
    },
    protocol::ProtocolError as Error,
};
use customer_identity_domain::authority::ScopeEntitlement;
use identity_core_application::{
    ports::opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    session::token::SessionToken,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
/// Frozen scope/resource identity and presentation metadata from authorization start.
#[derive(Serialize, Deserialize)]
struct ScopeSnapshot {
    /// Stable scope identity.
    id: Uuid,
    /// Stable resource identity.
    resource: Uuid,
    /// Exact audience at authorization start.
    audience: String,
    /// Qualified name at authorization start.
    name: String,
}
impl ScopeSnapshot {
    /// Compares all immutable grant attributes with current authority.
    fn matches(&self, current: &ScopeEntitlement) -> bool {
        self.id == *current.id.as_uuid()
            && self.resource == *current.resource.as_uuid()
            && self.audience == current.audience
            && self.name == current.name
    }
}
/// Persisted browser state; private bearer values are never selected from storage.
#[derive(sqlx::FromRow)]
struct InteractionRow {
    /// Server-frozen optional agent request.
    provider_snapshot: Option<sqlx::types::Json<crate::provider_consent::Snapshot>>,
    /// Explicit organization chosen at authorization start.
    organization_id: Option<Uuid>,
    /// Frozen membership revision after authentication.
    membership_revision: Option<i64>,
    /// Frozen organization revision after authentication.
    organization_revision: Option<i64>,
    /// Registered client.
    client_id: Uuid,
    /// Registration revision accepted at start.
    client_revision: i64,
    /// Binding verifier.
    binding_verifier: Vec<u8>,
    /// Independent anti-forgery verifier.
    csrf_verifier: Vec<u8>,
    /// Exact registered redirect.
    redirect_uri: String,
    /// Optional RP state.
    state: Option<String>,
    /// Optional OIDC nonce.
    nonce: Option<String>,
    /// S256 challenge.
    pkce_challenge: String,
    /// Frozen scope metadata.
    scope_snapshot: sqlx::types::Json<Vec<ScopeSnapshot>>,
    /// Requested intrinsic scopes.
    oidc_scopes: Vec<String>,
    /// Attached customer.
    user_id: Option<Uuid>,
    /// Attached session.
    session_id: Option<Uuid>,
}
/// Builds purpose-separated proof contexts from trusted route and stored selector.
fn context(directory: IdentityDirectoryId, id: IdentityId, purpose: TokenPurpose) -> TokenContext {
    TokenContext {
        scope: IdentityScope::Application {
            directory_id: directory,
        },
        subject: id,
        purpose,
    }
}
/// Reads an unconsumed interaction and verifies both independent secret components.
async fn load(
    store: &PgSigningStore,
    tx: &mut Transaction<'_, Postgres>,
    proof: &InteractionProof<'_>,
) -> Result<InteractionRow, Error> {
    if proof.handle.len() > 1024 {
        return Err(Error::InvalidRequest);
    }
    let parts: Vec<_> = proof.handle.split('.').collect();
    if parts.len() != 3 || Uuid::parse_str(parts[0]).ok() != Some(*proof.id.as_uuid()) {
        return Err(Error::InvalidRequest);
    }
    let row:InteractionRow=sqlx::query_as("SELECT provider_snapshot,organization_id,membership_revision,organization_revision,client_id,client_revision,binding_verifier,csrf_verifier,redirect_uri,state,nonce,pkce_challenge,scope_snapshot,oidc_scopes,user_id,session_id FROM customer_oauth_interactions WHERE identity_directory_id=$1 AND id=$2 AND NOT consumed AND expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint").bind(proof.directory.as_uuid()).bind(proof.id.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::InvalidRequest)?;
    let protector = store.identities.protector(IdentityScope::Application {
        directory_id: proof.directory,
    });
    for (part, stored, purpose) in [
        (parts[1], &row.binding_verifier, TokenPurpose::Interaction),
        (parts[2], &row.csrf_verifier, TokenPurpose::InteractionCsrf),
    ] {
        let token = SessionToken::new(part.into()).map_err(|_| Error::InvalidRequest)?;
        let bytes: [u8; 32] = stored
            .as_slice()
            .try_into()
            .map_err(|_| Error::Unavailable)?;
        if !protector.verify(
            context(proof.directory, proof.id, purpose),
            &token,
            &TokenVerifier::from_bytes(bytes),
        ) {
            return Err(Error::InvalidRequest);
        }
    }
    let client =
        crate::client_store::client(tx, proof.directory, IdentityId::from_uuid(row.client_id))
            .await
            .map_err(|_| Error::InvalidRequest)?;
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM identity_directories WHERE id=$1 AND status='active')",
    )
    .bind(proof.directory.as_uuid())
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| Error::Unavailable)?;
    if !active
        || !client.settings.enabled
        || !client.settings.authorization_code
        || client.revision != row.client_revision as u64
        || !client.settings.redirect_uris.contains(&row.redirect_uri)
    {
        return Err(Error::InvalidRequest);
    }
    if let Some(snapshot) = &row.provider_snapshot {
        crate::provider_consent::validate(tx, proof.directory, row.client_id, snapshot).await?;
    }
    Ok(row)
}
impl BrowserInteractions for PgSigningStore {
    async fn begin_authorization(&self, request: BeginAuthorization) -> Result<String, Error> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
        let ui = self.ui_origin().ok_or(Error::Unavailable)?;
        if request.scope.len() > 8192
            || request.state.as_ref().is_some_and(|s| s.len() > 2048)
            || request
                .nonce
                .as_ref()
                .is_some_and(|s| s.is_empty() || s.len() > 512)
            || request.challenge.len() != 43
            || B64.decode(&request.challenge).is_err()
        {
            return Err(Error::InvalidRequest);
        }
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let client = crate::client_store::client(&mut tx, request.directory, request.client)
            .await
            .map_err(|_| Error::InvalidRequest)?;
        let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM identity_directories d JOIN customer_signing_keys k ON k.identity_directory_id=d.id WHERE d.id=$1 AND d.status='active' AND k.status='active')").bind(request.directory.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if !active
            || !client.settings.enabled
            || !client.settings.authorization_code
            || !client
                .settings
                .redirect_uris
                .contains(&request.redirect_uri)
        {
            return Err(Error::InvalidRequest);
        }
        if client.settings.require_organization != request.organization.is_some() {
            return Err(Error::InvalidRequest);
        }
        if let Some(org) = request.organization {
            let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_organizations WHERE identity_directory_id=$1 AND id=$2 AND enabled)").bind(request.directory.as_uuid()).bind(org.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !exists {
                return Err(Error::InvalidRequest);
            }
        }
        let names: Vec<_> = request.scope.split_ascii_whitespace().collect();
        if names.is_empty()
            || names.len() > 103
            || names.iter().collect::<std::collections::HashSet<_>>().len() != names.len()
        {
            return Err(Error::InvalidScope);
        }
        let allowed:Vec<(Uuid,Uuid,String,String)>=sqlx::query_as("SELECT s.id,r.id,r.audience,(r.slug || ':' || s.name) FROM customer_client_scopes cs JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(cs.identity_directory_id,cs.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE cs.identity_directory_id=$1 AND cs.client_id=$2 AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired LIMIT 101").bind(request.directory.as_uuid()).bind(request.client.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if allowed.len() > 100 {
            return Err(Error::Unavailable);
        }
        let mut oidc = Vec::new();
        let mut scopes = Vec::new();
        for name in names {
            if ["openid", "profile", "email"].contains(&name) {
                if !client.settings.oidc_scopes.iter().any(|s| s == name) {
                    return Err(Error::InvalidScope);
                }
                oidc.push(name.to_owned());
            } else {
                let row = allowed
                    .iter()
                    .find(|row| row.3 == name)
                    .ok_or(Error::InvalidScope)?;
                scopes.push(ScopeSnapshot {
                    id: row.0,
                    resource: row.1,
                    audience: row.2.clone(),
                    name: row.3.clone(),
                });
            }
        }
        if !oidc.is_empty() && !oidc.iter().any(|s| s == "openid") {
            return Err(Error::InvalidScope);
        }
        let provider_snapshot = match (&request.resource, request.connector) {
            (None, None) if request.provider_scope.is_none() => None,
            (Some(resource), Some(connector)) => {
                let snapshot = crate::provider_consent::current(
                    &mut tx,
                    request.directory,
                    *request.client.as_uuid(),
                    *connector.as_uuid(),
                    request
                        .provider_scope
                        .as_deref()
                        .ok_or(Error::InvalidScope)?,
                )
                .await?;
                let issuer: String =
                    sqlx::query_scalar("SELECT issuer FROM identity_directories WHERE id=$1")
                        .bind(request.directory.as_uuid())
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|_| Error::Unavailable)?;
                if resource != &format!("{issuer}/provider-authorizations")
                    || connector.as_uuid() != &snapshot.connector_id
                    || !scopes.is_empty()
                    || !oidc.iter().any(|s| s == "openid")
                {
                    return Err(Error::InvalidScope);
                }
                Some(snapshot)
            }
            _ => return Err(Error::InvalidRequest),
        };
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_oauth_interactions WHERE expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint AND NOT consumed").fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 10000 {
            return Err(Error::Unavailable);
        }
        let id = IdentityId::from_uuid(Uuid::new_v4());
        let protector = self.identities.protector(IdentityScope::Application {
            directory_id: request.directory,
        });
        let binding = protector.generate().map_err(|_| Error::Unavailable)?;
        let csrf = protector.generate().map_err(|_| Error::Unavailable)?;
        let binding_verifier = protector.derive(
            context(request.directory, id, TokenPurpose::Interaction),
            &binding,
        );
        let csrf_verifier = protector.derive(
            context(request.directory, id, TokenPurpose::InteractionCsrf),
            &csrf,
        );
        let ids: Vec<_> = scopes.iter().map(|s| s.id).collect();
        sqlx::query("INSERT INTO customer_oauth_interactions(identity_directory_id,id,client_id,client_revision,binding_verifier,csrf_verifier,redirect_uri,state,nonce,pkce_challenge,scope_ids,scope_snapshot,oidc_scopes,expires_at_seconds,organization_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)").bind(request.directory.as_uuid()).bind(id.as_uuid()).bind(request.client.as_uuid()).bind(client.revision as i64).bind(binding_verifier.expose_bytes().as_slice()).bind(csrf_verifier.expose_bytes().as_slice()).bind(&request.redirect_uri).bind(&request.state).bind(&request.nonce).bind(&request.challenge).bind(&ids).bind(sqlx::types::Json(&scopes)).bind(&oidc).bind(jiff::Timestamp::now().as_second()+600).bind(request.organization.map(|i|*i.as_uuid())).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if let Some(snapshot) = &provider_snapshot {
            sqlx::query("UPDATE customer_oauth_interactions SET connector_id=$3,provider_snapshot=$4 WHERE identity_directory_id=$1 AND id=$2").bind(request.directory.as_uuid()).bind(id.as_uuid()).bind(snapshot.connector_id).bind(sqlx::types::Json(snapshot)).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,action,target_id) VALUES($1,$2,$3,'interaction.started',$4)").bind(request.directory.as_uuid()).bind(Uuid::new_v4()).bind(request.client.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut redirect =
            url::Url::parse(&format!("{ui}/authorize")).map_err(|_| Error::Unavailable)?;
        redirect
            .query_pairs_mut()
            .append_pair(
                "identity_directory_id",
                &request.directory.as_uuid().to_string(),
            )
            .append_pair(
                "interaction",
                &format!(
                    "{}.{}.{}",
                    id.as_uuid(),
                    binding.expose_secret(),
                    csrf.expose_secret()
                ),
            );
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(redirect.into())
    }
    async fn interaction(&self, proof: InteractionProof<'_>) -> Result<InteractionView, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row = load(self, &mut tx, &proof).await?;
        let client = crate::client_store::client(
            &mut tx,
            proof.directory,
            IdentityId::from_uuid(row.client_id),
        )
        .await
        .map_err(|_| Error::InvalidRequest)?;
        let mut scopes: Vec<_> = row.scope_snapshot.iter().map(|s| s.name.clone()).collect();
        scopes.extend(row.oidc_scopes);
        let delegation = if let Some(snapshot) = &row.provider_snapshot {
            if let Some(session) = row.session_id {
                crate::session_evidence::validate(&mut tx, proof.directory, session).await?;
            }
            Some(
                crate::provider_consent::view(&mut tx, proof.directory, snapshot, row.user_id)
                    .await?,
            )
        } else {
            None
        };
        let passkey_required:bool=sqlx::query_scalar("SELECT passkey_required FROM customer_clients WHERE identity_directory_id=$1 AND id=$2").bind(proof.directory.as_uuid()).bind(row.client_id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(InteractionView {
            passkey_required,
            delegation,
            organization_id: row.organization_id.map(IdentityId::from_uuid),
            client_name: client.settings.name,
            redirect_uri: row.redirect_uri,
            scopes,
            authenticated: row.user_id.is_some(),
        })
    }
    async fn authentication_eligibility(
        &self,
        proof: InteractionProof<'_>,
        session: &SessionToken,
    ) -> Result<AuthenticationEligibility, Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row = load(self, &mut tx, &proof).await?;
        let actor = self
            .identities
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: proof.directory,
                },
                session,
                false,
            )
            .await
            .map_err(|_| Error::InvalidGrant)?;
        let required:bool=sqlx::query_scalar("SELECT passkey_required FROM customer_clients WHERE identity_directory_id=$1 AND id=$2").bind(proof.directory.as_uuid()).bind(row.client_id).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (evidence, valid) =
            crate::session_evidence::evidence(&mut tx, proof.directory, actor.id)
                .await
                .map_err(|_| Error::Unavailable)?;
        if !valid {
            return Err(Error::InvalidGrant);
        }
        if required
            && !matches!(
                evidence,
                identity_core_domain::session::AuthenticationEvidence::Passkey { .. }
            )
        {
            if row.session_id.is_some_and(|id| id != actor.id)
                || row.user_id.is_some_and(|id| id != actor.owner)
            {
                return Err(Error::InvalidRequest);
            }
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(AuthenticationEligibility::PasskeyRequired);
        }

        if row.session_id.is_some_and(|id| id != actor.id)
            || row.user_id.is_some_and(|id| id != actor.owner)
        {
            return Err(Error::InvalidRequest);
        }
        let result = if row.provider_snapshot.is_some()
            && jiff::Timestamp::now().as_second() - actor.created > 300
        {
            if row.session_id.is_none() {
                AuthenticationEligibility::ReauthenticationRequired
            } else {
                let mut redirect =
                    url::Url::parse(&row.redirect_uri).map_err(|_| Error::Unavailable)?;
                redirect
                    .query_pairs_mut()
                    .append_pair("error", "login_required");
                if let Some(state) = &row.state {
                    redirect.query_pairs_mut().append_pair("state", state);
                }
                sqlx::query("UPDATE customer_oauth_interactions SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2")
                  .bind(proof.directory.as_uuid()).bind(proof.id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'interaction.authentication_expired',$5)")
                  .bind(proof.directory.as_uuid()).bind(Uuid::new_v4()).bind(row.client_id).bind(actor.owner).bind(proof.id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
                AuthenticationEligibility::RestartRequired {
                    redirect_uri: redirect.into(),
                }
            }
        } else if row.provider_snapshot.as_ref().is_some_and(|snapshot| {
            jiff::Timestamp::now().as_second() + i64::from(snapshot.authorization_duration_seconds)
                > actor.expires
        }) {
            AuthenticationEligibility::DurationUnavailable
        } else {
            AuthenticationEligibility::Ready
        };
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(result)
    }
    async fn authenticate_interaction(
        &self,
        proof: InteractionProof<'_>,
        session: &SessionToken,
    ) -> Result<(), Error> {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row = load(self, &mut tx, &proof).await?;
        let actor = self
            .identities
            .actor(
                &mut tx,
                IdentityScope::Application {
                    directory_id: proof.directory,
                },
                session,
                false,
            )
            .await
            .map_err(|_| Error::InvalidRequest)?;
        crate::session_evidence::validate_client(&mut tx, proof.directory, row.client_id, actor.id)
            .await?;
        if row.session_id.is_some_and(|id| id != actor.id)
            || row.user_id.is_some_and(|id| id != actor.owner)
        {
            return Err(Error::InvalidRequest);
        }
        if row.provider_snapshot.is_some()
            && jiff::Timestamp::now().as_second() - actor.created > 300
        {
            return Err(Error::InvalidGrant);
        }
        let binding = if let Some(org) = row.organization_id {
            Some(
                crate::organization_protocol::membership(
                    &mut tx,
                    proof.directory,
                    org,
                    actor.owner,
                )
                .await?,
            )
        } else {
            None
        };
        if row.session_id.is_some()
            && binding != row.membership_revision.zip(row.organization_revision)
        {
            return Err(Error::InvalidGrant);
        }
        sqlx::query("UPDATE customer_oauth_interactions SET user_id=$3,session_id=$4,membership_revision=$5,organization_revision=$6,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(proof.directory.as_uuid()).bind(proof.id.as_uuid()).bind(actor.owner).bind(actor.id).bind(binding.map(|b|b.0)).bind(binding.map(|b|b.1)).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'interaction.authenticated',$5)").bind(proof.directory.as_uuid()).bind(Uuid::new_v4()).bind(row.client_id).bind(actor.owner).bind(proof.id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
    async fn consent(
        &self,
        proof: InteractionProof<'_>,
        session: &SessionToken,
        decision: ConsentDecision,
    ) -> Result<String, Error> {
        let approve = decision.approve;
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let row = load(self, &mut tx, &proof).await?;
        let scope = IdentityScope::Application {
            directory_id: proof.directory,
        };
        let actor = self
            .identities
            .actor(&mut tx, scope, session, false)
            .await
            .map_err(|_| Error::InvalidRequest)?;
        crate::session_evidence::validate_client(&mut tx, proof.directory, row.client_id, actor.id)
            .await?;
        if row.session_id != Some(actor.id) || row.user_id != Some(actor.owner) {
            return Err(Error::InvalidRequest);
        }
        if let Some(org) = row.organization_id
            && Some(
                crate::organization_protocol::membership(
                    &mut tx,
                    proof.directory,
                    org,
                    actor.owner,
                )
                .await?,
            ) != row.membership_revision.zip(row.organization_revision)
        {
            return Err(Error::InvalidGrant);
        }
        let mut redirect = url::Url::parse(&row.redirect_uri).map_err(|_| Error::Unavailable)?;
        if approve {
            let authority = crate::authority_store::resolve(
                &mut tx,
                proof.directory,
                IdentityId::from_uuid(actor.owner),
                IdentityId::from_uuid(row.client_id),
            )
            .await
            .map_err(|_| Error::InvalidScope)?;
            let ids: Vec<_> = row
                .scope_snapshot
                .iter()
                .map(|s| IdentityId::from_uuid(s.id))
                .collect();
            let approved = authority
                .authorize_requested(&ids)
                .map_err(|_| Error::InvalidScope)?;
            if !row
                .scope_snapshot
                .iter()
                .all(|old| approved.iter().any(|current| old.matches(current)))
            {
                return Err(Error::InvalidScope);
            }
            if row.provider_snapshot.is_some()
                && jiff::Timestamp::now().as_second() - actor.created > 300
            {
                return Err(Error::InvalidGrant);
            }
            if row.provider_snapshot.is_none()
                && (decision.connection.is_some()
                    || decision.generation.is_some()
                    || decision.duration_seconds.is_some()
                    || decision.call_limit.is_some())
            {
                return Err(Error::InvalidRequest);
            }
            let grant = Uuid::new_v4();
            let code = IdentityId::from_uuid(Uuid::new_v4());
            let now = jiff::Timestamp::now().as_second();
            let expires = if let Some(snapshot) = &row.provider_snapshot {
                let duration = match crate::provider_consent::lifetime(snapshot, &decision) {
                    Ok(duration) => duration,
                    Err(error) => {
                        crate::provider_consent::rejected(
                            &mut tx,
                            proof.directory,
                            row.client_id,
                            actor.owner,
                            *proof.id.as_uuid(),
                            snapshot,
                            "invalid_duration",
                        )
                        .await?;
                        tx.commit().await.map_err(|_| Error::Unavailable)?;
                        return Err(error);
                    }
                };
                let requested = now
                    .checked_add(i64::from(duration))
                    .ok_or(Error::InvalidRequest)?;
                if requested > actor.expires {
                    crate::provider_consent::rejected(
                        &mut tx,
                        proof.directory,
                        row.client_id,
                        actor.owner,
                        *proof.id.as_uuid(),
                        snapshot,
                        "duration_exceeds_session",
                    )
                    .await?;
                    tx.commit().await.map_err(|_| Error::Unavailable)?;
                    return Err(Error::DurationUnavailable);
                }
                requested
            } else {
                actor.expires.min(now + 2592000)
            };
            let protector = self.identities.protector(scope);
            let token = protector.generate().map_err(|_| Error::Unavailable)?;
            let verifier = protector.derive(
                context(proof.directory, code, TokenPurpose::AuthorizationCode),
                &token,
            );
            sqlx::query("INSERT INTO customer_oauth_grants(identity_directory_id,id,client_id,user_id,session_id,security_revision,oidc_scopes,nonce,expires_at_seconds,organization_id,membership_revision,organization_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)").bind(proof.directory.as_uuid()).bind(grant).bind(row.client_id).bind(actor.owner).bind(actor.id).bind(actor.current_revision).bind(&row.oidc_scopes).bind(&row.nonce).bind(expires).bind(row.organization_id).bind(row.membership_revision).bind(row.organization_revision).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            for item in &row.scope_snapshot.0 {
                sqlx::query("INSERT INTO customer_oauth_grant_scopes(identity_directory_id,grant_id,scope_id,resource_id,audience,qualified_name) VALUES($1,$2,$3,$4,$5,$6)").bind(proof.directory.as_uuid()).bind(grant).bind(item.id).bind(item.resource).bind(&item.audience).bind(&item.name).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            }
            if let Some(snapshot) = &row.provider_snapshot {
                crate::provider_consent::finalize(
                    &mut tx,
                    proof.directory,
                    row.client_id,
                    actor.owner,
                    actor.current_revision,
                    grant,
                    snapshot,
                    &decision,
                    expires,
                )
                .await?;
            }
            sqlx::query("INSERT INTO customer_oauth_codes(identity_directory_id,id,grant_id,client_id,verifier,redirect_uri,pkce_challenge,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8)").bind(proof.directory.as_uuid()).bind(code.as_uuid()).bind(grant).bind(row.client_id).bind(verifier.expose_bytes().as_slice()).bind(&row.redirect_uri).bind(&row.pkce_challenge).bind(now+120).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            redirect.query_pairs_mut().append_pair(
                "code",
                &format!("{}.{}", code.as_uuid(), token.expose_secret()),
            );
        } else {
            redirect
                .query_pairs_mut()
                .append_pair("error", "access_denied");
        }
        if !approve && let Some(snapshot) = &row.provider_snapshot {
            sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id,delegation_details) VALUES($1,$2,$3,$4,'provider_authorization.denied',$5,$6)")
              .bind(proof.directory.as_uuid()).bind(Uuid::new_v4()).bind(row.client_id).bind(actor.owner).bind(proof.id.as_uuid())
              .bind(serde_json::json!({"connector_id":snapshot.connector_id,"scopes":snapshot.provider_scopes,"authorization_duration_seconds":snapshot.authorization_duration_seconds,"outcome":"denied"}))
              .execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        if let Some(state) = &row.state {
            redirect.query_pairs_mut().append_pair("state", state);
        }
        sqlx::query("INSERT INTO customer_oauth_consents(identity_directory_id,id,interaction_id,client_id,user_id,session_id,approved) VALUES($1,$2,$3,$4,$5,$6,$7)").bind(proof.directory.as_uuid()).bind(Uuid::new_v4()).bind(proof.id.as_uuid()).bind(row.client_id).bind(actor.owner).bind(actor.id).bind(approve).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("UPDATE customer_oauth_interactions SET consumed=true,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2").bind(proof.directory.as_uuid()).bind(proof.id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_protocol_audit(identity_directory_id,id,client_id,user_id,action,target_id) VALUES($1,$2,$3,$4,'interaction.consent_completed',$5)").bind(proof.directory.as_uuid()).bind(Uuid::new_v4()).bind(row.client_id).bind(actor.owner).bind(proof.id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(redirect.into())
    }
}
