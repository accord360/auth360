//! Recent-customer, one-use personal connection consent; no agent grants are created here.
use crate::{
    identity_store::{PgIdentityStore, audit},
    vault_store::{BorrowedEnvelope, PRODUCT, connector_context, disconnect_in_transaction},
};
use customer_identity_application::{
    administration::AdministrationError as Error,
    connection::{ConnectionAuthorization, ConnectionCallback, ConnectionRedirect},
};
use identity_core_adapters::vault_envelope::{ConnectionSecretKind as Kind, VaultEnvelope};
use identity_core_application::{
    ports::{
        envelope::SecretEnvelope,
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
    vault::{ConnectExchange, ConnectionProvider, ProviderSecret, VaultContext},
};
use identity_core_domain::{
    delegation::{ConnectionId, DelegationContext},
    identity::{IdentityDirectoryId, IdentityId, IdentityRef, IdentityScope},
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Product composition supplies immutable deployment identity, custody and provider transport.
pub struct PgConnectionAuthorization<E, P> {
    /// Explicit account-level reconnect combines existing permission sets once.
    pub reconnect_account: bool,
    /// Separate Google identity-only email confirmation; never broadens stored access.
    pub account_label_only: bool,
    /// Optional exact provider-scope request selected before consent.
    pub requested_scopes: Option<Vec<String>>,
    /// Customer-only identity persistence.
    pub identities: PgIdentityStore,
    /// Independent connection custody.
    pub envelope: E,
    /// Fixed-destination provider implementation or controlled test fixture.
    pub provider: P,
    /// Persisted immutable deployment namespace.
    pub deployment: Uuid,
    /// Validated deployment UI origin, never taken from request headers.
    pub ui_origin: String,
}
#[derive(Serialize, Deserialize)]
struct Proof {
    #[serde(default)]
    account_targets: Vec<AccountTarget>,
    #[serde(default)]
    account_label_only: bool,
    #[serde(default)]
    requested_scopes: Vec<String>,
    nonce: String,
    verifier: String,
    callback: String,
    reconnect: Option<Uuid>,
    generation: Option<i64>,
    directory_revision: i64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, sqlx::FromRow)]
struct AccountTarget {
    id: Uuid,
    generation: i64,
    revision: i64,
    status: String,
    scopes: Vec<String>,
}
async fn account_targets(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    owner: Uuid,
    connector: IdentityId,
    anchor: Uuid,
) -> Result<Vec<AccountTarget>, Error> {
    let rows: Vec<AccountTarget> = sqlx::query_as("SELECT c.id,c.consent_generation AS generation,c.revision,c.status,c.consent_scopes AS scopes FROM customer_connections c JOIN customer_connections selected ON selected.identity_directory_id=c.identity_directory_id AND selected.user_id=c.user_id AND selected.connector_id=c.connector_id AND selected.upstream_subject=c.upstream_subject WHERE c.identity_directory_id=$1 AND c.user_id=$2 AND c.connector_id=$3 AND selected.id=$4 ORDER BY c.id LIMIT 11 FOR UPDATE OF c")
        .bind(directory.as_uuid()).bind(owner).bind(connector.as_uuid()).bind(anchor)
        .fetch_all(&mut **tx).await.map_err(|_| Error::Unavailable)?;
    if rows.is_empty()
        || rows.len() > 10
        || rows.iter().any(|r| {
            !matches!(
                r.status.as_str(),
                "ready" | "reconnect_required" | "disconnected"
            )
        })
    {
        return Err(Error::Invalid);
    }
    Ok(rows)
}
#[derive(sqlx::FromRow)]
struct Pending {
    user_id: Uuid,
    session_id: Uuid,
    connector_revision: i64,
    state_verifier: Vec<u8>,
    browser_verifier: Vec<u8>,
    proof_ciphertext: Vec<u8>,
}
fn context(
    deployment: Uuid,
    directory: IdentityDirectoryId,
    owner: Uuid,
    record: Uuid,
    generation: u64,
) -> VaultContext {
    VaultContext {
        owner: DelegationContext {
            product: PRODUCT,
            deployment,
            owner: IdentityRef::new(
                IdentityId::from_uuid(owner),
                IdentityScope::Application {
                    directory_id: directory,
                },
            ),
        },
        connection: ConnectionId::from_uuid(record),
        generation,
    }
}
fn token_context(directory: IdentityDirectoryId, id: Uuid, purpose: TokenPurpose) -> TokenContext {
    TokenContext {
        scope: IdentityScope::Application {
            directory_id: directory,
        },
        subject: IdentityId::from_uuid(id),
        purpose,
    }
}
async fn enabled(
    tx: &mut Transaction<'_, Postgres>,
    directory: IdentityDirectoryId,
    connector: IdentityId,
) -> Result<(String, Vec<u8>, i64, i64), Error> {
    sqlx::query_as("SELECT c.client_id,c.secret_ciphertext,c.revision,d.revision FROM customer_connector_registrations c JOIN identity_directories d ON d.id=c.identity_directory_id WHERE c.identity_directory_id=$1 AND c.id=$2 AND c.enabled AND c.secret_ciphertext IS NOT NULL AND d.status='active' AND d.allow_agent_delegation FOR UPDATE OF c,d")
        .bind(directory.as_uuid()).bind(connector.as_uuid()).fetch_optional(&mut **tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Forbidden)
}
impl<E: SecretEnvelope, P: ConnectionProvider> PgConnectionAuthorization<E, P> {
    fn callback(&self, directory: IdentityDirectoryId, connector: IdentityId) -> String {
        format!(
            "{}/v1/identity-directories/{}/connections/{}/callback",
            self.ui_origin,
            directory.as_uuid(),
            connector.as_uuid()
        )
    }
}
impl<E: SecretEnvelope, P: ConnectionProvider> ConnectionAuthorization
    for PgConnectionAuthorization<E, P>
{
    async fn start_connection(
        &self,
        directory: IdentityDirectoryId,
        connector: IdentityId,
        session: &SessionToken,
        mut reconnect: Option<IdentityId>,
    ) -> Result<ConnectionRedirect, Error> {
        let scope = IdentityScope::Application {
            directory_id: directory,
        };
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = self
            .identities
            .actor(&mut tx, scope, session, false)
            .await?;
        let now = jiff::Timestamp::now().as_second();
        if actor.created < now - 300 {
            return Err(Error::Unauthenticated);
        }
        let (client, _, revision, directory_revision) =
            enabled(&mut tx, directory, connector).await?;
        let targets = if self.reconnect_account {
            if self.account_label_only || self.requested_scopes.is_some() {
                return Err(Error::Invalid);
            }
            account_targets(
                &mut tx,
                directory,
                actor.owner,
                connector,
                *reconnect.ok_or(Error::Invalid)?.as_uuid(),
            )
            .await?
        } else {
            Vec::new()
        };
        let combined_scopes = if targets.is_empty() {
            None
        } else {
            let has_active = targets.iter().any(|target| target.status != "disconnected");
            let values: Vec<String> = targets
                .iter()
                .filter(|target| !has_active || target.status != "disconnected")
                .flat_map(|r| r.scopes.clone())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let combined = identity_core_domain::provider_scope::ProviderScopes::new(values)
                .map_err(|_| Error::Invalid)?
                .values();
            reconnect = targets
                .iter()
                .find(|r| r.scopes == combined)
                .map(|existing| IdentityId::from_uuid(existing.id));
            Some(combined)
        };
        let generation = if let Some(id) = reconnect {
            Some(sqlx::query_scalar::<_,i64>("SELECT consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND connector_id=$4")
                .bind(directory.as_uuid()).bind(id.as_uuid()).bind(actor.owner).bind(connector.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?)
        } else {
            None
        };
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_connection_transactions WHERE identity_directory_id=$1 AND user_id=$2 AND NOT consumed AND expires_at_seconds>$3").bind(directory.as_uuid()).bind(actor.owner).bind(now).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 10 {
            return Err(Error::Unavailable);
        }
        let protector = self.identities.protector(scope);
        let state = protector.generate().map_err(|_| Error::Unavailable)?;
        let browser = protector.generate().map_err(|_| Error::Unavailable)?;
        let nonce = protector.generate().map_err(|_| Error::Unavailable)?;
        let verifier = protector.generate().map_err(|_| Error::Unavailable)?;
        let id = Uuid::new_v4();
        let catalog: Vec<String> = sqlx::query_scalar("SELECT required_scopes FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(connector.as_uuid()).fetch_one(&mut *tx).await.map_err(|_| Error::Unavailable)?;
        let reconnect_scopes: Option<Vec<String>> = if let Some(id) = reconnect {
            Some(sqlx::query_scalar("SELECT consent_scopes FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND connector_id=$4").bind(directory.as_uuid()).bind(id.as_uuid()).bind(actor.owner).bind(connector.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?)
        } else {
            None
        };
        if self.account_label_only {
            let kind: String = sqlx::query_scalar("SELECT kind FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2")
                .bind(directory.as_uuid()).bind(connector.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if reconnect.is_none()
                || self.requested_scopes.is_some()
                || !matches!(kind.as_str(), "google_calendar" | "google_gmail")
            {
                return Err(Error::Invalid);
            }
        }
        let requested = self
            .requested_scopes
            .clone()
            .or(combined_scopes)
            .or_else(|| reconnect_scopes.clone())
            .unwrap_or_else(|| catalog.clone());
        let requested = if self.account_label_only {
            vec!["email".to_owned(), "openid".to_owned()]
        } else {
            requested
        };
        if !self.account_label_only
            && !self.reconnect_account
            && reconnect_scopes
                .as_ref()
                .is_some_and(|scopes| scopes != &requested)
        {
            return Err(Error::Invalid);
        }

        let requested = identity_core_domain::provider_scope::ProviderScopes::new(requested)
            .map_err(|_| Error::Invalid)?;
        let allowed = identity_core_domain::provider_scope::ProviderScopes::new(catalog)
            .map_err(|_| Error::Unavailable)?;
        if !self.account_label_only && !requested.is_subset_of(&allowed) {
            return Err(Error::Invalid);
        }
        let payload = Proof {
            account_targets: targets,
            account_label_only: self.account_label_only,
            requested_scopes: requested.values(),
            nonce: nonce.expose_secret().into(),
            verifier: verifier.expose_secret().into(),
            callback: self.callback(directory, connector),
            reconnect: reconnect.map(|v| *v.as_uuid()),
            generation,
            directory_revision,
        };
        let vault = VaultEnvelope::new(BorrowedEnvelope(&self.envelope));
        let encrypted = vault
            .seal(
                context(self.deployment, directory, actor.owner, id, 1),
                Kind::State,
                &serde_json::to_vec(&payload).map_err(|_| Error::Unavailable)?,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        let state_hash = protector.derive(
            token_context(directory, id, TokenPurpose::ConnectionState),
            &state,
        );
        let browser_hash = protector.derive(
            token_context(directory, id, TokenPurpose::InteractionCsrf),
            &browser,
        );
        sqlx::query("INSERT INTO customer_connection_transactions(identity_directory_id,id,user_id,session_id,connector_id,connector_revision,state_verifier,browser_verifier,proof_ciphertext,expires_at_seconds) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(directory.as_uuid()).bind(id).bind(actor.owner).bind(actor.id).bind(connector.as_uuid()).bind(revision).bind(state_hash.expose_bytes().as_slice()).bind(browser_hash.expose_bytes().as_slice()).bind(encrypted).bind(now+300).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(Sha256::digest(payload.verifier.as_bytes()));
        let (kind, configuration, scopes):(String, Option<String>,Vec<String>)=sqlx::query_as("SELECT kind,configuration,required_scopes FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2").bind(directory.as_uuid()).bind(connector.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let mut config = if matches!(kind.as_str(), "google_calendar" | "google_gmail") {
            let mut scopes = scopes;
            if !scopes.iter().any(|s| s == "openid") {
                scopes.push("openid".into());
            }
            identity_core_adapters::oauth_connector::OAuthConfiguration::google(scopes)
                .map_err(|_| Error::Unavailable)?
        } else {
            serde_json::from_str::<identity_core_adapters::oauth_connector::OAuthConfiguration>(
                configuration.as_deref().ok_or(Error::Unavailable)?,
            )
            .map_err(|_| Error::Unavailable)?
        };
        config.scopes = payload.requested_scopes.clone();
        let state_value = format!("{id}.{}", state.expose_secret());
        let authorization_url = config
            .authorization(
                &client,
                &payload.callback,
                &state_value,
                &payload.nonce,
                &challenge,
            )
            .map_err(|_| Error::Unavailable)?;
        audit(&mut tx, scope, actor.owner, "connection.started", id, 1)
            .await
            .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(ConnectionRedirect {
            authorization_url,
            browser_proof: browser.expose_secret().into(),
        })
    }

    async fn complete_connection(
        &self,
        input: ConnectionCallback<'_>,
    ) -> Result<Option<IdentityId>, Error> {
        if input.state.len() > 256
            || input.browser_proof.len() > 256
            || input.code.is_some_and(|v| v.is_empty() || v.len() > 4096)
        {
            return Err(Error::Invalid);
        }
        let (id, state) = input.state.split_once('.').ok_or(Error::Unauthenticated)?;
        let id = Uuid::parse_str(id).map_err(|_| Error::Unauthenticated)?;
        let state = SessionToken::new(state.into()).map_err(|_| Error::Unauthenticated)?;
        let browser =
            SessionToken::new(input.browser_proof.into()).map_err(|_| Error::Unauthenticated)?;
        let scope = IdentityScope::Application {
            directory_id: input.directory,
        };
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = self
            .identities
            .actor(&mut tx, scope, input.session, false)
            .await?;
        let row:Pending=sqlx::query_as("SELECT user_id,session_id,connector_revision,state_verifier,browser_verifier,proof_ciphertext FROM customer_connection_transactions WHERE identity_directory_id=$1 AND id=$2 AND connector_id=$3 AND NOT consumed AND expires_at_seconds>floor(extract(epoch FROM clock_timestamp()))::bigint FOR UPDATE")
            .bind(input.directory.as_uuid()).bind(id).bind(input.connector.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Unauthenticated)?;
        if actor.owner != row.user_id || actor.id != row.session_id {
            return Err(Error::Unauthenticated);
        }
        let protector = self.identities.protector(scope);
        for (purpose, token, stored) in [
            (TokenPurpose::ConnectionState, &state, row.state_verifier),
            (
                TokenPurpose::InteractionCsrf,
                &browser,
                row.browser_verifier,
            ),
        ] {
            let verifier =
                TokenVerifier::from_bytes(stored.try_into().map_err(|_| Error::Unavailable)?);
            if !protector.verify(
                token_context(input.directory, id, purpose),
                token,
                &verifier,
            ) {
                return Err(Error::Unauthenticated);
            }
        }
        let vault = VaultEnvelope::new(BorrowedEnvelope(&self.envelope));
        let plain = vault
            .open(
                context(self.deployment, input.directory, actor.owner, id, 1),
                Kind::State,
                &row.proof_ciphertext,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        let proof: Proof = serde_json::from_slice(&plain).map_err(|_| Error::Unavailable)?;
        if proof.callback != self.callback(input.directory, input.connector) {
            return Err(Error::Unauthenticated);
        }
        sqlx::query("UPDATE customer_connection_transactions SET consumed=true WHERE identity_directory_id=$1 AND id=$2").bind(input.directory.as_uuid()).bind(id).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            scope,
            actor.owner,
            if input.code.is_some() {
                "connection.callback_consumed"
            } else {
                "connection.cancelled"
            },
            id,
            1,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        let configuration = enabled(&mut tx, input.directory, input.connector).await;
        // Proof consumption persists even if configuration changed. No callback retry after I/O.
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let Some(code) = input.code else {
            return Ok(None);
        };
        let (client, secret, revision, dir_revision) = configuration?;
        if revision != row.connector_revision || dir_revision != proof.directory_revision {
            return Err(Error::Conflict);
        }
        let client_secret = vault
            .open(
                connector_context(PRODUCT, self.deployment, scope, *input.connector.as_uuid()),
                Kind::Connector,
                &secret,
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        let result = self
            .provider
            .connect(ConnectExchange {
                client_id: client,
                client_secret: ProviderSecret::new(
                    String::from_utf8(client_secret).map_err(|_| Error::Unavailable)?,
                )
                .map_err(|_| Error::Unavailable)?,
                code: ProviderSecret::new(code.into()).map_err(|_| Error::Invalid)?,
                callback: proof.callback,
                verifier: ProviderSecret::new(proof.verifier).map_err(|_| Error::Unavailable)?,
                nonce: proof.nonce,
            })
            .await
            .map_err(|_| Error::Unavailable)?;
        let saved = async {
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let current = self
            .identities
            .actor(&mut tx, scope, input.session, false)
            .await?;
        let (_, _, revision, dir_revision) =
            enabled(&mut tx, input.directory, input.connector).await?;
        if current.owner != actor.owner
            || current.id != actor.id
            || revision != row.connector_revision
            || dir_revision != proof.directory_revision
        {
            return Err(Error::Conflict);
        }
        if !proof.account_targets.is_empty() {
            let anchor = proof.account_targets[0].id;
            let subject: String = sqlx::query_scalar("SELECT upstream_subject FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND connector_id=$4").bind(input.directory.as_uuid()).bind(anchor).bind(actor.owner).bind(input.connector.as_uuid()).fetch_one(&mut *tx).await.map_err(|_| Error::Unavailable)?;
            if subject != result.subject { return Err(Error::Conflict); }
            let current_targets = account_targets(&mut tx, input.directory, actor.owner, input.connector, anchor).await?;
            let actual = identity_core_domain::provider_scope::ProviderScopes::new(result.scopes.clone()).map_err(|_| Error::Invalid)?.values();
            if current_targets != proof.account_targets || !self.provider.reconnect_scopes_match(&proof.requested_scopes, &actual) {
                return Err(Error::Conflict);
            }
            for target in &proof.account_targets {
                if target.generation == i64::MAX { return Err(Error::Conflict); }
                if Some(target.id) == proof.reconnect { continue; }
                sqlx::query("UPDATE customer_provider_authorizations SET revoked=true,delivery_ciphertext=NULL WHERE identity_directory_id=$1 AND connection_id=$2")
                    .bind(input.directory.as_uuid()).bind(target.id).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
                sqlx::query("UPDATE customer_connections SET status='disconnected',consent_generation=consent_generation+1,revision=revision+1 WHERE identity_directory_id=$1 AND id=$2")
                    .bind(input.directory.as_uuid()).bind(target.id).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
                sqlx::query("DELETE FROM customer_connection_credentials WHERE identity_directory_id=$1 AND connection_id=$2")
                    .bind(input.directory.as_uuid()).bind(target.id).execute(&mut *tx).await.map_err(|_| Error::Unavailable)?;
                audit(&mut tx, scope, actor.owner, "connection.superseded", target.id, target.generation+1).await.map_err(|_| Error::Unavailable)?;
            }

        }
        if proof.account_label_only {
            let connection = proof.reconnect.ok_or(Error::Invalid)?;
            let email = result.account_email.as_deref().ok_or(Error::Unavailable)?;
            let current: Option<(String, i64)> = sqlx::query_as("SELECT upstream_subject,consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND connector_id=$4 FOR UPDATE")
                .bind(input.directory.as_uuid()).bind(connection).bind(actor.owner).bind(input.connector.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_| Error::Unavailable)?;
            if current != Some((result.subject.clone(), proof.generation.ok_or(Error::Invalid)?)) {
                return Err(Error::Conflict);
            }
            // These identity-only credentials are deliberately dropped. They never
            // replace a business token, refresh token, generation or app approval.
            sqlx::query("UPDATE customer_connections SET account_email=$5 WHERE identity_directory_id=$1 AND user_id=$2 AND connector_id=$3 AND upstream_subject=$4")
                .bind(input.directory.as_uuid()).bind(actor.owner).bind(input.connector.as_uuid()).bind(&result.subject).bind(email).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            audit(&mut tx, scope, actor.owner, "connection.account_label_confirmed", connection, proof.generation.unwrap_or(0)).await.map_err(|_|Error::Unavailable)?;
            tx.commit().await.map_err(|_|Error::Unavailable)?;
            return Ok(Some(IdentityId::from_uuid(connection)));
        }
        let (connection, generation) = if let Some(connection) = proof.reconnect {
            let (subject,generation):(String,i64)=sqlx::query_as("SELECT upstream_subject,consent_generation FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3 AND connector_id=$4 FOR UPDATE")
                .bind(input.directory.as_uuid()).bind(connection).bind(actor.owner).bind(input.connector.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
            if subject != result.subject
                || Some(generation) != proof.generation
                || generation == i64::MAX
            {
                return Err(Error::Conflict);
            }
            sqlx::query("UPDATE customer_provider_authorizations SET revoked=true,delivery_ciphertext=NULL WHERE identity_directory_id=$1 AND connection_id=$2").bind(input.directory.as_uuid()).bind(connection).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            sqlx::query("UPDATE customer_connections SET consent_generation=consent_generation+1,status='ready',revision=revision+1,granted_scopes=$3,upstream_revocation='none' WHERE identity_directory_id=$1 AND id=$2").bind(input.directory.as_uuid()).bind(connection).bind(&result.scopes).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            (connection, generation + 1)
        } else {
            let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_connections WHERE identity_directory_id=$1 AND user_id=$2 AND connector_id=$3 AND upstream_subject=$4 AND consent_scopes=$5)").bind(input.directory.as_uuid()).bind(actor.owner).bind(input.connector.as_uuid()).bind(&result.subject).bind(&proof.requested_scopes).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if exists {
                return Err(Error::Conflict);
            }
            let connection = Uuid::new_v4();
            sqlx::query("INSERT INTO customer_connections(identity_directory_id,id,user_id,connector_id,upstream_subject,granted_scopes,consent_scopes,status) VALUES($1,$2,$3,$4,$5,$6,$7,'ready')").bind(input.directory.as_uuid()).bind(connection).bind(actor.owner).bind(input.connector.as_uuid()).bind(&result.subject).bind(&result.scopes).bind(&proof.requested_scopes).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            (connection, 1)
        };
        if let Some(email) = &result.account_email {
            sqlx::query("UPDATE customer_connections SET account_email=$5 WHERE identity_directory_id=$1 AND user_id=$2 AND connector_id=$3 AND upstream_subject=$4")
                .bind(input.directory.as_uuid()).bind(actor.owner).bind(input.connector.as_uuid()).bind(&result.subject).bind(email).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        } else {
            // A combined consent can omit email claims. Retain only an unambiguous
            // provider-confirmed label for this same owner/configuration/subject.
            sqlx::query("UPDATE customer_connections c SET account_email=(SELECT CASE WHEN count(DISTINCT sibling.account_email)=1 THEN min(sibling.account_email) END FROM customer_connections sibling WHERE sibling.identity_directory_id=c.identity_directory_id AND sibling.user_id=c.user_id AND sibling.connector_id=c.connector_id AND sibling.upstream_subject=c.upstream_subject) WHERE c.identity_directory_id=$1 AND c.id=$2 AND c.account_email IS NULL")
                .bind(input.directory.as_uuid()).bind(connection).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        let ctx = context(
            self.deployment,
            input.directory,
            actor.owner,
            connection,
            generation as u64,
        );
        let refresh = result.credentials.refresh_token.as_ref().ok_or(Error::Invalid)?;
        if !(1..=86400).contains(&result.credentials.expires_in)
            || result.subject.is_empty()
            || result.subject.len() > 512
            || result.scopes.len() > 20
            || identity_core_domain::provider_scope::ProviderScopes::new(result.scopes.clone()).is_err()
        {
            return Err(Error::Invalid);
        }
        let access = vault
            .seal(
                ctx,
                Kind::Access,
                result.credentials.access_token.expose().as_bytes(),
            )
            .await
            .map_err(|_| Error::Unavailable)?;
        let refresh = vault
            .seal(ctx, Kind::Refresh, refresh.expose().as_bytes())
            .await
            .map_err(|_| Error::Unavailable)?;
        sqlx::query("INSERT INTO customer_connection_credentials(identity_directory_id,connection_id,user_id,generation,access_ciphertext,refresh_ciphertext,expires_at_seconds,state) VALUES($1,$2,$3,$4,$5,$6,$7,'ready') ON CONFLICT(identity_directory_id,connection_id) DO UPDATE SET generation=excluded.generation,access_ciphertext=excluded.access_ciphertext,refresh_ciphertext=excluded.refresh_ciphertext,expires_at_seconds=excluded.expires_at_seconds,state='ready',refresh_fence=customer_connection_credentials.refresh_fence+1,refresh_started_at=NULL")
            .bind(input.directory.as_uuid()).bind(connection).bind(actor.owner).bind(generation).bind(access).bind(refresh).bind(jiff::Timestamp::now().as_second()+i64::from(result.credentials.expires_in)).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        audit(
            &mut tx,
            scope,
            actor.owner,
            "connection.connected",
            connection,
            generation,
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(Some(IdentityId::from_uuid(connection)))
        }.await;
        if saved.is_err() {
            // No local authority was committed. Revoke the newly issued credential,
            // never replay the consumed authorization code to recover a failed save.
            let credential = result
                .credentials
                .refresh_token
                .as_ref()
                .unwrap_or(&result.credentials.access_token);
            let _ = self.provider.revoke(credential).await;
        }
        saved
    }
    async fn disconnect_connection(
        &self,
        directory: IdentityDirectoryId,
        session: &SessionToken,
        connection: IdentityId,
        revision: u64,
    ) -> Result<(), Error> {
        let scope = IdentityScope::Application {
            directory_id: directory,
        };
        let mut tx = self
            .identities
            .transaction()
            .await
            .map_err(|_| Error::Unavailable)?;
        let actor = self
            .identities
            .actor(&mut tx, scope, session, false)
            .await?;
        let (generation,current):(i64,i64)=sqlx::query_as("SELECT consent_generation,revision FROM customer_connections WHERE identity_directory_id=$1 AND id=$2 AND user_id=$3").bind(directory.as_uuid()).bind(connection.as_uuid()).bind(actor.owner).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::NotFound)?;
        if revision != current as u64 {
            return Err(Error::Conflict);
        }
        disconnect_in_transaction(
            &mut tx,
            context(
                self.deployment,
                directory,
                actor.owner,
                *connection.as_uuid(),
                generation as u64,
            ),
            *directory.as_uuid(),
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(())
    }
}
