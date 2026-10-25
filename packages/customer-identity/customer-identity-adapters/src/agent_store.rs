//! Scoped agent registration validates existing client/scope/connector relationships atomically.
use crate::{
    directory_store::{authorize_directory, directory_audit},
    identity_store::PgIdentityStore,
};
use customer_identity_application::{
    administration::{AdministrationError as Error, AdministratorContext},
    agent::*,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
use uuid::Uuid;
#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    name: String,
    client_id: Uuid,
    connector_id: Uuid,
    scope_id: Uuid,
    audience: String,
    action: String,
    enabled: bool,
    revision: i64,
    mapping_revision: i64,
}
impl Row {
    fn dto(self) -> Agent {
        Agent {
            id: IdentityId::from_uuid(self.id),
            name: self.name,
            client_id: IdentityId::from_uuid(self.client_id),
            connector_id: IdentityId::from_uuid(self.connector_id),
            scope_id: IdentityId::from_uuid(self.scope_id),
            audience: self.audience,
            action: self.action,
            enabled: self.enabled,
            revision: self.revision as u64,
            mapping_revision: self.mapping_revision as u64,
        }
    }
}
const FIELDS: &str =
    "id,name,client_id,connector_id,scope_id,audience,action,enabled,revision,mapping_revision";
impl Agents for PgIdentityStore {
    async fn agent_choices(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
    ) -> Result<AgentChoices, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "agents.write").await?;
        let mut groups = Vec::new();
        for query in [
            "SELECT id,name FROM customer_clients WHERE identity_directory_id=$1 AND enabled AND NOT retired AND authentication='client_secret_basic' AND authorization_code AND NOT client_credentials AND secret_verifier IS NOT NULL ORDER BY name,id LIMIT 100",
            "SELECT id,name FROM customer_connector_registrations WHERE identity_directory_id=$1 AND enabled AND secret_ciphertext IS NOT NULL ORDER BY name,id LIMIT 100",
            "SELECT s.id,r.slug||':'||s.name AS name FROM customer_resource_scopes s JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) WHERE s.identity_directory_id=$1 AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired ORDER BY name,s.id LIMIT 100",
        ] {
            let rows: Vec<(Uuid, String)> = sqlx::query_as(query)
                .bind(directory.as_uuid())
                .fetch_all(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
            groups.push(
                rows.into_iter()
                    .map(|(id, name)| AgentChoice {
                        id: IdentityId::from_uuid(id),
                        name,
                    })
                    .collect(),
            );
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        let scopes = groups.pop().unwrap_or_default();
        let connectors = groups.pop().unwrap_or_default();
        let clients = groups.pop().unwrap_or_default();
        Ok(AgentChoices {
            clients,
            connectors,
            scopes,
        })
    }

    async fn agents(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
    ) -> Result<Vec<Agent>, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "agents.read").await?;
        let rows:Vec<Row>=sqlx::query_as(&format!("SELECT {FIELDS} FROM customer_agents WHERE identity_directory_id=$1 AND NOT retired ORDER BY id LIMIT 101")).bind(directory.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if rows.len() > 100 {
            return Err(Error::Unavailable);
        }
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows.into_iter().map(Row::dto).collect())
    }
    async fn agent(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: IdentityId,
    ) -> Result<Agent, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "agents.read").await?;
        let row: Row = sqlx::query_as(&format!(
            "SELECT {FIELDS} FROM customer_agents WHERE identity_directory_id=$1 AND id=$2"
        ))
        .bind(directory.as_uuid())
        .bind(id.as_uuid())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::NotFound)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
    async fn configure_agent(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        id: Option<IdentityId>,
        input: ConfigureAgent,
    ) -> Result<Agent, Error> {
        if input.name.trim().is_empty()
            || input.name.chars().count() > 120
            || input.name.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "agents.write").await?;
        if let Some(id) = id {
            let retired: bool = sqlx::query_scalar(
                "SELECT retired FROM customer_agents WHERE identity_directory_id=$1 AND id=$2",
            )
            .bind(directory.as_uuid())
            .bind(id.as_uuid())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::NotFound)?;
            if retired {
                return Err(Error::Conflict);
            }
        }
        // Disabling remains possible even when dependencies have since become ineligible.
        if let Some(id) = id
            && !input.enabled
        {
            let revision = input
                .expected_revision
                .and_then(|v| i64::try_from(v).ok())
                .ok_or(Error::Invalid)?;
            let row: Row=sqlx::query_as(&format!("UPDATE customer_agents SET name=$3,enabled=false,revision=revision+1,mapping_revision=mapping_revision+1 WHERE identity_directory_id=$1 AND id=$2 AND revision=$4 AND client_id=$5 AND connector_id=$6 AND scope_id=$7 RETURNING {FIELDS}"))
                .bind(directory.as_uuid()).bind(id.as_uuid()).bind(input.name.trim()).bind(revision).bind(input.client_id.as_uuid()).bind(input.connector_id.as_uuid()).bind(input.scope_id.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Conflict)?;
            sqlx::query("UPDATE customer_agent_grants SET revoked=true WHERE identity_directory_id=$1 AND agent_id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            directory_audit(
                &mut tx,
                actor,
                *directory.as_uuid(),
                "agent.disabled",
                *id.as_uuid(),
                row.revision,
            )
            .await?;
            tx.commit().await.map_err(|_| Error::Unavailable)?;
            return Ok(row.dto());
        }
        // Registration can only reference scope authority already configured on an eligible client.
        let audience:Option<String>=sqlx::query_scalar("SELECT r.audience FROM customer_clients c JOIN customer_client_scopes m ON (m.identity_directory_id,m.client_id)=(c.identity_directory_id,c.id) JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(m.identity_directory_id,m.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) JOIN customer_connector_registrations p ON p.identity_directory_id=c.identity_directory_id AND p.id=$4 WHERE c.identity_directory_id=$1 AND c.id=$2 AND s.id=$3 AND c.authentication='client_secret_basic' AND c.authorization_code AND NOT c.client_credentials AND c.require_pkce AND c.enabled AND NOT c.retired AND c.secret_verifier IS NOT NULL AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired AND p.enabled AND p.secret_ciphertext IS NOT NULL")
            .bind(directory.as_uuid()).bind(input.client_id.as_uuid()).bind(input.scope_id.as_uuid()).bind(input.connector_id.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let audience = audience.ok_or(Error::Invalid)?;
        let updating = id.is_some();
        let id = id.unwrap_or_else(|| IdentityId::from_uuid(Uuid::new_v4()));
        let duplicate:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_agents WHERE identity_directory_id=$1 AND client_id=$2 AND id<>$3)").bind(directory.as_uuid()).bind(input.client_id.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if duplicate {
            return Err(Error::Conflict);
        }
        let row: Row = if updating {
            let revision = input
                .expected_revision
                .and_then(|v| i64::try_from(v).ok())
                .ok_or(Error::Invalid)?;
            let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM customer_agents WHERE identity_directory_id=$1 AND id=$2)").bind(directory.as_uuid()).bind(id.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            if !exists {
                return Err(Error::NotFound);
            }
            // Security mapping is immutable for a registration. New mapping requires a new application.
            sqlx::query_as(&format!("UPDATE customer_agents SET name=$3,enabled=$4,revision=revision+1,mapping_revision=mapping_revision+1 WHERE identity_directory_id=$1 AND id=$2 AND revision=$5 AND client_id=$6 AND connector_id=$7 AND scope_id=$8 AND audience=$9 RETURNING {FIELDS}"))
                .bind(directory.as_uuid()).bind(id.as_uuid()).bind(input.name.trim()).bind(input.enabled).bind(revision).bind(input.client_id.as_uuid()).bind(input.connector_id.as_uuid()).bind(input.scope_id.as_uuid()).bind(audience).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?.ok_or(Error::Conflict)?
        } else {
            if input.expected_revision.is_some() {
                return Err(Error::Invalid);
            }
            sqlx::query_as(&format!("INSERT INTO customer_agents(identity_directory_id,id,name,enabled,client_id,connector_id,scope_id,audience,action) SELECT $1,$2,$3,$4,$5,$6,$7,$8,CASE kind WHEN 'google_calendar' THEN 'calendar.availability.read' ELSE 'service.read' END FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$6 RETURNING {FIELDS}"))
                .bind(directory.as_uuid()).bind(id.as_uuid()).bind(input.name.trim()).bind(input.enabled).bind(input.client_id.as_uuid()).bind(input.connector_id.as_uuid()).bind(input.scope_id.as_uuid()).bind(audience).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?
        };
        if updating {
            sqlx::query("UPDATE customer_agent_grants SET revoked=true WHERE identity_directory_id=$1 AND agent_id=$2").bind(directory.as_uuid()).bind(id.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "agent.configured",
            *id.as_uuid(),
            row.revision,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(row.dto())
    }
}

impl AgentBindings for PgIdentityStore {
    async fn agent_bindings(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        agent: IdentityId,
    ) -> Result<Vec<AgentBinding>, Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "agents.read").await?;
        let rows:Vec<(Uuid,String,Uuid,String,String,bool,i64)>=sqlx::query_as("SELECT b.connector_id,p.name,b.scope_id,b.audience,b.action,b.enabled,b.revision FROM customer_agent_bindings b JOIN customer_connector_registrations p ON (p.identity_directory_id,p.id)=(b.identity_directory_id,b.connector_id) WHERE b.identity_directory_id=$1 AND b.agent_id=$2 ORDER BY p.name,b.connector_id LIMIT 100")
            .bind(directory.as_uuid()).bind(agent.as_uuid()).fetch_all(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(rows
            .into_iter()
            .map(
                |(connector, name, scope, audience, action, enabled, revision)| AgentBinding {
                    connector_id: IdentityId::from_uuid(connector),
                    name,
                    scope_id: IdentityId::from_uuid(scope),
                    audience,
                    action,
                    enabled,
                    revision: revision as u64,
                },
            )
            .collect())
    }
    async fn add_agent_binding(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        agent: IdentityId,
        connector: IdentityId,
        scope: Option<IdentityId>,
    ) -> Result<(), Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "agents.write").await?;
        let scope = if let Some(scope) = scope {
            scope
        } else {
            authorize_directory(&mut tx, actor, *directory.as_uuid(), "clients.write").await?;
            let scope:Option<Uuid>=sqlx::query_scalar("SELECT action_scope_id FROM customer_connector_registrations WHERE identity_directory_id=$1 AND id=$2 AND enabled AND secret_ciphertext IS NOT NULL").bind(directory.as_uuid()).bind(connector.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            let scope = scope.ok_or(Error::Invalid)?;
            sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) SELECT identity_directory_id,client_id,$3 FROM customer_agents WHERE identity_directory_id=$1 AND id=$2 ON CONFLICT DO NOTHING").bind(directory.as_uuid()).bind(agent.as_uuid()).bind(scope).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            IdentityId::from_uuid(scope)
        };
        let mapping:Option<(String,String)>=sqlx::query_as("SELECT r.audience,CASE p.kind WHEN 'google_calendar' THEN 'calendar.availability.read' ELSE 'service.read' END FROM customer_agents a JOIN customer_clients c ON (c.identity_directory_id,c.id)=(a.identity_directory_id,a.client_id) JOIN customer_client_scopes cs ON (cs.identity_directory_id,cs.client_id)=(c.identity_directory_id,c.id) JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(cs.identity_directory_id,cs.scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(s.identity_directory_id,s.resource_server_id) JOIN customer_connector_registrations p ON p.identity_directory_id=a.identity_directory_id AND p.id=$3 WHERE a.identity_directory_id=$1 AND a.id=$2 AND s.id=$4 AND c.enabled AND NOT c.retired AND c.authorization_code AND c.require_pkce AND NOT c.client_credentials AND c.authentication='client_secret_basic' AND c.secret_verifier IS NOT NULL AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired AND p.enabled AND p.secret_ciphertext IS NOT NULL")
            .bind(directory.as_uuid()).bind(agent.as_uuid()).bind(connector.as_uuid()).bind(scope.as_uuid()).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        let (audience, action) = mapping.ok_or(Error::Invalid)?;
        let count:i64=sqlx::query_scalar("SELECT count(*) FROM customer_agent_bindings WHERE identity_directory_id=$1 AND agent_id=$2").bind(directory.as_uuid()).bind(agent.as_uuid()).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        if count >= 32 {
            return Err(Error::Invalid);
        }
        let added=sqlx::query("INSERT INTO customer_agent_bindings(identity_directory_id,agent_id,connector_id,scope_id,audience,action) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
            .bind(directory.as_uuid()).bind(agent.as_uuid()).bind(connector.as_uuid()).bind(scope.as_uuid()).bind(audience).bind(action).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
        if added != 1 {
            return Err(Error::Conflict);
        }
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "agent.binding_added",
            *agent.as_uuid(),
            1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
    async fn remove_agent_binding(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        agent: IdentityId,
        connector: IdentityId,
        revision: u64,
    ) -> Result<(), Error> {
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        authorize_directory(&mut tx, actor, *directory.as_uuid(), "agents.write").await?;
        let revision = i64::try_from(revision).map_err(|_| Error::Invalid)?;
        let changed=sqlx::query("UPDATE customer_agent_bindings SET enabled=false,revision=revision+1 WHERE identity_directory_id=$1 AND agent_id=$2 AND connector_id=$3 AND revision=$4 AND enabled")
            .bind(directory.as_uuid()).bind(agent.as_uuid()).bind(connector.as_uuid()).bind(revision).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?.rows_affected();
        if changed != 1 {
            return Err(Error::Conflict);
        }
        sqlx::query("UPDATE customer_agent_grants g SET revoked=true FROM customer_connections c WHERE g.identity_directory_id=$1 AND g.agent_id=$2 AND (c.identity_directory_id,c.id,c.user_id)=(g.identity_directory_id,g.connection_id,g.user_id) AND c.connector_id=$3")
            .bind(directory.as_uuid()).bind(agent.as_uuid()).bind(connector.as_uuid()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "agent.binding_removed",
            *agent.as_uuid(),
            revision + 1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)
    }
}

impl AgentProvisioning for PgIdentityStore {
    async fn provision_agent(
        &self,
        actor: AdministratorContext,
        directory: IdentityDirectoryId,
        input: ProvisionAgent,
    ) -> Result<ProvisionedAgent, Error> {
        use customer_identity_domain::client::{ClientAuthentication, ClientSettings};
        use identity_core_application::ports::opaque_token::{
            OpaqueTokenProtector, TokenContext, TokenPurpose,
        };
        use identity_core_domain::identity::IdentityScope;
        let settings = ClientSettings {
            admission: customer_identity_domain::client::ClientAdmission::AssignedOnly,
            name: input.name.clone(),
            enabled: true,
            authentication: ClientAuthentication::ClientSecretBasic,
            authorization_code: true,
            refresh_token: true,
            client_credentials: false,
            require_pkce: true,
            require_dpop: false,
            require_organization: false,
            redirect_uris: input.redirect_uris,
            post_logout_redirect_uris: vec![],
            oidc_scopes: vec!["openid".into(), "profile".into(), "email".into()],
            scope_ids: vec![],
        };
        settings.validate().map_err(|_| Error::Invalid)?;
        if input.name.chars().count() > 120 || input.actions.is_empty() || input.actions.len() > 32
        {
            return Err(Error::Invalid);
        }
        let mut unique = std::collections::HashSet::new();
        let mut tx = self.transaction().await.map_err(|_| Error::Unavailable)?;
        for permission in ["agents.write", "clients.write", "connectors.read"] {
            authorize_directory(&mut tx, actor, *directory.as_uuid(), permission).await?;
        }
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM identity_directories WHERE id=$1")
                .bind(directory.as_uuid())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|_| Error::Unavailable)?;
        match status.as_deref() {
            None => return Err(Error::NotFound),
            Some("retired") => return Err(Error::Conflict),
            _ => {}
        }
        let mut mappings = Vec::new();
        for selected in input.actions {
            if !unique.insert(selected.connector_id) {
                return Err(Error::Invalid);
            }
            let mapping:Option<(Uuid,String,String)>=sqlx::query_as("SELECT s.id,r.audience,s.name FROM customer_connector_registrations p JOIN customer_resource_scopes s ON (s.identity_directory_id,s.id)=(p.identity_directory_id,p.action_scope_id) JOIN customer_resource_servers r ON (r.identity_directory_id,r.id)=(p.identity_directory_id,p.resource_server_id) WHERE p.identity_directory_id=$1 AND p.id=$2 AND p.enabled AND p.secret_ciphertext IS NOT NULL AND s.enabled AND NOT s.retired AND r.enabled AND NOT r.retired AND s.name=$3 AND s.name=CASE p.kind WHEN 'google_calendar' THEN 'calendar.availability.read' ELSE 'service.read' END")
                .bind(directory.as_uuid()).bind(selected.connector_id.as_uuid()).bind(&selected.action).fetch_optional(&mut *tx).await.map_err(|_|Error::Unavailable)?;
            let (scope, audience, action) = mapping.ok_or(Error::Invalid)?;
            mappings.push((*selected.connector_id.as_uuid(), scope, audience, action));
        }
        let client = IdentityId::from_uuid(Uuid::new_v4());
        let context = TokenContext {
            scope: IdentityScope::Application {
                directory_id: directory,
            },
            subject: client,
            purpose: TokenPurpose::ClientSecret,
        };
        let protector = self.protector(context.scope);
        let secret = protector.generate().map_err(|_| Error::Unavailable)?;
        let verifier = protector.derive(context, &secret);
        sqlx::query("INSERT INTO customer_clients(identity_directory_id,id,name,enabled,authentication,authorization_code,refresh_token,client_credentials,require_pkce,require_dpop,redirect_uris,post_logout_redirect_uris,oidc_scopes,secret_verifier) VALUES($1,$2,$3,true,'client_secret_basic',true,true,false,true,false,$4,'{}',ARRAY['openid','profile','email'],$5)")
            .bind(directory.as_uuid()).bind(client.as_uuid()).bind(&settings.name).bind(&settings.redirect_uris).bind(verifier.expose_bytes().as_slice()).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        for (_, scope, _, _) in &mappings {
            sqlx::query("INSERT INTO customer_client_scopes(identity_directory_id,client_id,scope_id) VALUES($1,$2,$3)").bind(directory.as_uuid()).bind(client.as_uuid()).bind(scope).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        let id = Uuid::new_v4();
        let (connector, scope, audience, action) = &mappings[0];
        let row:Row=sqlx::query_as(&format!("INSERT INTO customer_agents(identity_directory_id,id,name,enabled,client_id,connector_id,scope_id,audience,action,owns_client) VALUES($1,$2,$3,true,$4,$5,$6,$7,$8,true) RETURNING {FIELDS}"))
            .bind(directory.as_uuid()).bind(id).bind(settings.name).bind(client.as_uuid()).bind(connector).bind(scope).bind(audience).bind(action).fetch_one(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        for (connector, scope, audience, action) in mappings.iter().skip(1) {
            sqlx::query("INSERT INTO customer_agent_bindings(identity_directory_id,agent_id,connector_id,scope_id,audience,action) VALUES($1,$2,$3,$4,$5,$6)")
                .bind(directory.as_uuid()).bind(id).bind(connector).bind(scope).bind(audience).bind(action).execute(&mut *tx).await.map_err(|_|Error::Unavailable)?;
        }
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "client.provisioned_for_agent",
            *client.as_uuid(),
            1,
        )
        .await?;
        directory_audit(
            &mut tx,
            actor,
            *directory.as_uuid(),
            "agent.provisioned",
            id,
            1,
        )
        .await?;
        tx.commit().await.map_err(|_| Error::Unavailable)?;
        Ok(ProvisionedAgent {
            agent: row.dto(),
            secret,
        })
    }
}
