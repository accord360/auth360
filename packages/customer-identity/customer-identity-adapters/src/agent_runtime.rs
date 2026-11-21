//! Retired local action runtime authentication. Provider authority uses the broker.
use crate::signing_store::PgSigningStore;
use customer_identity_application::{
    agent_runtime::{AgentRuntimeAuthentication, RuntimeAuthentication, RuntimePrincipal},
    protocol::ProtocolError,
};
impl AgentRuntimeAuthentication for PgSigningStore {
    async fn authenticate_runtime(
        &self,
        _request: RuntimeAuthentication<'_>,
    ) -> Result<RuntimePrincipal, ProtocolError> {
        Err(ProtocolError::InvalidGrant)
    }
}
