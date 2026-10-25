//! Versioned namespaced custody over existing local or KMS envelopes.
//! Old envelope encodings are unchanged. The encrypted framing binds the extra
//! namespace and generation before any secret is returned to the caller.
use identity_core_application::{
    ports::{
        envelope::{EnvelopeContext, SecretEnvelope},
        error::DependencyError,
        opaque_token::{TokenContext, TokenPurpose},
    },
    vault::VaultContext,
};
use identity_core_domain::identity::IdentityId;

/// Purpose-restricted connection credential custody. No Debug or serialization.
pub struct VaultEnvelope<E>(E);

/// Recoverable connection secret kinds; local refresh verifiers are not accepted.
#[derive(Debug, Clone, Copy)]
pub enum ConnectionSecretKind {
    /// Provider access credential.
    Access,
    /// Short-lived browser transaction proof material.
    State,
    /// Provider refresh credential.
    Refresh,
    /// Administrator-configured upstream client credential.
    Connector,
}
impl ConnectionSecretKind {
    fn purpose(self) -> TokenPurpose {
        match self {
            Self::State => TokenPurpose::ConnectionState,
            Self::Access => TokenPurpose::ConnectionAccess,
            Self::Refresh => TokenPurpose::ConnectionRefresh,
            Self::Connector => TokenPurpose::ConnectorSecret,
        }
    }
}
impl<E: SecretEnvelope> VaultEnvelope<E> {
    /// Uses explicitly selected independent custody; never generates a fallback key.
    pub fn new(envelope: E) -> Self {
        Self(envelope)
    }
    /// Seals a bounded secret with product/deployment/generation framing.
    pub async fn seal(
        &self,
        context: VaultContext,
        kind: ConnectionSecretKind,
        secret: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        if secret.is_empty() || secret.len() > 8192 {
            return Err(DependencyError::InvalidData);
        }
        let mut plaintext = prefix(context);
        plaintext.extend_from_slice(secret);
        self.0
            .seal(envelope_context(context, kind), &plaintext)
            .await
    }
    /// Authenticates all context before returning secret bytes to trusted code.
    pub async fn open(
        &self,
        context: VaultContext,
        kind: ConnectionSecretKind,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        let plaintext = self
            .0
            .open(envelope_context(context, kind), ciphertext)
            .await?;
        let prefix = prefix(context);
        let secret = plaintext
            .strip_prefix(prefix.as_slice())
            .ok_or(DependencyError::InvalidData)?;
        if secret.is_empty() || secret.len() > 8192 {
            return Err(DependencyError::InvalidData);
        }
        Ok(secret.to_vec())
    }
}
fn prefix(context: VaultContext) -> Vec<u8> {
    let mut prefix = b"identity-core-vault-v1".to_vec();
    prefix.extend_from_slice(context.owner.product.as_bytes());
    prefix.extend_from_slice(context.owner.deployment.as_bytes());
    prefix.extend_from_slice(&context.generation.to_be_bytes());
    prefix
}
fn envelope_context(context: VaultContext, kind: ConnectionSecretKind) -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope: context.owner.owner.scope(),
            subject: context.owner.owner.id(),
            purpose: kind.purpose(),
        },
        record: IdentityId::from_uuid(*context.connection.as_uuid()),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::LocalSecretEnvelope;
    use identity_core_domain::{
        delegation::{ConnectionId, DelegationContext},
        identity::{IdentityRef, IdentityScope},
    };
    use uuid::Uuid;
    #[tokio::test]
    async fn rejects_namespace_generation_purpose_and_key_substitution() {
        let vault = VaultEnvelope::new(LocalSecretEnvelope::new(&[1; 32]).unwrap());
        let context = VaultContext {
            owner: DelegationContext {
                product: Uuid::from_u128(1),
                deployment: Uuid::from_u128(2),
                owner: IdentityRef::new(
                    IdentityId::from_uuid(Uuid::from_u128(3)),
                    IdentityScope::Management,
                ),
            },
            connection: ConnectionId::from_uuid(Uuid::from_u128(4)),
            generation: 1,
        };
        let ciphertext = vault
            .seal(context, ConnectionSecretKind::Refresh, b"secret-canary")
            .await
            .unwrap();
        assert_eq!(
            vault
                .open(context, ConnectionSecretKind::Refresh, &ciphertext)
                .await
                .unwrap(),
            b"secret-canary"
        );
        let mut other = context;
        other.owner.product = Uuid::from_u128(9);
        assert!(
            vault
                .open(other, ConnectionSecretKind::Refresh, &ciphertext)
                .await
                .is_err()
        );
        other = context;
        other.owner.deployment = Uuid::from_u128(9);
        assert!(
            vault
                .open(other, ConnectionSecretKind::Refresh, &ciphertext)
                .await
                .is_err()
        );
        other = context;
        other.generation += 1;
        assert!(
            vault
                .open(other, ConnectionSecretKind::Refresh, &ciphertext)
                .await
                .is_err()
        );
        assert!(
            vault
                .open(context, ConnectionSecretKind::Access, &ciphertext)
                .await
                .is_err()
        );
        other = context;
        other.connection = ConnectionId::from_uuid(Uuid::from_u128(90));
        assert!(
            vault
                .open(other, ConnectionSecretKind::Refresh, &ciphertext)
                .await
                .is_err()
        );
        other = context;
        other.owner.owner = IdentityRef::new(
            IdentityId::from_uuid(Uuid::from_u128(91)),
            IdentityScope::Management,
        );
        assert!(
            vault
                .open(other, ConnectionSecretKind::Refresh, &ciphertext)
                .await
                .is_err()
        );
        other = context;
        other.owner.owner = IdentityRef::new(
            context.owner.owner.id(),
            IdentityScope::Application {
                directory_id: identity_core_domain::identity::IdentityDirectoryId::from_uuid(
                    Uuid::from_u128(92),
                ),
            },
        );
        assert!(
            vault
                .open(other, ConnectionSecretKind::Refresh, &ciphertext)
                .await
                .is_err()
        );
        let wrong = VaultEnvelope::new(LocalSecretEnvelope::new(&[2; 32]).unwrap());
        assert!(
            wrong
                .open(context, ConnectionSecretKind::Refresh, &ciphertext)
                .await
                .is_err()
        );
    }
}
