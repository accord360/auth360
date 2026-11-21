//! Explicit local AES-256-GCM envelopes; production custody selection belongs to composition.
use crate::random::{Entropy, SystemEntropy};
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    error::DependencyError,
    opaque_token::TokenPurpose,
};
use identity_core_domain::identity::IdentityScope;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};

/// Local key custody with no generated replacement or production fallback.
///
/// Products must explicitly select this backend; it does not provide KMS protection.
pub struct LocalSecretEnvelope {
    /// Non-exportable-in-API AEAD handle; deliberately no Debug/Serialize implementation.
    keys: Vec<LessSafeKey>,
}
/// Version byte, nonce and authentication tag framing.
const OVERHEAD: usize = 1 + 12 + 16;
/// Bounded secret payload, independent of caller-controlled ciphertext length.
const MAX_PAYLOAD: usize = 16 * 1024;
impl LocalSecretEnvelope {
    /// Uses exactly one operator-provided local wrapping key.
    pub fn new(key: &[u8; 32]) -> Result<Self, DependencyError> {
        Self::with_keys(&[*key])
    }
    /// Bounded operator-controlled rotation: first key writes, all keys read.
    /// Existing one-key envelope framing and context binding remain unchanged.
    pub fn with_keys(keys: &[[u8; 32]]) -> Result<Self, DependencyError> {
        if keys.is_empty()
            || keys.len() > 3
            || keys
                .iter()
                .enumerate()
                .any(|(index, key)| keys[..index].contains(key))
        {
            return Err(DependencyError::Unavailable);
        }
        Ok(Self {
            keys: keys
                .iter()
                .map(|key| {
                    UnboundKey::new(&aead::AES_256_GCM, key)
                        .map(LessSafeKey::new)
                        .map_err(|_| DependencyError::Unavailable)
                })
                .collect::<Result<_, _>>()?,
        })
    }
    /// Internal entropy seam allows proving no ciphertext is returned after RNG failure.
    fn seal_with(
        &self,
        context: EnvelopeContext,
        plaintext: &[u8],
        entropy: &impl Entropy,
    ) -> Result<Vec<u8>, DependencyError> {
        if plaintext.len() > MAX_PAYLOAD {
            return Err(DependencyError::Unavailable);
        }
        let mut nonce = [0u8; 12];
        entropy.fill(&mut nonce)?;
        let mut encrypted = plaintext.to_vec();
        self.keys[0]
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context_bytes(context)),
                &mut encrypted,
            )
            .map_err(|_| DependencyError::Unavailable)?;
        let mut result = Vec::with_capacity(plaintext.len() + OVERHEAD);
        result.push(1);
        result.extend_from_slice(&nonce);
        result.extend_from_slice(&encrypted);
        Ok(result)
    }
}
impl SecretEnvelope for LocalSecretEnvelope {
    /// A fresh OS-random nonce is used for every bounded encryption operation.
    async fn seal(
        &self,
        context: EnvelopeContext,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        self.seal_with(context, plaintext, &SystemEntropy)
    }
    /// Version, size, key, integrity and every context dimension must all match.
    async fn open(
        &self,
        context: EnvelopeContext,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, DependencyError> {
        if !(OVERHEAD..=MAX_PAYLOAD + OVERHEAD).contains(&ciphertext.len()) || ciphertext[0] != 1 {
            return Err(DependencyError::Unavailable);
        }
        let nonce: [u8; 12] = ciphertext[1..13]
            .try_into()
            .map_err(|_| DependencyError::Unavailable)?;
        for key in &self.keys {
            let mut buffer = ciphertext[13..].to_vec();
            if let Ok(plaintext) = key.open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(context_bytes(context)),
                &mut buffer,
            ) {
                return Ok(plaintext.to_vec());
            }
        }
        Err(DependencyError::Unavailable)
    }
}
/// Fixed-width fields and a versioned domain separator avoid ambiguous context encodings.
pub(crate) fn context_bytes(context: EnvelopeContext) -> Vec<u8> {
    let mut bytes = b"identity-core-envelope-v1".to_vec();
    match context.token.scope {
        IdentityScope::Management => {
            bytes.push(0);
            bytes.extend_from_slice(&[0; 16]);
        }
        IdentityScope::Application { directory_id } => {
            bytes.push(1);
            bytes.extend_from_slice(directory_id.as_uuid().as_bytes());
        }
    }
    bytes.extend_from_slice(context.token.subject.as_uuid().as_bytes());
    bytes.push(match context.token.purpose {
        TokenPurpose::Session => 1,
        TokenPurpose::Activation => 2,
        TokenPurpose::Verification => 3,
        TokenPurpose::Recovery => 4,
        TokenPurpose::Invitation => 5,
        TokenPurpose::Refresh => 6,
        TokenPurpose::AuthorizationCode => 7,
        TokenPurpose::ClientSecret => 8,
        TokenPurpose::SigningKey => 9,
        TokenPurpose::ProviderSecret => 10,
        TokenPurpose::ExternalState => 11,
        TokenPurpose::Interaction => 12,
        TokenPurpose::InteractionCsrf => 13,
        TokenPurpose::OrganizationInvitation => 14,
        TokenPurpose::AdministratorInvitation => 15,
        TokenPurpose::AdministratorRecovery => 16,
        TokenPurpose::ConnectionAccess => 17,
        TokenPurpose::ConnectionRefresh => 18,
        TokenPurpose::ConnectorSecret => 19,
        TokenPurpose::ConnectionState => 20,
        TokenPurpose::PasskeySignup => 21,
        TokenPurpose::PasskeyRecovery => 22,
        TokenPurpose::PasskeyFlow => 23,
        TokenPurpose::PasskeyRecoveryCode => 24,
        TokenPurpose::PasskeyBrowser => 25,
        TokenPurpose::PasskeyDecoy => 26,
        TokenPurpose::PasskeyKeyBinding => 27,
        TokenPurpose::PasskeySecurityNotice => 28,
    });
    bytes.extend_from_slice(context.record.as_uuid().as_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn rotation_reads_prior_keys_but_writes_only_current_key() {
        use identity_core_application::ports::opaque_token::TokenContext;
        use identity_core_domain::identity::{IdentityId, IdentityScope};
        let context = EnvelopeContext {
            token: TokenContext {
                scope: IdentityScope::Management,
                subject: IdentityId::from_uuid(uuid::Uuid::from_u128(1)),
                purpose: TokenPurpose::ProviderSecret,
            },
            record: IdentityId::from_uuid(uuid::Uuid::from_u128(2)),
        };
        let old = LocalSecretEnvelope::new(&[1; 32]).unwrap();
        let new = LocalSecretEnvelope::new(&[2; 32]).unwrap();
        let ring = LocalSecretEnvelope::with_keys(&[[2; 32], [1; 32]]).unwrap();
        let ciphertext = old.seal(context, b"rotation-canary").await.unwrap();
        assert_eq!(
            ring.open(context, &ciphertext).await.unwrap(),
            b"rotation-canary"
        );
        let current = ring.seal(context, b"current-canary").await.unwrap();
        assert!(old.open(context, &current).await.is_err());
        assert_eq!(
            new.open(context, &current).await.unwrap(),
            b"current-canary"
        );
        let foreign = EnvelopeContext {
            record: IdentityId::from_uuid(uuid::Uuid::from_u128(3)),
            ..context
        };
        assert!(ring.open(foreign, &ciphertext).await.is_err());
        assert!(LocalSecretEnvelope::with_keys(&[]).is_err());
        assert!(LocalSecretEnvelope::with_keys(&[[1; 32], [1; 32]]).is_err());
        assert!(LocalSecretEnvelope::with_keys(&[[1; 32], [2; 32], [3; 32], [4; 32]]).is_err());
    }

    #[test]
    fn existing_context_encoding_fixtures_are_unchanged() {
        use identity_core_application::ports::opaque_token::TokenContext;
        use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
        use uuid::Uuid;
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Session
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Activation
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Verification
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Recovery
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Invitation
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Refresh
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::AuthorizationCode
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::ClientSecret
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::SigningKey
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::ProviderSecret
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::ExternalState
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 11, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Interaction
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 12, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::InteractionCsrf
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 13, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::OrganizationInvitation
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 14, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::AdministratorInvitation
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 15, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 3
            ]
        );
        assert_eq!(
            context_bytes(EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::AdministratorRecovery
                },
                record: IdentityId::from_uuid(Uuid::from_u128(3))
            }),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 101, 110, 118,
                101, 108, 111, 112, 101, 45, 118, 49, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 16, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 3
            ]
        );
    }

    // Integrity, substitution, bounds and entropy failure checks.
    use super::*;
    use identity_core_application::ports::opaque_token::TokenContext;
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
    use uuid::Uuid;
    /// Every owner/purpose/record dimension is authenticated along with the ciphertext.
    #[tokio::test]
    async fn envelope_context_and_tampering() {
        let envelope = LocalSecretEnvelope::new(&[1; 32]).unwrap();
        let context = EnvelopeContext {
            token: TokenContext {
                scope: IdentityScope::Management,
                subject: IdentityId::from_uuid(Uuid::from_u128(1)),
                purpose: TokenPurpose::Invitation,
            },
            record: IdentityId::from_uuid(Uuid::from_u128(2)),
        };
        let secret = b"delivery-link-secret-canary";
        let ciphertext = envelope.seal(context, secret).await.unwrap();
        assert_eq!(envelope.open(context, &ciphertext).await.unwrap(), secret);
        assert_ne!(ciphertext, envelope.seal(context, secret).await.unwrap());
        assert!(!ciphertext.windows(secret.len()).any(|v| v == secret));
        for changed in [
            EnvelopeContext {
                record: IdentityId::from_uuid(Uuid::from_u128(3)),
                ..context
            },
            EnvelopeContext {
                token: TokenContext {
                    purpose: TokenPurpose::Recovery,
                    ..context.token
                },
                ..context
            },
            EnvelopeContext {
                token: TokenContext {
                    subject: IdentityId::from_uuid(Uuid::from_u128(4)),
                    ..context.token
                },
                ..context
            },
            EnvelopeContext {
                token: TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::nil()),
                    },
                    ..context.token
                },
                ..context
            },
        ] {
            assert!(envelope.open(changed, &ciphertext).await.is_err());
        }
        assert!(
            LocalSecretEnvelope::new(&[2; 32])
                .unwrap()
                .open(context, &ciphertext)
                .await
                .is_err()
        );
        for index in [0, 1, 13, ciphertext.len() - 1] {
            let mut bad = ciphertext.clone();
            bad[index] ^= 1;
            assert!(envelope.open(context, &bad).await.is_err());
        }
        assert!(envelope.open(context, &[]).await.is_err());
        assert!(
            envelope
                .seal(context, &vec![0; MAX_PAYLOAD + 1])
                .await
                .is_err()
        );
        /// Entropy failure prevents ciphertext issuance.
        struct Failed;
        impl Entropy for Failed {
            /// Simulates partial entropy followed by failure.
            fn fill(&self, bytes: &mut [u8]) -> Result<(), DependencyError> {
                bytes.fill(7);
                Err(DependencyError::Unavailable)
            }
        }
        assert!(envelope.seal_with(context, secret, &Failed).is_err());
    }
}
