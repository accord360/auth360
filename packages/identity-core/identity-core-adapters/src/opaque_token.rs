//! HMAC-SHA256 token verifiers with versioned unambiguous identity binding.
use crate::random::{Entropy, SystemEntropy};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_core_application::{
    ports::{
        error::DependencyError,
        opaque_token::{OpaqueTokenProtector, TokenContext, TokenPurpose, TokenVerifier},
    },
    session::token::SessionToken,
};
use identity_core_domain::identity::IdentityScope;
use ring::hmac;
use std::fmt;

/// A single configured purpose-family key; use distinct instances for identity planes.
pub struct HmacTokenProtector {
    /// Secret MAC key, never exposed or serialized.
    key: hmac::Key,
}
/// Construction does not generate or silently replace deployment keys.
impl HmacTokenProtector {
    /// Takes an operator-provided 32-byte key; products validate distinctness and sources.
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, key),
        }
    }
}
/// Secret-free diagnostic formatting.
impl fmt::Debug for HmacTokenProtector {
    /// Omits all key bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacTokenProtector([REDACTED])")
    }
}
/// No scope or purpose supplied by a bearer token itself is trusted.
impl OpaqueTokenProtector for HmacTokenProtector {
    /// Uses fallible OS entropy and produces no partial token on failure.
    fn generate(&self) -> Result<SessionToken, DependencyError> {
        generate_with(&SystemEntropy)
    }
    /// HMAC binds a format version, purpose, scope, subject and exact bearer bytes.
    fn derive(&self, context: TokenContext, token: &SessionToken) -> TokenVerifier {
        let tag = hmac::sign(&self.key, &message(context, token));
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(tag.as_ref());
        TokenVerifier::from_bytes(bytes)
    }
    /// ring verifies MACs using constant-time comparison.
    fn verify(
        &self,
        context: TokenContext,
        token: &SessionToken,
        verifier: &TokenVerifier,
    ) -> bool {
        hmac::verify(&self.key, &message(context, token), verifier.expose_bytes()).is_ok()
    }
}
/// Fixed-length context fields prevent ambiguous concatenation and cross-plane reuse.
fn message(context: TokenContext, token: &SessionToken) -> Vec<u8> {
    let mut value = b"identity-core-token-v1".to_vec();
    value.push(match context.purpose {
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
    match context.scope {
        IdentityScope::Management => {
            value.push(0);
            value.extend_from_slice(&[0u8; 16]);
        }
        IdentityScope::Application { directory_id } => {
            value.push(1);
            value.extend_from_slice(directory_id.as_uuid().as_bytes());
        }
    }
    value.extend_from_slice(context.subject.as_uuid().as_bytes());
    value.extend_from_slice(token.expose_secret().as_bytes());
    value
}
/// Injectable entropy boundary; a failed fill never yields bearer material.
fn generate_with(entropy: &impl Entropy) -> Result<SessionToken, DependencyError> {
    let mut bytes = [0u8; 32];
    entropy
        .fill(&mut bytes)
        .map_err(|_| DependencyError::Unavailable)?;
    SessionToken::new(URL_SAFE_NO_PAD.encode(bytes)).map_err(|_| DependencyError::Unavailable)
}

#[cfg(test)]
mod tests {
    /// Every new passkey proof remains distinct from sessions and password recovery.
    #[test]
    fn passkey_purposes_cannot_be_substituted() {
        use super::*;
        use identity_core_application::ports::opaque_token::{TokenContext, TokenPurpose};
        use identity_core_domain::identity::IdentityId;
        let protector = HmacTokenProtector::new(&[9; 32]);
        let token = SessionToken::new("purpose-bound-fixture".into()).unwrap();
        let purposes = [
            TokenPurpose::Session,
            TokenPurpose::Recovery,
            TokenPurpose::PasskeySignup,
            TokenPurpose::PasskeyRecovery,
            TokenPurpose::PasskeyFlow,
            TokenPurpose::PasskeyRecoveryCode,
            TokenPurpose::PasskeyBrowser,
            TokenPurpose::PasskeyDecoy,
            TokenPurpose::PasskeyKeyBinding,
            TokenPurpose::PasskeySecurityNotice,
        ];
        for purpose in purposes {
            let context = TokenContext {
                scope: IdentityScope::Management,
                subject: IdentityId::from_uuid(uuid::Uuid::from_u128(1)),
                purpose,
            };
            let verifier = protector.derive(context, &token);
            for candidate in purposes {
                assert_eq!(
                    protector.verify(
                        TokenContext {
                            purpose: candidate,
                            ..context
                        },
                        &token,
                        &verifier
                    ),
                    purpose == candidate
                );
            }
        }
    }
    #[test]
    fn existing_context_encoding_fixtures_are_unchanged() {
        use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
        use uuid::Uuid;
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Session
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Activation
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Verification
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 3, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Recovery
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 4, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Invitation
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 5, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Refresh
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::AuthorizationCode
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 7, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::ClientSecret
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::SigningKey
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::ProviderSecret
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 10, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::ExternalState
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 11, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::Interaction
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 12, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::InteractionCsrf
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 13, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::OrganizationInvitation
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 14, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::AdministratorInvitation
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 15, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
        assert_eq!(
            message(
                TokenContext {
                    scope: IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1))
                    },
                    subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                    purpose: TokenPurpose::AdministratorRecovery
                },
                &SessionToken::new("fixture-bearer".into()).unwrap()
            ),
            [
                105, 100, 101, 110, 116, 105, 116, 121, 45, 99, 111, 114, 101, 45, 116, 111, 107,
                101, 110, 45, 118, 49, 16, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 102, 105, 120, 116, 117, 114, 101, 45,
                98, 101, 97, 114, 101, 114
            ]
        );
    }

    // Substitution, randomness and redaction regressions.
    use super::*;
    use identity_core_domain::identity::{IdentityDirectoryId, IdentityId};
    use uuid::Uuid;
    /// Every context dimension and key changes authorization.
    #[test]
    fn context_substitution_is_rejected() {
        let protector = HmacTokenProtector::new(&[1; 32]);
        let context = TokenContext {
            scope: IdentityScope::Management,
            subject: IdentityId::from_uuid(Uuid::from_u128(1)),
            purpose: TokenPurpose::Session,
        };
        let token = protector.generate().unwrap();
        let verifier = protector.derive(context, &token);
        assert!(protector.verify(context, &token, &verifier));
        for other in [
            TokenContext {
                scope: IdentityScope::Application {
                    directory_id: IdentityDirectoryId::from_uuid(Uuid::nil()),
                },
                ..context
            },
            TokenContext {
                purpose: TokenPurpose::Recovery,
                ..context
            },
            TokenContext {
                subject: IdentityId::from_uuid(Uuid::from_u128(2)),
                ..context
            },
        ] {
            assert!(!protector.verify(other, &token, &verifier));
        }
        assert!(!HmacTokenProtector::new(&[2; 32]).verify(context, &token, &verifier));
        assert!(!protector.verify(context, &protector.generate().unwrap(), &verifier));
        assert_eq!(
            URL_SAFE_NO_PAD.decode(token.expose_secret()).unwrap().len(),
            32
        );
        assert!(!format!("{protector:?} {token:?} {verifier:?}").contains(token.expose_secret()));
    }
    /// A failed entropy source never returns partially generated material.
    #[test]
    fn entropy_failure_yields_no_token() {
        /// Failed entropy stand-in.
        struct Failed;
        /// Fails even if a partial output was filled.
        impl Entropy for Failed {
            /// Discards partial output through the error result.
            fn fill(&self, output: &mut [u8]) -> Result<(), DependencyError> {
                output.fill(7);
                Err(DependencyError::Unavailable)
            }
        }
        assert!(matches!(
            generate_with(&Failed),
            Err(DependencyError::Unavailable)
        ));
    }
}
