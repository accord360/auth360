//! Independent public verification and authenticated local key custody.
use identity_core_adapters::{
    envelope::LocalSecretEnvelope,
    signing::{LocalEs256Signer, verify_es256},
};
use identity_core_application::ports::{
    envelope::EnvelopeContext,
    opaque_token::{TokenContext, TokenPurpose},
    signing::{Es256Signer, SigningMaterial},
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use uuid::Uuid;
/// Trusted directory and key binding.
fn context() -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(1)),
            },
            subject: IdentityId::from_uuid(Uuid::from_u128(2)),
            purpose: TokenPurpose::SigningKey,
        },
        record: IdentityId::from_uuid(Uuid::from_u128(2)),
    }
}
#[tokio::test]
async fn local_signing_requires_exact_owner_and_public_key() {
    let signer = LocalEs256Signer::new(LocalSecretEnvelope::new(&[7; 32]).unwrap());
    let ctx = context();
    let material = signer.provision(ctx, None).await.unwrap();
    let signature = signer
        .sign(ctx, &material, b"header.payload")
        .await
        .unwrap();
    verify_es256(&material.public_key, b"header.payload", &signature).unwrap();
    assert!(verify_es256(&material.public_key, b"changed.payload", &signature).is_err());
    assert!(
        signer
            .sign(
                EnvelopeContext {
                    record: IdentityId::from_uuid(Uuid::from_u128(3)),
                    ..ctx
                },
                &material,
                b"header.payload"
            )
            .await
            .is_err()
    );
    let wrong = LocalEs256Signer::new(LocalSecretEnvelope::new(&[8; 32]).unwrap());
    assert!(wrong.sign(ctx, &material, b"header.payload").await.is_err());
    let second = signer.provision(ctx, None).await.unwrap();
    assert!(
        signer
            .sign(
                ctx,
                &SigningMaterial {
                    public_key: second.public_key,
                    protected: material.protected
                },
                b"header.payload"
            )
            .await
            .is_err()
    );
    assert!(signer.provision(ctx, Some("remote-key")).await.is_err());
}
#[cfg(feature = "aws-kms")]
mod remote {
    //! Controlled KMS transport; these tests never claim real AWS verification.
    use super::*;
    use identity_core_adapters::kms::{KmsCustody, KmsTransport};
    use identity_core_application::ports::{envelope::SecretEnvelope, error::DependencyError};
    use p256::pkcs8::EncodePublicKey;
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
    };
    use std::{
        collections::HashMap,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };
    /// Immutable fixture signing reference.
    const SIGN: &str = "arn:aws:kms:us-east-1:123456789012:key/signing-fixture";
    /// Separate fixture encryption reference.
    const WRAP: &str = "arn:aws:kms:us-east-1:123456789012:key/wrapping-fixture";
    /// Captured authenticated context and plaintext behind an opaque fixture handle.
    type Record = (String, String, Vec<u8>);
    /// Fail-closed KMS transport fixture.
    struct Mock {
        /// Fixed test key, never used by a deployment.
        pair: EcdsaKeyPair,
        /// Context-bound encrypted records simulated by opaque handles.
        records: Mutex<HashMap<Vec<u8>, Record>>,
        /// Injected dependency outage.
        failed: Arc<AtomicBool>,
    }
    impl KmsTransport for Mock {
        async fn public_key(&self, key: &str) -> Result<Vec<u8>, DependencyError> {
            if self.failed.load(Ordering::SeqCst) || key != SIGN {
                return Err(DependencyError::Unavailable);
            }
            Ok(
                p256::PublicKey::from_sec1_bytes(self.pair.public_key().as_ref())
                    .unwrap()
                    .to_public_key_der()
                    .unwrap()
                    .as_bytes()
                    .to_vec(),
            )
        }
        async fn sign(&self, key: &str, digest: &[u8]) -> Result<Vec<u8>, DependencyError> {
            if self.failed.load(Ordering::SeqCst)
                || key != SIGN
                || digest != ring::digest::digest(&ring::digest::SHA256, b"header.payload").as_ref()
            {
                return Err(DependencyError::Unavailable);
            }
            Ok(self
                .pair
                .sign(&SystemRandom::new(), b"header.payload")
                .unwrap()
                .as_ref()
                .to_vec())
        }
        async fn encrypt(
            &self,
            key: &str,
            plain: &[u8],
            context: String,
        ) -> Result<Vec<u8>, DependencyError> {
            if self.failed.load(Ordering::SeqCst) {
                return Err(DependencyError::Unavailable);
            }
            let cipher = Uuid::new_v4().as_bytes().to_vec();
            self.records
                .lock()
                .unwrap()
                .insert(cipher.clone(), (key.into(), context, plain.to_vec()));
            Ok(cipher)
        }
        async fn decrypt(
            &self,
            key: &str,
            cipher: &[u8],
            context: String,
        ) -> Result<Vec<u8>, DependencyError> {
            if self.failed.load(Ordering::SeqCst) {
                return Err(DependencyError::Unavailable);
            }
            self.records
                .lock()
                .unwrap()
                .get(cipher)
                .filter(|(k, c, _)| k == key && c == &context)
                .map(|(_, _, p)| p.clone())
                .ok_or(DependencyError::Unavailable)
        }
    }
    #[tokio::test]
    async fn kms_context_allowlists_der_conversion_and_outage() {
        let rng = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let failed = Arc::new(AtomicBool::new(false));
        let transport = Mock {
            pair: EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                document.as_ref(),
                &rng,
            )
            .unwrap(),
            records: Mutex::new(HashMap::new()),
            failed: failed.clone(),
        };
        let custody = KmsCustody::new(transport, WRAP.into(), vec![SIGN.into()]).unwrap();
        let ctx = context();
        let material = custody.provision(ctx, Some(SIGN)).await.unwrap();
        let signature = custody
            .sign(ctx, &material, b"header.payload")
            .await
            .unwrap();
        verify_es256(&material.public_key, b"header.payload", &signature).unwrap();
        assert!(custody.provision(ctx, Some(WRAP)).await.is_err());
        assert!(custody.provision(ctx, None).await.is_err());
        let encrypted = custody.seal(ctx, b"secret-canary").await.unwrap();
        assert_eq!(
            custody.open(ctx, &encrypted).await.unwrap(),
            b"secret-canary"
        );
        let foreign = EnvelopeContext {
            record: IdentityId::from_uuid(Uuid::from_u128(9)),
            ..ctx
        };
        assert!(custody.open(foreign, &encrypted).await.is_err());
        assert!(
            custody
                .sign(foreign, &material, b"header.payload")
                .await
                .is_err()
        );
        failed.store(true, Ordering::SeqCst);
        assert!(
            custody
                .sign(ctx, &material, b"header.payload")
                .await
                .is_err()
        );
        assert!(custody.seal(ctx, b"secret").await.is_err());
    }
    #[tokio::test]
    async fn vault_envelope_kms_rejects_every_namespace_dimension() {
        use identity_core_adapters::vault_envelope::{ConnectionSecretKind, VaultEnvelope};
        use identity_core_application::vault::VaultContext;
        use identity_core_domain::{
            delegation::{ConnectionId, DelegationContext},
            identity::IdentityRef,
        };
        let rng = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let failed = Arc::new(AtomicBool::new(false));
        let custody = KmsCustody::envelope_only(
            Mock {
                pair: EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_ASN1_SIGNING,
                    document.as_ref(),
                    &rng,
                )
                .unwrap(),
                records: Mutex::new(HashMap::new()),
                failed: failed.clone(),
            },
            WRAP.into(),
        )
        .unwrap();
        assert!(custody.provision(context(), Some(SIGN)).await.is_err());
        let vault = VaultEnvelope::new(custody);
        let ctx = VaultContext {
            owner: DelegationContext {
                product: Uuid::from_u128(1),
                deployment: Uuid::from_u128(2),
                owner: IdentityRef::new(
                    IdentityId::from_uuid(Uuid::from_u128(3)),
                    IdentityScope::Application {
                        directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(4)),
                    },
                ),
            },
            connection: ConnectionId::from_uuid(Uuid::from_u128(5)),
            generation: 1,
        };
        let cipher = vault
            .seal(ctx, ConnectionSecretKind::Refresh, b"vault-canary")
            .await
            .unwrap();
        assert_eq!(
            vault
                .open(ctx, ConnectionSecretKind::Refresh, &cipher)
                .await
                .unwrap(),
            b"vault-canary"
        );
        let mut alternatives = vec![];
        let mut c = ctx;
        c.owner.product = Uuid::from_u128(9);
        alternatives.push(c);
        c = ctx;
        c.owner.deployment = Uuid::from_u128(9);
        alternatives.push(c);
        c = ctx;
        c.generation = 2;
        alternatives.push(c);
        c = ctx;
        c.connection = ConnectionId::from_uuid(Uuid::from_u128(9));
        alternatives.push(c);
        c = ctx;
        c.owner.owner = IdentityRef::new(
            IdentityId::from_uuid(Uuid::from_u128(9)),
            ctx.owner.owner.scope(),
        );
        alternatives.push(c);
        c = ctx;
        c.owner.owner = IdentityRef::new(ctx.owner.owner.id(), IdentityScope::Management);
        alternatives.push(c);
        for other in alternatives {
            assert!(
                vault
                    .open(other, ConnectionSecretKind::Refresh, &cipher)
                    .await
                    .is_err()
            );
        }
        for purpose in [
            ConnectionSecretKind::Access,
            ConnectionSecretKind::Connector,
            ConnectionSecretKind::State,
        ] {
            assert!(vault.open(ctx, purpose, &cipher).await.is_err());
        }
        let mut damaged = cipher.clone();
        damaged[0] ^= 1;
        assert!(
            vault
                .open(ctx, ConnectionSecretKind::Refresh, &damaged)
                .await
                .is_err()
        );
        failed.store(true, Ordering::SeqCst);
        assert!(
            vault
                .open(ctx, ConnectionSecretKind::Refresh, &cipher)
                .await
                .is_err()
        );
    }
}
