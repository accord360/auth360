//! Data-plane contract fixtures, not evidence of a live OVH account or key.
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use identity_core_adapters::{
    ovh_kms::{OvhCustody, OvhHttp, OvhTransport},
    signing::verify_es256,
};
use identity_core_application::ports::{
    envelope::{EnvelopeContext, SecretEnvelope},
    error::DependencyError,
    opaque_token::{TokenContext, TokenPurpose},
    signing::Es256Signer,
};
use identity_core_domain::identity::{IdentityDirectoryId, IdentityId, IdentityScope};
use ring::{
    rand::SystemRandom,
    signature::{self, KeyPair},
};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Mutex};
use uuid::Uuid;
const WRAP: Uuid = Uuid::from_u128(10);
const SIGN: Uuid = Uuid::from_u128(11);
struct Fixture {
    pair: signature::EcdsaKeyPair,
    records: Mutex<HashMap<String, (Value, Value)>>,
    fault: &'static str,
}
impl Fixture {
    fn new(fault: &'static str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        )
        .unwrap();
        Self {
            pair: signature::EcdsaKeyPair::from_pkcs8(
                &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                pkcs8.as_ref(),
                &rng,
            )
            .unwrap(),
            records: Mutex::new(HashMap::new()),
            fault,
        }
    }
}
impl OvhTransport for Fixture {
    async fn call(
        &self,
        key: Uuid,
        operation: &'static str,
        body: Option<Value>,
    ) -> Result<Value, DependencyError> {
        if self.fault == "timeout" {
            std::future::pending::<()>().await;
        }
        if self.fault == "outage" {
            return Err(DependencyError::Unavailable);
        }
        let body = body.unwrap_or(Value::Null);
        match operation {
            "" | "public" => {
                let signing = key == SIGN;
                if operation == "public" && !signing {
                    return Err(DependencyError::Unavailable);
                }
                let point = self.pair.public_key().as_ref();
                let mut value = json!({"id":key,"type":if signing {"EC"} else {"oct"},"class":if signing {"KEY_PAIR"} else {"SECRET_KEY"},"curve":"P-256","state":"active","attributes":{"extractable":false},"operations":if signing {vec!["sign","verify"]} else {vec!["encrypt","decrypt"]},"keys":[{"kid":key,"kty":"EC","crv":"P-256","x":URL_SAFE_NO_PAD.encode(&point[1..33]),"y":URL_SAFE_NO_PAD.encode(&point[33..])}]});
                match self.fault {
                    "inactive" => value["state"] = json!("deactivated"),
                    "extractable" => value["attributes"]["extractable"] = json!(true),
                    "private" => value["keys"][0]["d"] = json!("private-canary"),
                    "wrong-id" => value["id"] = json!(Uuid::nil()),
                    "wrong-curve" => value["curve"] = json!("P-384"),
                    "wrong-public" => {
                        value["keys"][0]["x"] = json!(URL_SAFE_NO_PAD.encode([0; 32]))
                    }
                    _ => (),
                }
                // Match the live regional API: ordinary metadata has no JWK.
                if operation.is_empty() {
                    value.as_object_mut().unwrap().remove("keys");
                }
                Ok(value)
            }
            "encrypt" => {
                assert_eq!(body["context"].as_str().unwrap().len(), 43);
                let cipher = Uuid::new_v4().to_string();
                self.records.lock().unwrap().insert(
                    cipher.clone(),
                    (body["context"].clone(), body["plaintext"].clone()),
                );
                Ok(
                    json!({"ciphertext":if self.fault == "oversize" { "x".repeat(6145) } else {cipher}}),
                )
            }
            "decrypt" => {
                assert_eq!(body["context"].as_str().unwrap().len(), 43);
                let records = self.records.lock().unwrap();
                let (context, plain) = records
                    .get(body["ciphertext"].as_str().unwrap())
                    .ok_or(DependencyError::Unavailable)?;
                if context != &body["context"] {
                    return Err(DependencyError::Unavailable);
                }
                Ok(json!({"plaintext":plain}))
            }
            "sign" => {
                assert_eq!(body["alg"], "ES256");
                assert_eq!(body["isdigest"], true);
                // The fixture signs the original message and checks the exact prehash sent
                // over the wire. This catches double hashing and DER/raw confusion.
                let message: &[u8] = [
                    b"identity-core-ovh-signing-readiness-v1".as_slice(),
                    b"header.payload".as_slice(),
                ]
                .into_iter()
                .find(|m| {
                    body["message"]
                        == STANDARD.encode(ring::digest::digest(&ring::digest::SHA256, m))
                })
                .unwrap();
                let signature = self.pair.sign(&SystemRandom::new(), message).unwrap();
                let mut signature = signature.as_ref().to_vec();
                if self.fault == "bad-signature" {
                    signature[0] ^= 1;
                }
                Ok(json!({"signature":STANDARD.encode(signature)}))
            }
            _ => panic!("unapproved operation"),
        }
    }
}
fn context() -> EnvelopeContext {
    EnvelopeContext {
        token: TokenContext {
            scope: IdentityScope::Management,
            subject: IdentityId::from_uuid(Uuid::from_u128(1)),
            purpose: TokenPurpose::SigningKey,
        },
        record: IdentityId::from_uuid(Uuid::from_u128(2)),
    }
}
fn custody(fault: &'static str) -> OvhCustody<Fixture> {
    OvhCustody::new(Fixture::new(fault), WRAP, vec![SIGN]).unwrap()
}
#[tokio::test]
async fn real_es256_context_and_tampering() {
    let kms = custody("");
    let context = context();
    let material = kms
        .provision(context, Some(&SIGN.to_string()))
        .await
        .unwrap();
    let sig = kms
        .sign(context, &material, b"header.payload")
        .await
        .unwrap();
    verify_es256(&material.public_key, b"header.payload", &sig).unwrap();
    assert!(verify_es256(&material.public_key, b"different", &sig).is_err());
    let cipher = kms.seal(context, b"secret-canary").await.unwrap();
    assert_eq!(kms.open(context, &cipher).await.unwrap(), b"secret-canary");
    let changed = EnvelopeContext {
        record: IdentityId::from_uuid(Uuid::from_u128(3)),
        ..context
    };
    assert!(kms.open(changed, &cipher).await.is_err());
    assert!(
        kms.sign(changed, &material, b"header.payload")
            .await
            .is_err()
    );
    for token in [
        TokenContext {
            scope: IdentityScope::Application {
                directory_id: IdentityDirectoryId::from_uuid(Uuid::from_u128(4)),
            },
            ..context.token
        },
        TokenContext {
            subject: IdentityId::from_uuid(Uuid::from_u128(5)),
            ..context.token
        },
        TokenContext {
            purpose: TokenPurpose::ProviderSecret,
            ..context.token
        },
    ] {
        assert!(
            kms.open(EnvelopeContext { token, ..context }, &cipher)
                .await
                .is_err()
        );
    }
    for index in [0, 4, 20, cipher.len() - 1] {
        let mut bad = cipher.clone();
        bad[index] ^= 1;
        assert!(kms.open(context, &bad).await.is_err());
    }
    assert!(
        kms.provision(context, Some(&WRAP.to_string()))
            .await
            .is_err()
    );
    assert!(kms.provision(context, None).await.is_err());
    assert!(kms.seal(context, &[0; 4097]).await.is_err());
    assert!(kms.open(context, &[0; 6165]).await.is_err());
    assert!(kms.sign(context, &material, &[0; 65537]).await.is_err());
}
#[tokio::test]
async fn invalid_metadata_signatures_and_sanitized_errors() {
    for fault in [
        "inactive",
        "extractable",
        "private",
        "wrong-id",
        "wrong-curve",
        "wrong-public",
        "bad-signature",
        "outage",
        "oversize",
    ] {
        let err = custody(fault)
            .provision(context(), Some(&SIGN.to_string()))
            .await
            .err()
            .expect(fault);
        assert_eq!(format!("{err:?}"), "Unavailable");
    }
    assert!(OvhCustody::new(Fixture::new(""), WRAP, vec![WRAP]).is_err());
    assert!(OvhCustody::new(Fixture::new(""), WRAP, vec![SIGN, SIGN]).is_err());
    assert!(OvhCustody::envelope_only(Fixture::new(""), Uuid::nil()).is_err());
}
#[tokio::test]
async fn stalled_transport_is_bounded() {
    assert!(custody("timeout").seal(context(), b"secret").await.is_err());
}
#[test]
fn only_regional_https_endpoints() {
    assert!(OvhHttp::endpoint("https://ap-south-mum.okms.ovh.net").is_ok());
    for value in [
        "http://eu-west-rbx.okms.ovh.net",
        "https://evil.okms.ovh.net.attacker.com",
        "https://user@eu-west-rbx.okms.ovh.net",
        "https://eu-west-rbx.okms.ovh.net/path",
        "https://eu-west-rbx.okms.ovh.net?query",
        "https://127.0.0.1",
        "https://nested.region.okms.ovh.net",
    ] {
        assert!(OvhHttp::endpoint(value).is_err(), "{value}");
    }
    assert!(
        OvhHttp::connect(
            "https://eu-west-rbx.okms.ovh.net",
            WRAP,
            b"invalid",
            b"private-canary"
        )
        .is_err()
    );
}
