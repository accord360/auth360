//! Reusable test-only software authenticator. No production credential material.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use identity_core_application::passkey::StartedCeremony;
use ring::{
    digest,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_cbor_2::Value;
use serde_json::{Value as Json, json};
use std::collections::BTreeMap;

/// Software authenticator used only to construct independently signed test messages.
pub(crate) struct Authenticator {
    /// Ephemeral signing key; no real account or external device.
    key: EcdsaKeyPair,
    /// Stable public credential identifier for this fixture.
    pub(crate) id: Vec<u8>,
    /// Opaque subject handle.
    pub(crate) handle: [u8; 16],
}
impl Authenticator {
    /// Creates an independent P-256 key using real OS entropy.
    pub(crate) fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        Self {
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap(),
            id: vec![42; 32],
            handle: [17; 16],
        }
    }
    /// Hashes the RP ID and appends flags/counter according to WebAuthn wire format.
    fn auth_data(&self, rp: &str, flags: u8, counter: u32) -> Vec<u8> {
        let mut data = digest::digest(&digest::SHA256, rp.as_bytes())
            .as_ref()
            .to_vec();
        data.push(flags);
        data.extend(counter.to_be_bytes());
        data
    }
    /// Builds browser client data with the public challenge from begin.
    fn client_data(started: &StartedCeremony, kind: &str, origin: &str) -> Vec<u8> {
        let options: Json = serde_json::from_slice(&started.public_options).unwrap();
        serde_json::to_vec(&json!({"type":kind,"challenge":options["publicKey"]["challenge"],"origin":origin,"crossOrigin":false})).unwrap()
    }
    /// Generates a valid none-attestation registration, with configurable UP/UV/BE.
    pub(crate) fn registration(
        &self,
        started: &StartedCeremony,
        rp: &str,
        origin: &str,
        flags: u8,
    ) -> Json {
        self.registration_algorithm(started, rp, origin, flags, -7)
    }
    /// Produces unsupported-algorithm test data while retaining valid framing.
    pub(crate) fn registration_algorithm(
        &self,
        started: &StartedCeremony,
        rp: &str,
        origin: &str,
        flags: u8,
        algorithm: i128,
    ) -> Json {
        let public = self.key.public_key().as_ref();
        let cose = Value::Map(BTreeMap::from([
            (Value::Integer(1), Value::Integer(2)),
            (Value::Integer(3), Value::Integer(algorithm)),
            (Value::Integer(-1), Value::Integer(1)),
            (Value::Integer(-2), Value::Bytes(public[1..33].to_vec())),
            (Value::Integer(-3), Value::Bytes(public[33..65].to_vec())),
        ]));
        let mut data = self.auth_data(rp, flags | 0x40, 0);
        data.extend([0u8; 16]);
        data.extend((self.id.len() as u16).to_be_bytes());
        data.extend(&self.id);
        data.extend(serde_cbor_2::to_vec(&cose).unwrap());
        let attestation = Value::Map(BTreeMap::from([
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(BTreeMap::new())),
            (Value::Text("authData".into()), Value::Bytes(data)),
        ]));
        json!({"id":B64.encode(&self.id),"rawId":B64.encode(&self.id),"type":"public-key","response":{"attestationObject":B64.encode(serde_cbor_2::to_vec(&attestation).unwrap()),"clientDataJSON":B64.encode(Self::client_data(started,"webauthn.create",origin))},"extensions":{}})
    }
    /// Signs the exact authenticator data/client hash, with configurable failure inputs.
    pub(crate) fn assertion(
        &self,
        started: &StartedCeremony,
        rp: &str,
        origin: &str,
        flags: u8,
        counter: u32,
    ) -> Json {
        let client = Self::client_data(started, "webauthn.get", origin);
        let data = self.auth_data(rp, flags, counter);
        let mut signed = data.clone();
        signed.extend(digest::digest(&digest::SHA256, &client).as_ref());
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({"id":B64.encode(&self.id),"rawId":B64.encode(&self.id),"type":"public-key","response":{"authenticatorData":B64.encode(data),"clientDataJSON":B64.encode(client),"signature":B64.encode(signature.as_ref()),"userHandle":B64.encode(self.handle)},"extensions":{}})
    }
    /// Signs changed client data correctly, isolating binding checks from bad signatures.
    pub(crate) fn change_client(&self, mut value: Json, field: &str, replacement: Json) -> Json {
        let bytes = B64
            .decode(value["response"]["clientDataJSON"].as_str().unwrap())
            .unwrap();
        let mut client: Json = serde_json::from_slice(&bytes).unwrap();
        client[field] = replacement;
        let bytes = serde_json::to_vec(&client).unwrap();
        let mut signed = B64
            .decode(value["response"]["authenticatorData"].as_str().unwrap())
            .unwrap();
        signed.extend(digest::digest(&digest::SHA256, &bytes).as_ref());
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        value["response"]["clientDataJSON"] = json!(B64.encode(bytes));
        value["response"]["signature"] = json!(B64.encode(signature.as_ref()));
        value
    }
}
