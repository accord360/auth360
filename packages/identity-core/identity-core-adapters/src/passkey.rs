//! High-level WebAuthn verification with server-only, versioned durable state.
//!
//! No serialized state from this module may be placed in browser cookies or
//! public DTOs. The product owns ceremony storage, policy and atomic consumption.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use identity_core_application::passkey::{
    CredentialResponse, PasskeyError as Error, PasskeyVerifier, ServerData, StartedCeremony,
    VerifiedCredential,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;

/// Validated exact-origin verifier. Debug excludes configuration/state details.
pub struct WebauthnPasskeys {
    /// High-level library API; no permissive origin or presence-only switches.
    verifier: Webauthn,
}

impl WebauthnPasskeys {
    /// Enforces DNS/public-suffix invariants for every product consumer. Only
    /// explicit local development may use the single-label `localhost` RP.
    pub fn validate_rp_id(rp_id: &str, local: bool) -> Result<(), Error> {
        if rp_id.is_empty()
            || rp_id.len() > 253
            || rp_id.parse::<std::net::IpAddr>().is_ok()
            || rp_id.ends_with('.')
            || url::Host::parse(rp_id)
                .ok()
                .map(|host| host.to_string())
                .as_deref()
                != Some(rp_id)
            || rp_id.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || (!(local && rp_id == "localhost") && psl::domain_str(rp_id).is_none())
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    /// Produces ordinary-shaped public options for a non-authenticating decoy.
    /// No state is returned or accepted for this path, so no identity can be issued.
    pub fn decoy_authentication(&self) -> Result<Vec<u8>, Error> {
        let (options, _) = without_vendor_logs(|| self.verifier.start_passkey_authentication(&[]))
            .map_err(|_| Error::Unavailable)?;
        serde_json::to_vec(&options).map_err(|_| Error::Unavailable)
    }
    /// Stable deployment-keyed fake descriptors mitigate obvious identifier
    /// enumeration signals. The seed must remain server-side and stable across
    /// replicas; credential IDs are public hints and never authentication proof.
    pub fn fake_credential_ids(&self, seed: &[u8; 32]) -> Result<Vec<Vec<u8>>, Error> {
        use webauthn_rs::fake::{FakePasskeyDistribution, WebauthnFakeCredentialGenerator};
        let generator = WebauthnFakeCredentialGenerator::<FakePasskeyDistribution>::new(seed)
            .map_err(|_| Error::Unavailable)?;
        let mut ids = Vec::new();
        for index in 0u32..100 {
            ids.extend(
                without_vendor_logs(|| generator.generate(&index.to_be_bytes()))
                    .map_err(|_| Error::Unavailable)?,
            );
            if ids.len() >= 20 {
                ids.truncate(20);
                return Ok(ids);
            }
        }
        Err(Error::Unavailable)
    }
    /// Builds a valid-RP, exact-origin verifier; products additionally pin
    /// RP/origin identity and custody in their installation storage.
    /// Only explicit local mode permits HTTP on the `localhost` DNS name.
    pub fn new(rp_id: &str, origins: &[String], local: bool) -> Result<Self, Error> {
        Self::validate_rp_id(rp_id, local)?;
        if origins.is_empty() || origins.len() > 8 {
            return Err(Error::Invalid);
        }
        let mut parsed = Vec::new();
        for value in origins {
            let origin = Url::parse(value).map_err(|_| Error::Invalid)?;
            if origin.origin().ascii_serialization() != *value
                || !origin.username().is_empty()
                || origin.password().is_some()
                || origin.query().is_some()
                || origin.fragment().is_some()
                || origin.path() != "/"
                || origin.host_str().is_none()
                || origin
                    .host_str()
                    .is_some_and(|host| host.parse::<std::net::IpAddr>().is_ok())
                || !(origin.scheme() == "https"
                    || (local
                        && origin.scheme() == "http"
                        && origin.host_str() == Some("localhost")
                        && rp_id == "localhost"))
            {
                return Err(Error::Invalid);
            }
            if parsed.contains(&origin) {
                return Err(Error::Invalid);
            }
            parsed.push(origin);
        }
        let mut builder = WebauthnBuilder::new(rp_id, &parsed[0])
            .map_err(|_| Error::Invalid)?
            .timeout(std::time::Duration::from_secs(300));
        for origin in parsed.iter().skip(1) {
            builder = builder.append_allowed_origin(origin);
        }
        Ok(Self {
            verifier: builder.build().map_err(|_| Error::Invalid)?,
        })
    }
}

/// Schema marker prevents a pending ceremony being misdecoded after an upgrade.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored<T> {
    /// State codec version, changed explicitly on incompatible upgrades.
    version: u8,
    /// Registration, assertion or public credential representation.
    value: T,
}

/// Decodes trusted bounded storage without exposing vendor diagnostics.
fn decode<T: DeserializeOwned>(data: &ServerData) -> Result<T, Error> {
    let value: Stored<T> = serde_json::from_slice(data.expose()).map_err(|_| Error::Invalid)?;
    if value.version != 1 {
        return Err(Error::Invalid);
    }
    Ok(value.value)
}
/// Encodes server-only state, retaining the common payload limit.
fn encode<T: Serialize>(value: T) -> Result<ServerData, Error> {
    ServerData::new(
        serde_json::to_vec(&Stored { version: 1, value }).map_err(|_| Error::Unavailable)?,
    )
}
/// Prepares public options separately from server state to prevent accidental leaks.
fn started<T: Serialize, S: Serialize>(options: T, state: S) -> Result<StartedCeremony, Error> {
    Ok(StartedCeremony {
        public_options: serde_json::to_vec(&options).map_err(|_| Error::Unavailable)?,
        state: encode(state)?,
    })
}
/// Vendor trace/debug events include full ceremony material. Verification is
/// synchronous, so suppress its subscriber locally without changing the product's
/// surrounding safe audit/telemetry or the process-wide logging configuration.
fn without_vendor_logs<T>(verify: impl FnOnce() -> T) -> T {
    tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), verify)
}

/// Product embedding policy is checked explicitly on both ceremony types.
/// The pinned verifier checks registration crossOrigin but its assertion path
/// does not reject that flag; the signed client data must satisfy this boundary
/// before the library performs its independent cryptographic verification.
#[derive(Deserialize)]
struct Embedding {
    /// Absent on older top-level clients; malformed/null values fail decoding.
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
    /// Embedded top-level-origin claims are outside this product's supported flow.
    #[serde(rename = "topOrigin")]
    top_origin: Option<String>,
}

/// Rejects embedded assertions without trusting client metadata as authentication.
fn require_top_level(client_data: &[u8]) -> Result<(), Error> {
    let embedding: Embedding = serde_json::from_slice(client_data).map_err(|_| Error::Invalid)?;
    if embedding.cross_origin || embedding.top_origin.is_some() {
        return Err(Error::Invalid);
    }
    Ok(())
}
/// Validates and serializes a verified public credential.
fn verified(
    key: Passkey,
    result: Option<AuthenticationResult>,
) -> Result<VerifiedCredential, Error> {
    if key.cred_id().is_empty() || key.cred_id().len() > 1024 {
        return Err(Error::Invalid);
    }
    let metadata: Credential = key.clone().into();
    if !metadata.user_verified || (metadata.backup_state && !metadata.backup_eligible) {
        return Err(Error::Invalid);
    }
    Ok(VerifiedCredential {
        credential_id: key.cred_id().to_vec(),
        credential: encode(key)?,
        counter: Some(
            result
                .as_ref()
                .map_or(metadata.counter, AuthenticationResult::counter),
        ),
        backup_eligible: Some(metadata.backup_eligible),
        backup_state: Some(metadata.backup_state),
    })
}

impl PasskeyVerifier for WebauthnPasskeys {
    /// High-level registration requires user verification and attestation `none`.
    fn start_registration(
        &self,
        handle: &[u8; 16],
        account_name: &str,
        display_name: &str,
        existing: &[ServerData],
    ) -> Result<StartedCeremony, Error> {
        if account_name.is_empty()
            || account_name.len() > 1024
            || display_name.is_empty()
            || display_name.len() > 1024
            || existing.len() > 20
        {
            return Err(Error::Invalid);
        }
        let keys = existing
            .iter()
            .map(decode::<Passkey>)
            .collect::<Result<Vec<_>, _>>()?;
        let excluded = keys.iter().map(|key| key.cred_id().clone()).collect();
        let (mut options, state) = without_vendor_logs(|| {
            self.verifier.start_passkey_registration(
                Uuid::from_bytes(*handle),
                account_name,
                display_name,
                Some(excluded),
            )
        })
        .map_err(|_| Error::Invalid)?;
        // We need the verified UV result, not optional modality details. Leave
        // required UV/credential protection intact while avoiding a UVM request.
        if let Some(extensions) = options.public_key.extensions.as_mut() {
            extensions.uvm = None;
        }
        started(options, state)
    }
    /// The library verifies attestation/client binding without accepting browser state.
    fn finish_registration(
        &self,
        response: &CredentialResponse,
        state: &ServerData,
    ) -> Result<VerifiedCredential, Error> {
        let response: RegisterPublicKeyCredential =
            serde_json::from_slice(response.expose()).map_err(|_| Error::Invalid)?;
        require_top_level(&response.response.client_data_json)?;
        if response.type_ != "public-key"
            || response.raw_id.is_empty()
            || response.raw_id.len() > 1024
            || URL_SAFE_NO_PAD.decode(&response.id).ok().as_deref()
                != Some(response.raw_id.as_slice())
        {
            return Err(Error::Invalid);
        }
        let state: PasskeyRegistration = decode(state)?;
        let key =
            without_vendor_logs(|| self.verifier.finish_passkey_registration(&response, &state))
                .map_err(|_| Error::Invalid)?;
        if key.cred_id().as_slice() != response.raw_id {
            return Err(Error::Invalid);
        }
        verified(key, None)
    }
    /// Identifier-first authentication accepts only the product's scoped snapshot.
    fn start_authentication(&self, credentials: &[ServerData]) -> Result<StartedCeremony, Error> {
        if credentials.is_empty() || credentials.len() > 20 {
            return Err(Error::Invalid);
        }
        let keys = credentials
            .iter()
            .map(decode::<Passkey>)
            .collect::<Result<Vec<_>, _>>()?;
        let (options, state) =
            without_vendor_logs(|| self.verifier.start_passkey_authentication(&keys))
                .map_err(|_| Error::Invalid)?;
        started(options, state)
    }
    /// Verifies UP/UV and signature against the exact stored state; optional handles
    /// must match the opaque account handle even in identifier-first flows.
    fn finish_authentication(
        &self,
        response: &CredentialResponse,
        state: &ServerData,
        credential: &ServerData,
        handle: &[u8; 16],
    ) -> Result<VerifiedCredential, Error> {
        let response: PublicKeyCredential =
            serde_json::from_slice(response.expose()).map_err(|_| Error::Invalid)?;
        require_top_level(&response.response.client_data_json)?;
        if response.type_ != "public-key"
            || response.raw_id.is_empty()
            || response.raw_id.len() > 1024
            || URL_SAFE_NO_PAD.decode(&response.id).ok().as_deref()
                != Some(response.raw_id.as_slice())
        {
            return Err(Error::Invalid);
        }
        if response
            .response
            .user_handle
            .as_ref()
            .is_some_and(|value| value.as_slice() != handle)
        {
            return Err(Error::Invalid);
        }
        let state: PasskeyAuthentication = decode(state)?;
        let mut key: Passkey = decode(credential)?;
        let result = without_vendor_logs(|| {
            self.verifier
                .finish_passkey_authentication(&response, &state)
        })
        .map_err(|_| Error::Invalid)?;
        // The high-level library permits legacy backup-eligibility upgrades.
        // Auth360 enrolls new credentials only and enforces immutable BE instead.
        let metadata: Credential = key.clone().into();
        if !result.user_verified()
            || result.cred_id() != key.cred_id()
            || result.backup_eligible() != metadata.backup_eligible
        {
            return Err(Error::Invalid);
        }
        key.update_credential(&result).ok_or(Error::Invalid)?;
        verified(key, Some(result))
    }
}

#[cfg(test)]
mod tests {
    //! Configuration and disclosure tests; signed-ceremony fixtures are separate.
    use super::*;
    /// Only exact secure origins and explicit localhost development are accepted.
    #[test]
    fn rejects_untrusted_origins() {
        for rp in [
            "com",
            "co.uk",
            "github.io",
            "co..uk",
            "-id.example.test",
            "ID.EXAMPLE.TEST",
            "id.example.test.",
            "127.0.0.1",
        ] {
            assert!(WebauthnPasskeys::validate_rp_id(rp, false).is_err());
        }
        for origin in [
            "http://id.example.test",
            "https://id.example.test/path",
            "https://id.example.test?query=1",
            "https://id.example.test#fragment",
            "https://user@id.example.test",
            "https://127.0.0.1",
        ] {
            assert!(WebauthnPasskeys::new("id.example.test", &[origin.into()], false).is_err());
        }
        assert!(
            WebauthnPasskeys::new("localhost", &["http://localhost:3012".into()], true).is_ok()
        );
        assert!(
            WebauthnPasskeys::new("localhost", &["http://localhost:3012".into()], false).is_err()
        );
        assert!(
            WebauthnPasskeys::new(
                "other.example.test",
                &["https://id.example.test".into()],
                false
            )
            .is_err()
        );
    }
    /// Public options contain no server-state codec and malformed replies fail safely.
    #[test]
    fn state_is_separate_and_responses_are_bounded() {
        let verifier = WebauthnPasskeys::new(
            "id.example.test",
            &["https://id.example.test".into()],
            false,
        )
        .unwrap();
        let started = verifier
            .start_registration(Uuid::new_v4().as_bytes(), "account", "Account", &[])
            .unwrap();
        let options: serde_json::Value = serde_json::from_slice(&started.public_options).unwrap();
        assert_eq!(
            options["publicKey"]["authenticatorSelection"]["userVerification"],
            "required"
        );
        assert!(options.get("version").is_none());
        assert!(options["publicKey"]["extensions"]["uvm"].is_null());
        assert!(!format!("{:?}", started.state).contains("challenge"));
        assert!(
            verifier
                .finish_registration(
                    &CredentialResponse::new(b"{}".to_vec()).unwrap(),
                    &started.state
                )
                .is_err()
        );
        assert!(CredentialResponse::new(vec![0; 65_537]).is_err());
    }
}
