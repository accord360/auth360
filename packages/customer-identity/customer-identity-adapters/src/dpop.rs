//! Bounded ES256 DPoP proof verification; replay insertion belongs to the issuance transaction.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use customer_identity_application::protocol::ProtocolError;
use serde::Deserialize;
use sha2::{Digest, Sha256};
/// Public P-256 proof key; private and remote key parameters are rejected.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofKey {
    /// Key family.
    kty: String,
    /// Named curve.
    crv: String,
    /// Unsigned fixed-width x coordinate.
    x: String,
    /// Unsigned fixed-width y coordinate.
    y: String,
}
/// Protected proof header, without algorithm negotiation or remote key lookup.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofHeader {
    /// Must be dpop+jwt.
    typ: String,
    /// Must be ES256.
    alg: String,
    /// Embedded public key.
    jwk: ProofKey,
}
/// Bounded proof claims used by all supported grant and resource paths.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofClaims {
    /// Unique proof identifier, scoped to its public key.
    jti: String,
    /// Exact HTTP method.
    htm: String,
    /// Exact configured endpoint URL without query or fragment.
    htu: String,
    /// Proof generation time.
    iat: i64,
    /// Access-token hash required on protected resource requests.
    ath: Option<String>,
}
/// Verified public binding and bounded replay-storage digest.
pub(crate) struct VerifiedProof {
    /// RFC 7638 public-key thumbprint.
    pub thumbprint: String,
    /// Digest of key and jti; no arbitrary unbounded attacker strings are persisted.
    pub replay_digest: Vec<u8>,
    /// Retain beyond the entire accepted proof window.
    pub expires_at: i64,
}
/// Validates syntax, public key, signature, request binding and freshness before replay storage.
pub(crate) fn verify(
    proof: &str,
    method: &str,
    target: &str,
    token: Option<&str>,
    now: i64,
) -> Result<VerifiedProof, ProtocolError> {
    let invalid = ProtocolError::InvalidProof;
    if proof.len() > 8192 {
        return Err(invalid);
    }
    let parts: Vec<_> = proof.split('.').collect();
    if parts.len() != 3 {
        return Err(invalid);
    }
    let header: ProofHeader =
        serde_json::from_slice(&B64.decode(parts[0]).map_err(|_| invalid)?).map_err(|_| invalid)?;
    let claims: ProofClaims =
        serde_json::from_slice(&B64.decode(parts[1]).map_err(|_| invalid)?).map_err(|_| invalid)?;
    let key = header.jwk;
    if header.typ != "dpop+jwt"
        || header.alg != "ES256"
        || key.kty != "EC"
        || key.crv != "P-256"
        || claims.jti.is_empty()
        || claims.jti.len() > 128
        || claims.htm != method
        || claims.htu != target
        || claims.iat.abs_diff(now) > 60
    {
        return Err(invalid);
    }
    match (token, claims.ath.as_deref()) {
        (None, None) => {}
        (Some(token), Some(ath)) if ath == B64.encode(Sha256::digest(token.as_bytes())) => {}
        _ => return Err(invalid),
    }
    let x = B64.decode(&key.x).map_err(|_| invalid)?;
    let y = B64.decode(&key.y).map_err(|_| invalid)?;
    if x.len() != 32 || y.len() != 32 || B64.encode(&x) != key.x || B64.encode(&y) != key.y {
        return Err(invalid);
    }
    let mut public = vec![4];
    public.extend(x);
    public.extend(y);
    let signature = B64.decode(parts[2]).map_err(|_| invalid)?;
    identity_core_adapters::signing::verify_es256(
        &public,
        format!("{}.{}", parts[0], parts[1]).as_bytes(),
        &signature,
    )
    .map_err(|_| invalid)?;
    let canonical = serde_json::json!({"crv":"P-256","kty":"EC","x":key.x,"y":key.y}).to_string();
    let thumbprint = B64.encode(Sha256::digest(canonical.as_bytes()));
    let replay_digest = Sha256::digest(format!("{thumbprint}\0{}", claims.jti).as_bytes()).to_vec();
    Ok(VerifiedProof {
        thumbprint,
        replay_digest,
        expires_at: now.checked_add(121).ok_or(invalid)?,
    })
}
