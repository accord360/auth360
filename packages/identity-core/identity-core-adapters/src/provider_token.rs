//! Independent upstream ID-token validation; no remotely supplied key URLs are followed.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use identity_core_application::ports::error::DependencyError as Error;
use serde::Deserialize;
/// Minimal protected header; critical extensions and remote keys are not supported.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    /// Exactly RS256 or ES256.
    alg: String,
    /// Bounded optional key selector.
    kid: Option<String>,
    /// Optional JWT type only.
    typ: Option<String>,
}
/// Audience may be one value or an explicit array under OIDC.
#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    /// Single relying party.
    One(String),
    /// Multiple relying parties; azp becomes mandatory.
    Many(Vec<String>),
}
/// Verified upstream identity. Claims remain private until cryptographic validation completes.
#[derive(Deserialize)]
pub struct Claims {
    /// Exact issuer.
    pub iss: String,
    /// Stable opaque subject, never replaced with an email match.
    pub sub: String,
    /// Intended client registration.
    aud: Audience,
    /// Authorized party for a multi-audience token.
    azp: Option<String>,
    /// Required expiry.
    exp: i64,
    /// Required issuance time.
    iat: i64,
    /// Optional not-before time.
    nbf: Option<i64>,
    /// Exact transaction nonce.
    nonce: String,
    /// Signed upstream authentication time, mandatory for explicit fresh-proof workflows.
    pub auth_time: Option<i64>,
    /// Optional email; only verified values may enroll new local identities.
    pub email: Option<String>,
    /// No missing/unverified email is treated as owned.
    pub email_verified: Option<bool>,
    /// Optional display profile.
    pub name: Option<String>,
}
/// Validates supported signature algorithms, exact claims and a fresh transaction nonce.
pub fn validate(
    token: &str,
    jwks: &serde_json::Value,
    issuer: &str,
    client: &str,
    nonce: &str,
) -> Result<Claims, Error> {
    if token.len() > 32768 {
        return Err(Error::InvalidData);
    }
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::InvalidData);
    }
    let decode = |s: &str| B64.decode(s).map_err(|_| Error::InvalidData);
    let header: Header =
        serde_json::from_slice(&decode(parts[0])?).map_err(|_| Error::InvalidData)?;
    if !["RS256", "ES256"].contains(&header.alg.as_str())
        || header.typ.as_deref().is_some_and(|v| v != "JWT")
        || header
            .kid
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 256)
    {
        return Err(Error::InvalidData);
    }
    let keys = jwks
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or(Error::InvalidData)?;
    if keys.is_empty() || keys.len() > 32 {
        return Err(Error::InvalidData);
    }
    let candidates: Vec<_> = keys
        .iter()
        .filter(|k| {
            header
                .kid
                .as_ref()
                .is_none_or(|id| k["kid"].as_str() == Some(id.as_str()))
                && k["alg"].as_str().is_none_or(|a| a == header.alg)
                && k["use"].as_str().is_none_or(|u| u == "sig")
                && k.get("key_ops").is_none_or(|ops| {
                    ops.as_array()
                        .is_some_and(|ops| ops.iter().any(|op| op.as_str() == Some("verify")))
                })
                && k["kty"].as_str() == Some(if header.alg == "RS256" { "RSA" } else { "EC" })
        })
        .collect();
    if candidates.len() != 1 {
        return Err(Error::InvalidData);
    }
    let key = candidates[0];
    let sig = decode(parts[2])?;
    let message = format!("{}.{}", parts[0], parts[1]);
    let field = |name: &str| {
        key[name]
            .as_str()
            .ok_or(Error::InvalidData)
            .and_then(decode)
    };
    if header.alg == "RS256" {
        let n = field("n")?;
        let e = field("e")?;
        if !(256..=1024).contains(&n.len()) || e.is_empty() || e.len() > 4 {
            return Err(Error::InvalidData);
        }
        ring::signature::RsaPublicKeyComponents { n: &n, e: &e }
            .verify(
                &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                message.as_bytes(),
                &sig,
            )
            .map_err(|_| Error::InvalidData)?;
    } else {
        if key["crv"].as_str() != Some("P-256") {
            return Err(Error::InvalidData);
        }
        let x = field("x")?;
        let y = field("y")?;
        if x.len() != 32 || y.len() != 32 {
            return Err(Error::InvalidData);
        }
        let mut public = vec![4];
        public.extend(x);
        public.extend(y);
        ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, public)
            .verify(message.as_bytes(), &sig)
            .map_err(|_| Error::InvalidData)?;
    }
    let claims: Claims =
        serde_json::from_slice(&decode(parts[1])?).map_err(|_| Error::InvalidData)?;
    let audiences: Vec<&str> = match &claims.aud {
        Audience::One(v) => vec![v.as_str()],
        Audience::Many(v) => v.iter().map(String::as_str).collect(),
    };
    let now = jiff::Timestamp::now().as_second();
    if claims.iss != issuer
        || claims.sub.is_empty()
        || claims.sub.len() > 512
        || claims.nonce != nonce
        || !audiences.contains(&client)
        || audiences.len() > 10
        || (audiences.len() > 1 && claims.azp.as_deref() != Some(client))
        || claims.azp.as_deref().is_some_and(|azp| azp != client)
        || claims.exp <= now
        || claims.iat > now + 60
        || claims.iat < now - 86400
        || claims.exp <= claims.iat
        || claims.exp > now + 86400
        || claims.nbf.is_some_and(|n| n > now + 60)
    {
        return Err(Error::InvalidData);
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;
    /// Independently signs both valid and deliberately invalid claim sets.
    #[test]
    fn signature_audience_issuer_nonce_and_time_are_required() {
        let random = ring::rand::SystemRandom::new();
        let document = ring::signature::EcdsaKeyPair::generate_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &random,
        )
        .unwrap();
        let key = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            document.as_ref(),
            &random,
        )
        .unwrap();
        let public = key.public_key().as_ref();
        let jwks = serde_json::json!({"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","kid":"one","x":B64.encode(&public[1..33]),"y":B64.encode(&public[33..])}]});
        let now = jiff::Timestamp::now().as_second();
        let valid = serde_json::json!({"iss":"https://provider.example.test","sub":"subject","aud":"client","iat":now,"exp":now+300,"nonce":"nonce"});
        let sign = |claims: &serde_json::Value| {
            let message = format!(
                "{}.{}",
                B64.encode(br#"{"alg":"ES256","kid":"one"}"#),
                B64.encode(serde_json::to_vec(claims).unwrap())
            );
            let signature = key.sign(&random, message.as_bytes()).unwrap();
            format!("{message}.{}", B64.encode(signature.as_ref()))
        };
        assert!(
            validate(
                &sign(&valid),
                &jwks,
                "https://provider.example.test",
                "client",
                "nonce"
            )
            .is_ok()
        );
        for (field, value) in [
            ("iss", serde_json::json!("https://evil.example.test")),
            ("aud", serde_json::json!("other-client")),
            ("aud", serde_json::json!(["client", "other"])),
            ("nonce", serde_json::json!("wrong")),
            ("exp", serde_json::json!(now - 1)),
            ("iat", serde_json::json!(now + 120)),
            ("nbf", serde_json::json!(now + 120)),
            ("sub", serde_json::json!("")),
        ] {
            let mut claims = valid.clone();
            claims[field] = value;
            assert!(
                validate(
                    &sign(&claims),
                    &jwks,
                    "https://provider.example.test",
                    "client",
                    "nonce"
                )
                .is_err(),
                "{field}"
            );
        }
        let mut tampered = sign(&valid);
        let signature = tampered.rfind('.').unwrap() + 1;
        let replacement = if &tampered[signature..signature + 1] == "A" {
            "B"
        } else {
            "A"
        };
        tampered.replace_range(signature..signature + 1, replacement);
        assert!(
            validate(
                &tampered,
                &jwks,
                "https://provider.example.test",
                "client",
                "nonce"
            )
            .is_err()
        );
        let duplicate =
            serde_json::json!({"keys":[jwks["keys"][0].clone(),jwks["keys"][0].clone()]});
        assert!(
            validate(
                &sign(&valid),
                &duplicate,
                "https://provider.example.test",
                "client",
                "nonce"
            )
            .is_err()
        );
    }
}
