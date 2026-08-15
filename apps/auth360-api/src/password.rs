use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};

use crate::{AppState, config::SecretKey, error::KernelError};

const MIN_PASSWORD_BYTES: usize = 12;
const MAX_PASSWORD_BYTES: usize = 1024;

fn hasher(pepper: &SecretKey) -> Result<Argon2<'_>, KernelError> {
    let params = Params::new(19_456, 2, 1, None).map_err(|_| KernelError::Internal)?;
    Argon2::new_with_secret(
        pepper.expose_to_crypto(),
        Algorithm::Argon2id,
        Version::V0x13,
        params,
    )
    .map_err(|_| KernelError::Internal)
}

pub(crate) fn dummy_hash(pepper: &SecretKey) -> Result<String, KernelError> {
    let salt = SaltString::encode_b64(&[0_u8; 16]).map_err(|_| KernelError::Internal)?;
    hasher(pepper)?
        .hash_password(b"auth360-enumeration-resistant-dummy", &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| KernelError::Internal)
}

pub(crate) fn hash(
    state: &AppState,
    password: &str,
    pepper: &SecretKey,
) -> Result<String, KernelError> {
    if !(MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&password.len()) {
        return Err(KernelError::field_validation(
            "password",
            "password must contain 12-1024 bytes",
        ));
    }
    let mut salt = [0_u8; 16];
    state.fill_random(&mut salt)?;
    let salt = SaltString::encode_b64(&salt).map_err(|_| KernelError::Internal)?;
    hasher(pepper)?
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| KernelError::Internal)
}

pub(crate) fn verify(password: &str, encoded: &str, pepper: &SecretKey) -> bool {
    let Ok(hash) = PasswordHash::new(encoded) else {
        return false;
    };
    hasher(pepper)
        .and_then(|hasher| {
            hasher
                .verify_password(password.as_bytes(), &hash)
                .map_err(|_| KernelError::unauthorized())
        })
        .is_ok()
}

pub(crate) fn needs_rehash(encoded: &str) -> bool {
    !encoded.starts_with("$argon2id$v=19$m=19456,t=2,p=1$")
}

#[cfg(test)]
mod tests {
    use crate::{AppState, config::SecretKey};

    use super::{hash, needs_rehash, verify};

    #[tokio::test]
    async fn password_hashes_are_salted_bounded_and_pepper_specific() {
        let state = AppState::test_without_database();
        let pepper = SecretKey::for_tests(21);
        let other = SecretKey::for_tests(22);
        let first = hash(&state, "correct horse battery", &pepper).unwrap();
        let second = hash(&state, "correct horse battery", &pepper).unwrap();
        assert!(first.starts_with("$argon2id$"));
        assert_ne!(first, second);
        assert!(verify("correct horse battery", &first, &pepper));
        assert!(!verify("wrong horse battery", &first, &pepper));
        assert!(!verify("correct horse battery", &first, &other));
        assert!(hash(&state, "too-short", &pepper).is_err());
        assert!(hash(&state, &"x".repeat(1025), &pepper).is_err());
        assert!(!needs_rehash(&first));
        assert!(needs_rehash("$argon2id$v=19$m=4096,t=1,p=1$old"));
    }
}
