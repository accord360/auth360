//! Temporary local-only helper: inserts one active ES256 signing key for an existing Realm.
//!
//! Signing-key provisioning has no admin API yet (a documented gap — see tasks.md 10.2), so this
//! exists only to unblock manual/E2E testing of a Realm created through the console. Not for
//! production or CI use. Delete once a real signing-key management surface exists.

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use sqlx::postgres::PgPoolOptions;

use auth360_api::config::SecurityConfig;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let realm_id = std::env::args()
        .nth(1)
        .ok_or("usage: seed_signing_key <realm_id>")?;
    let security = SecurityConfig::from_env()?;
    let key = security
        .development_key_encryption_key
        .clone()
        .ok_or("AUTH360_SIGNING_BACKEND=local_dev is required")?;
    let database_url = std::env::var("DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await?;

    let random = SystemRandom::new();
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
        .map_err(|_| std::io::Error::other("could not generate ES256 key"))?;
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref(), &random)
            .map_err(|_| std::io::Error::other("could not load ES256 key"))?;
    let public = pair.public_key().as_ref();
    let kid = format!("dev-{}", &realm_id[realm_id.len().saturating_sub(8)..]);
    let mut encryption_nonce = [0_u8; 12];
    random
        .fill(&mut encryption_nonce)
        .map_err(|_| std::io::Error::other("could not generate key nonce"))?;
    let cipher = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key.expose_to_crypto())
            .map_err(|_| std::io::Error::other("could not create key cipher"))?,
    );
    let mut encrypted_private_key = document.as_ref().to_vec();
    cipher
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(encryption_nonce),
            Aad::empty(),
            &mut encrypted_private_key,
        )
        .map_err(|_| std::io::Error::other("could not encrypt ES256 key"))?;
    let public_jwk = serde_json::json!({
        "kty": "EC",
        "use": "sig",
        "crv": "P-256",
        "alg": "ES256",
        "kid": kid,
        "x": base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &public[1..33]),
        "y": base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &public[33..65]),
    });

    let key_id = format!("key_{}", uuid_like());
    sqlx::query(
        "INSERT INTO signing_keys(
            id, realm_id, kid, algorithm, status, public_jwk, encrypted_private_key,
            encryption_nonce, backend_ref, not_before
         ) VALUES($1,$2,$3,'ES256','active',$4,$5,$6,$7,NOW())",
    )
    .bind(&key_id)
    .bind(&realm_id)
    .bind(&kid)
    .bind(public_jwk)
    .bind(encrypted_private_key)
    .bind(encryption_nonce.to_vec())
    .bind(format!("local-dev:{kid}"))
    .execute(&pool)
    .await?;

    println!("signing_key_id={key_id}");
    Ok(())
}

fn uuid_like() -> String {
    let mut bytes = [0_u8; 16];
    SystemRandom::new().fill(&mut bytes).unwrap();
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
