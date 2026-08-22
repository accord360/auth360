//! Development-only fixture for the hello resource-server example.
//!
//! It writes a disposable Realm and a single authorization code directly to the local database so
//! the real `/oauth/token`, JWKS, and resource-server HTTP paths can be exercised without making a
//! production API endpoint that manufactures identities or tokens. Do not run this against shared
//! or production data.

use hmac::{Hmac, Mac};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    digest,
    rand::{SecureRandom, SystemRandom},
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use sha2::Sha256;
use sqlx::postgres::PgPoolOptions;

use auth360_api::config::{SecretKey, SecurityConfig};

const REALM_ID: &str = "rlm_hello_e2e";
const REALM_SLUG: &str = "hello-e2e";
const CLIENT_ID: &str = "cli_hello_e2e";
const RESOURCE_ID: &str = "res_hello_e2e";
const SCOPE_ID: &str = "scp_hello_read";
const USER_ID: &str = "usr_hello_seed";
const REALM_USER_ID: &str = "rusr_hello_seed";
const SESSION_ID: &str = "russ_hello_seed";
const ROLE_ID: &str = "rrol_hello_reader";
const AUTHORIZATION_CODE: &str = "ac.hello-resource-server-e2e-code";
const CODE_VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~abc";
const REDIRECT_URI: &str = "http://127.0.0.1:4010/oauth/callback";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let security = SecurityConfig::from_env()?;
    let key = security
        .development_key_encryption_key
        .clone()
        .ok_or("AUTH360_SIGNING_BACKEND=local_dev is required")?;
    let realm_session_key = security
        .realm_session_key
        .as_ref()
        .ok_or("AUTH360_REALM_SESSION_KEY is required")?;
    let database_url = std::env::var("DATABASE_URL")?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await?;

    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM realms WHERE id=$1)")
        .bind(REALM_ID)
        .fetch_one(&pool)
        .await?;
    if exists {
        return Err(format!(
            "{REALM_ID} already exists; use a fresh local database rather than overwriting a fixture"
        )
        .into());
    }

    let signing_key = generate_signing_key(&key, "hello-e2e")?;
    let code_verifier_digest = verifier(realm_session_key.expose_to_crypto(), AUTHORIZATION_CODE);
    let code_challenge = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        digest::digest(&digest::SHA256, CODE_VERIFIER.as_bytes()),
    );
    let mut transaction = pool.begin().await?;

    sqlx::query(
        "INSERT INTO users(id,display_name,status) VALUES($1,'Hello fixture owner','active')",
    )
    .bind(USER_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO realms(id,slug,name,issuer,status,security_config,workspace_id)
         VALUES($1,$2,'Hello E2E Realm',$3,'active','{}'::jsonb,'wsp_legacy_platform')",
    )
    .bind(REALM_ID)
    .bind(REALM_SLUG)
    .bind(format!("http://localhost:3001/realms/{REALM_SLUG}"))
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO oauth_clients(
            id,realm_id,name,client_type,token_endpoint_auth_method,grant_types,require_pkce
         ) VALUES($1,$2,'Hello resource-server client','public','none',
                  ARRAY['authorization_code','refresh_token'],TRUE)",
    )
    .bind(CLIENT_ID)
    .bind(REALM_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO client_redirect_uris(id,realm_id,client_id,redirect_uri)
         VALUES('rdu_hello_e2e',$1,$2,$3)",
    )
    .bind(REALM_ID)
    .bind(CLIENT_ID)
    .bind(REDIRECT_URI)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO resource_servers(id,realm_id,name,audience,status)
         VALUES($1,$2,'Hello resource server','hello-api','active')",
    )
    .bind(RESOURCE_ID)
    .bind(REALM_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO scopes(id,realm_id,resource_server_id,name,description)
         VALUES($1,$2,$3,'hello:read','Read the hello route')",
    )
    .bind(SCOPE_ID)
    .bind(REALM_ID)
    .bind(RESOURCE_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO client_scope_mappings(id,realm_id,client_id,scope_id)
         VALUES('csm_hello_e2e',$1,$2,$3)",
    )
    .bind(REALM_ID)
    .bind(CLIENT_ID)
    .bind(SCOPE_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO realm_users(id,realm_id,display_name,status)
         VALUES($1,$2,'Hello fixture user','active')",
    )
    .bind(REALM_USER_ID)
    .bind(REALM_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO realm_user_credentials(id,realm_id,realm_user_id,password_hash,status)
         VALUES('rucr_hello_e2e',$1,$2,'$argon2id$development-fixture','active')",
    )
    .bind(REALM_ID)
    .bind(REALM_USER_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO realm_user_sessions(
            id,realm_id,realm_user_id,handle_verifier,authentication_method,security_revision,expires_at
         ) VALUES($1,$2,$3,decode(repeat('01',32),'hex'),'password',1,NOW()+INTERVAL '1 hour')",
    )
    .bind(SESSION_ID)
    .bind(REALM_ID)
    .bind(REALM_USER_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO client_user_mappings(
            id,realm_id,client_id,realm_user_id,status,created_by_user_id
         ) VALUES('cum_hello_e2e',$1,$2,$3,'active',$4)",
    )
    .bind(REALM_ID)
    .bind(CLIENT_ID)
    .bind(REALM_USER_ID)
    .bind(USER_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("INSERT INTO realm_permissions(realm_id,code) VALUES($1,'hello:read')")
        .bind(REALM_ID)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO realm_roles(id,realm_id,code,name,created_by_user_id)
         VALUES($1,$2,'hello_reader','Hello reader',$3)",
    )
    .bind(ROLE_ID)
    .bind(REALM_ID)
    .bind(USER_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO realm_role_permission_mappings(id,realm_id,realm_role_id,permission_code)
         VALUES('rrpm_hello_e2e',$1,$2,'hello:read')",
    )
    .bind(REALM_ID)
    .bind(ROLE_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO realm_user_role_mappings(
            id,realm_id,realm_user_id,realm_role_id,created_by_user_id
         ) VALUES('rurm_hello_e2e',$1,$2,$3,$4)",
    )
    .bind(REALM_ID)
    .bind(REALM_USER_ID)
    .bind(ROLE_ID)
    .bind(USER_ID)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO signing_keys(
            id,realm_id,kid,algorithm,status,public_jwk,encrypted_private_key,
            encryption_nonce,backend_ref,not_before
         ) VALUES('key_hello_e2e',$1,'hello-e2e','ES256','active',$2,$3,$4,$5,NOW())",
    )
    .bind(REALM_ID)
    .bind(signing_key.public_jwk)
    .bind(signing_key.encrypted_private_key)
    .bind(signing_key.encryption_nonce.to_vec())
    .bind(signing_key.backend_ref)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO authorization_codes(
            id,realm_id,client_id,realm_user_id,realm_user_session_id,code_verifier_digest,
            redirect_uri,code_challenge,code_challenge_method,scopes,expires_at
         ) VALUES('azc_hello_e2e',$1,$2,$3,$4,$5,$6,$7,'S256',ARRAY['hello:read'],
                  NOW()+INTERVAL '10 minutes')",
    )
    .bind(REALM_ID)
    .bind(CLIENT_ID)
    .bind(REALM_USER_ID)
    .bind(SESSION_ID)
    .bind(code_verifier_digest)
    .bind(REDIRECT_URI)
    .bind(code_challenge)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;

    println!("realm_slug={REALM_SLUG}");
    println!("client_id={CLIENT_ID}");
    println!("authorization_code={AUTHORIZATION_CODE}");
    println!("code_verifier={CODE_VERIFIER}");
    println!("redirect_uri={REDIRECT_URI}");
    Ok(())
}

fn verifier(key: &[u8; 32], value: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("a 32-byte HMAC key is valid");
    mac.update(b"application\0authorization-code\0");
    mac.update(value.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

struct GeneratedKey {
    public_jwk: serde_json::Value,
    encrypted_private_key: Vec<u8>,
    encryption_nonce: [u8; 12],
    backend_ref: String,
}

fn generate_signing_key(
    key: &SecretKey,
    kid: &str,
) -> Result<GeneratedKey, Box<dyn std::error::Error>> {
    let random = SystemRandom::new();
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random)
        .map_err(|_| crypto_error("could not generate ES256 key"))?;
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref(), &random)
            .map_err(|_| crypto_error("could not load ES256 key"))?;
    let public = pair.public_key().as_ref();
    let mut encryption_nonce = [0_u8; 12];
    random
        .fill(&mut encryption_nonce)
        .map_err(|_| crypto_error("could not generate key nonce"))?;
    let cipher = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, key.expose_to_crypto())
            .map_err(|_| crypto_error("could not create key cipher"))?,
    );
    let mut encrypted_private_key = document.as_ref().to_vec();
    cipher
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(encryption_nonce),
            Aad::empty(),
            &mut encrypted_private_key,
        )
        .map_err(|_| crypto_error("could not encrypt ES256 key"))?;
    Ok(GeneratedKey {
        public_jwk: serde_json::json!({
            "kty": "EC",
            "use": "sig",
            "crv": "P-256",
            "alg": "ES256",
            "kid": kid,
            "x": base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &public[1..33]),
            "y": base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &public[33..65]),
        }),
        encrypted_private_key,
        encryption_nonce,
        backend_ref: format!("local-dev:{kid}"),
    })
}

fn crypto_error(message: &str) -> std::io::Error {
    std::io::Error::other(message)
}
