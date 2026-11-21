use super::*;
use sqlx::PgPool;

async fn seed(pool: &PgPool) {
    sqlx::query("INSERT INTO users(id,display_name,status) VALUES('usr_life','Life','active')")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO realms(id,slug,name,issuer,security_config) VALUES('rlm_life','life','Life','https://id.example/life','{}'),('rlm_other','other','Other','https://id.example/other','{}')").execute(pool).await.unwrap();
    sqlx::query("INSERT INTO realm_users(id,realm_id,display_name,status) VALUES('rusr_a','rlm_life','A','active'),('rusr_b','rlm_life','B','active'),('rusr_other','rlm_other','Other','active')").execute(pool).await.unwrap();
    sqlx::query("INSERT INTO realm_user_sessions(id,realm_id,realm_user_id,handle_verifier,authentication_method,security_revision,expires_at) VALUES('russ_a','rlm_life','rusr_a',decode(repeat('11',32),'hex'),'password',1,NOW()+INTERVAL '1 hour'),('russ_b','rlm_life','rusr_b',decode(repeat('22',32),'hex'),'password',1,NOW()+INTERVAL '1 hour'),('russ_other','rlm_other','rusr_other',decode(repeat('33',32),'hex'),'password',1,NOW()+INTERVAL '1 hour')").execute(pool).await.unwrap();
    sqlx::query("INSERT INTO oauth_clients(id,realm_id,name,client_type,token_endpoint_auth_method,grant_types) VALUES('cli_life','rlm_life','Life','public','none',ARRAY['authorization_code','refresh_token']),('cli_other','rlm_other','Other','public','none',ARRAY['authorization_code','refresh_token'])").execute(pool).await.unwrap();
    sqlx::query("INSERT INTO refresh_families(id,realm_id,client_id,realm_user_id,realm_user_session_id,scopes,status) VALUES('rtf_a','rlm_life','cli_life','rusr_a','russ_a',ARRAY[]::text[],'active'),('rtf_b','rlm_life','cli_life','rusr_b','russ_b',ARRAY[]::text[],'active')").execute(pool).await.unwrap();
    sqlx::query("INSERT INTO refresh_tokens(id,family_id,realm_id,token_verifier,generation,expires_at,consumed_at) VALUES('rtk_old','rtf_a','rlm_life',decode(repeat('11',32),'hex'),1,NOW()-INTERVAL '60 days',NOW()-INTERVAL '60 days'),('rtk_live','rtf_a','rlm_life',decode(repeat('22',32),'hex'),2,NOW()+INTERVAL '14 days',NULL),('rtk_other','rtf_b','rlm_life',decode(repeat('33',32),'hex'),1,NOW()+INTERVAL '14 days',NULL)").execute(pool).await.unwrap();
    sqlx::query("UPDATE refresh_tokens SET replaced_by_id='rtk_live' WHERE id='rtk_old'")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO authorization_codes(id,realm_id,client_id,realm_user_id,realm_user_session_id,code_verifier_digest,redirect_uri,code_challenge,code_challenge_method,scopes,expires_at,consumed_at) VALUES('azc_life','rlm_life','cli_life','rusr_a','russ_a',decode(repeat('11',32),'hex'),'https://app.example/callback',repeat('a',43),'S256',ARRAY[]::text[],NOW()-INTERVAL '60 days',NOW()-INTERVAL '60 days')").execute(pool).await.unwrap();
}
fn sqlstate(error: sqlx::Error) -> String {
    error
        .as_database_error()
        .unwrap()
        .code()
        .unwrap()
        .into_owned()
}
#[sqlx::test(migrations = "./migrations")]
async fn context_constraints_reject_cross_user_realm_family_and_key_references(pool: PgPool) {
    seed(&pool).await;
    for query in [
        "UPDATE authorization_codes SET realm_user_session_id='russ_b' WHERE id='azc_life'",
        "UPDATE authorization_codes SET realm_user_session_id='russ_other' WHERE id='azc_life'",
        "UPDATE refresh_families SET realm_user_session_id='russ_b' WHERE id='rtf_a'",
        "UPDATE refresh_tokens SET realm_id='rlm_other' WHERE id='rtk_old'",
        "UPDATE refresh_tokens SET replaced_by_id='rtk_other' WHERE id='rtk_old'",
    ] {
        assert_eq!(
            sqlstate(sqlx::query(query).execute(&pool).await.unwrap_err()),
            "23503",
            "{query}"
        );
    }
    // A pre-login interaction has neither subject nor session; adding a foreign
    // subject/session pair must still be rejected at the database boundary.
    sqlx::query("INSERT INTO authorization_interactions(id,realm_id,client_id,handle_verifier,redirect_uri,requested_scope,client_state,code_challenge,code_challenge_method,stage,expires_at) VALUES('aix_context','rlm_life','cli_life',decode(repeat('44',32),'hex'),'https://app.example/callback','','',repeat('a',43),'S256','awaiting_login',NOW()+INTERVAL '5 minutes')").execute(&pool).await.unwrap();
    assert_eq!(sqlstate(sqlx::query("UPDATE authorization_interactions SET stage='awaiting_consent',realm_user_id='rusr_a',realm_user_session_id='russ_b' WHERE id='aix_context'").execute(&pool).await.unwrap_err()),"23503");
    sqlx::query("INSERT INTO signing_keys(id,realm_id,kid,algorithm,status,public_jwk,encrypted_private_key,encryption_nonce,backend_ref,not_before) VALUES('key_other','rlm_other','other','ES256','active','{}',decode('11','hex'),decode(repeat('00',12),'hex'),'fixture',NOW())").execute(&pool).await.unwrap();
    assert_eq!(sqlstate(sqlx::query("INSERT INTO issued_tokens(id,realm_id,client_id,realm_user_id,grant_type,scopes,signing_key_id,access_token_expires_at) VALUES('itk_bad','rlm_life','cli_life','rusr_a','authorization_code',ARRAY[]::text[],'key_other',NOW()+INTERVAL '5 minutes')").execute(&pool).await.unwrap_err()),"23503");
    assert_eq!(sqlstate(sqlx::query("INSERT INTO issued_tokens(id,realm_id,client_id,realm_user_id,grant_type,scopes,refresh_family_id,access_token_expires_at) VALUES('itk_bad','rlm_life','cli_life','rusr_a','authorization_code',ARRAY[]::text[],'rtf_b',NOW()+INTERVAL '5 minutes')").execute(&pool).await.unwrap_err()),"23503");
    sqlx::query("INSERT INTO issued_tokens(id,realm_id,client_id,realm_user_id,grant_type,scopes,client_principal,token_id,access_token_expires_at) VALUES('itk_machine','rlm_life','cli_life',NULL,'client_credentials',ARRAY[]::text[],TRUE,'machine-jti',NOW()+INTERVAL '5 minutes')").execute(&pool).await.unwrap();
    assert_eq!(
        sqlstate(
            sqlx::query(
                "UPDATE issued_tokens SET refresh_family_id='rtf_a' WHERE id='itk_machine'"
            )
            .execute(&pool)
            .await
            .unwrap_err()
        ),
        "23514",
        "a NULL subject must not bypass the optional family FK"
    );
    assert!(
        preflight(&pool)
            .await
            .unwrap()
            .iter()
            .all(|f| f.invalid_rows == 0)
    );
}
#[sqlx::test(migrations = "./migrations")]
async fn invalid_existing_context_fails_preflight_without_ownership_rewrite(pool: PgPool) {
    seed(&pool).await;
    sqlx::query("ALTER TABLE authorization_codes DROP CONSTRAINT code_session_context")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE authorization_codes SET realm_user_session_id='russ_b' WHERE id='azc_life'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let findings = preflight(&pool).await.unwrap();
    assert_eq!(
        findings
            .iter()
            .find(|f| f.relationship == "code_session_context")
            .unwrap()
            .invalid_rows,
        1
    );
    let failure = sqlx::raw_sql(include_str!(
        "../migrations/20261021000005_harden_identity_lifecycle.sql"
    ))
    .execute(&pool)
    .await
    .unwrap_err();
    assert_eq!(sqlstate(failure), "23514");
    let owner: (String, String) = sqlx::query_as(
        "SELECT realm_user_id,realm_user_session_id FROM authorization_codes WHERE id='azc_life'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(owner, ("rusr_a".into(), "russ_b".into()));
}
#[sqlx::test(migrations = "./migrations")]
async fn cleanup_keeps_live_lineages_then_prunes_in_bounded_resumable_batches(pool: PgPool) {
    seed(&pool).await;
    let now = Utc::now();
    let config = CleanupConfig {
        batch_size: 2,
        ..CleanupConfig::default()
    };
    let dry = cleanup_once(&pool, &config, now, false).await.unwrap();
    assert!(dry.classes.iter().all(|r| r.deleted_rows == 0));
    for _ in 0..15 {
        cleanup_once(&pool, &config, now, true).await.unwrap();
    }
    let counts: (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM refresh_tokens),(SELECT count(*) FROM authorization_codes)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        counts,
        (3, 1),
        "old roots/codes are replay evidence while descendants remain live"
    );
    // Advance the cleanup clock past every session/generation's expiry and retention window.
    let later = now + Duration::days(60);
    for _ in 0..30 {
        let report = cleanup_once(&pool, &config, later, true).await.unwrap();
        assert!(report.classes.iter().map(|r| r.deleted_rows).sum::<i64>() <= 2);
    }
    let counts:(i64,i64,i64)=sqlx::query_as("SELECT (SELECT count(*) FROM refresh_tokens),(SELECT count(*) FROM refresh_families),(SELECT count(*) FROM authorization_codes)").fetch_one(&pool).await.unwrap();
    assert_eq!(counts, (0, 0, 0));
    let again = cleanup_once(&pool, &config, later, true).await.unwrap();
    assert_eq!(again.classes.iter().map(|r| r.deleted_rows).sum::<i64>(), 0);
}
#[sqlx::test(migrations = "./migrations")]
async fn cleanup_preserves_audit_provenance_and_live_ephemeral_records(pool: PgPool) {
    seed(&pool).await;
    let now = Utc::now();
    sqlx::query("INSERT INTO plane_audit_events(id,plane,event_type,outcome,actor_realm_user_id,actor_realm_user_session_id,target_kind,target_id,target_realm_id) VALUES('pae_life','application','test.retained','succeeded','rusr_b','russ_b','realm_user','rusr_b','rlm_life')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO identity_plane_provenance(legacy_kind,legacy_id,new_plane,new_kind,new_id) VALUES('account_session','legacy_session','application','realm_user_session','russ_other')").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO realm_credential_recoveries(id,realm_id,realm_user_id,token_verifier,expires_at) VALUES('rcv_old','rlm_life','rusr_a',decode(repeat('11',32),'hex'),NOW()-INTERVAL '60 days'),('rcv_live','rlm_life','rusr_b',decode(repeat('22',32),'hex'),NOW()+INTERVAL '1 day')").execute(&pool).await.unwrap();
    let config = CleanupConfig::default();
    let dry = cleanup_once(&pool, &config, now, false).await.unwrap();
    assert!(
        dry.classes
            .iter()
            .any(|r| r.class == "recoveries" && r.eligible_rows == 1)
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM realm_credential_recoveries")
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );
    cleanup_once(&pool, &config, now, true).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM realm_credential_recoveries")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );
    for _ in 0..15 {
        cleanup_once(&pool, &config, now + Duration::days(60), true)
            .await
            .unwrap();
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM plane_audit_events")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM identity_plane_provenance WHERE legacy_id='legacy_session'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM realm_user_sessions WHERE id IN ('russ_b','russ_other')"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        2
    );
}
#[sqlx::test(migrations = "./migrations")]
async fn interrupted_cleanup_rolls_back_and_advisory_lock_serializes_workers(pool: PgPool) {
    seed(&pool).await;
    let config = CleanupConfig::default();
    let now = Utc::now();
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(WORKER_LOCK)
        .execute(&mut *held)
        .await
        .unwrap();
    assert_eq!(
        cleanup_once(&pool, &config, now, true)
            .await
            .unwrap()
            .skipped,
        Some("locked")
    );
    held.rollback().await.unwrap();
    // A later statement fails after an interaction deletion; the entire batch must roll back.
    sqlx::query("INSERT INTO authorization_interactions(id,realm_id,client_id,handle_verifier,redirect_uri,requested_scope,client_state,code_challenge,code_challenge_method,stage,expires_at) VALUES('aix_old','rlm_life','cli_life',decode(repeat('11',32),'hex'),'https://app.example/callback','','',repeat('a',43),'S256','awaiting_login',NOW()-INTERVAL '60 days')").execute(&pool).await.unwrap();
    sqlx::query("ALTER TABLE user_auth_attempts RENAME TO user_auth_attempts_unavailable")
        .execute(&pool)
        .await
        .unwrap();
    assert!(cleanup_once(&pool, &config, now, true).await.is_err());
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM authorization_interactions WHERE id='aix_old'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    sqlx::query("ALTER TABLE user_auth_attempts_unavailable RENAME TO user_auth_attempts")
        .execute(&pool)
        .await
        .unwrap();
    cleanup_once(&pool, &config, now, true).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM authorization_interactions WHERE id='aix_old'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        0
    );
}
#[sqlx::test(migrations = "./migrations")]
async fn session_revocation_is_transactional_and_revokes_families_even_from_sql(pool: PgPool) {
    seed(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE realm_user_sessions SET revoked_at=NOW(),revocation_reason='administrative' WHERE id='russ_a'").execute(&mut *tx).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM refresh_families WHERE id='rtf_a'")
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        "revoked"
    );
    tx.rollback().await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM refresh_families WHERE id='rtf_a'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "active"
    );
    sqlx::query("UPDATE realm_user_sessions SET revoked_at=NOW(),revocation_reason='logout' WHERE id='russ_a'").execute(&pool).await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM refresh_families WHERE id='rtf_a'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "revoked"
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM refresh_families WHERE id='rtf_b'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "active"
    );
}
#[test]
fn cleanup_configuration_rejects_unbounded_or_unsafe_values() {
    let defaults = CleanupConfig::default();
    assert_eq!(defaults.mode, CleanupMode::Disabled);
    assert_eq!(defaults.retention_days, 30);
    assert!(
        CleanupConfig {
            batch_size: 0,
            ..defaults.clone()
        }
        .validate()
        .is_err()
    );
    assert!(
        CleanupConfig {
            batch_size: 1001,
            ..defaults.clone()
        }
        .validate()
        .is_err()
    );
    assert!(
        CleanupConfig {
            retention_days: 0,
            ..defaults.clone()
        }
        .validate()
        .is_err()
    );
    assert!(
        CleanupConfig {
            interval_seconds: 1,
            ..defaults
        }
        .validate()
        .is_err()
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn user_disable_rolls_back_with_session_and_family_invalidation(pool: PgPool) {
    seed(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE realm_users SET status='disabled',disabled_at=NOW() WHERE id='rusr_a'")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM refresh_families WHERE id='rtf_a'")
            .fetch_one(&mut *tx)
            .await
            .unwrap(),
        "revoked"
    );
    tx.rollback().await.unwrap();
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM refresh_families WHERE id='rtf_a'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "active"
    );
    sqlx::query("UPDATE realm_users SET security_revision=security_revision+1 WHERE id='rusr_a'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT revoked_at IS NOT NULL FROM realm_user_sessions WHERE id='russ_a'"
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM refresh_families WHERE id='rtf_a'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "revoked"
    );
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT status FROM refresh_families WHERE id='rtf_b'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        "active"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn scheduled_workers_share_cadence_and_stop_promptly(pool: PgPool) {
    let config = CleanupConfig {
        mode: CleanupMode::DryRun,
        ..Default::default()
    };
    let now = Utc::now();
    assert!(
        run_batch(&pool, &config, now, false, true)
            .await
            .unwrap()
            .skipped
            .is_none()
    );
    assert_eq!(
        run_batch(&pool, &config, now, false, true)
            .await
            .unwrap()
            .skipped,
        Some("not_due")
    );
    let (shutdown, signal) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(worker(pool, config, signal));
    shutdown.send(true).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap();
}

#[sqlx::test(migrations = "./migrations")]
async fn issued_access_expiry_keeps_replay_evidence_and_issuance_history(pool: PgPool) {
    seed(&pool).await;
    let now = Utc::now();
    sqlx::query("UPDATE realm_user_sessions SET expires_at=NOW()-INTERVAL '60 days'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE refresh_tokens SET expires_at=NOW()-INTERVAL '60 days'")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE refresh_families SET created_at=NOW()-INTERVAL '60 days',revoked_at=NOW()-INTERVAL '60 days'").execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO issued_tokens(id,realm_id,client_id,realm_user_id,grant_type,scopes,refresh_family_id,access_token_expires_at) VALUES('itk_evidence','rlm_life','cli_life','rusr_a','authorization_code',ARRAY[]::text[],'rtf_a',NOW()+INTERVAL '60 days')").execute(&pool).await.unwrap();
    for _ in 0..15 {
        cleanup_once(&pool, &CleanupConfig::default(), now, true)
            .await
            .unwrap();
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM refresh_tokens WHERE family_id='rtf_a'")
            .fetch_one(&pool)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM authorization_codes WHERE id='azc_life'"
        )
        .fetch_one(&pool)
        .await
        .unwrap(),
        1
    );
    for _ in 0..15 {
        cleanup_once(
            &pool,
            &CleanupConfig::default(),
            now + Duration::days(100),
            true,
        )
        .await
        .unwrap();
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM refresh_tokens")
            .fetch_one(&pool)
            .await
            .unwrap(),
        0
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT refresh_family_id IS NULL FROM issued_tokens WHERE id='itk_evidence'"
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    );
}
