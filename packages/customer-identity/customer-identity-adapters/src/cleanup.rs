//! Bounded retention and required cleanup-worker lifecycle; audit records are never deleted.
use crate::identity_store::PgIdentityStore;
use customer_identity_application::{ReadinessProbe, Unavailable, maintenance::Cleanup};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
impl Cleanup for PgIdentityStore {
    async fn cleanup(&self) -> Result<(), Unavailable> {
        let mut tx = self.transaction().await.map_err(|_| Unavailable)?;
        // Each statement touches at most 100 records. Parents survive until all descendants are gone.
        for query in [
            "UPDATE customer_passkey_ceremonies SET consumed=true,server_state=NULL WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_passkey_ceremonies WHERE NOT consumed AND expires_at_seconds<=floor(extract(epoch FROM clock_timestamp())) ORDER BY expires_at_seconds LIMIT 100)",
            "UPDATE customer_passkey_flows SET phase='expired' WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_passkey_flows WHERE phase NOT IN ('completed','expired') AND expires_at_seconds<=floor(extract(epoch FROM clock_timestamp())) ORDER BY expires_at_seconds LIMIT 100)",
            "UPDATE customer_passkeys SET status='revoked',revision=revision+1 WHERE (identity_directory_id,id) IN (SELECT p.identity_directory_id,p.id FROM customer_passkeys p JOIN customer_passkey_flows f ON (f.identity_directory_id,f.staged_passkey_id,f.user_id)=(p.identity_directory_id,p.id,p.user_id) WHERE p.status='staged' AND f.phase='expired' ORDER BY p.id LIMIT 100)",
            "UPDATE customer_passkey_recovery_kits SET status='revoked' WHERE (identity_directory_id,id) IN (SELECT k.identity_directory_id,k.id FROM customer_passkey_recovery_kits k JOIN customer_passkey_flows f ON (f.identity_directory_id,f.recovery_kit_id,f.user_id)=(k.identity_directory_id,k.id,k.user_id) WHERE k.status='staged' AND f.phase='expired' ORDER BY k.id LIMIT 100)",
            "UPDATE customer_passkey_recovery_codes SET reserved_flow_id=NULL,reserved_until_seconds=NULL WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_passkey_recovery_codes WHERE reserved_until_seconds<=floor(extract(epoch FROM clock_timestamp())) ORDER BY reserved_until_seconds LIMIT 100)",
            "DELETE FROM customer_passkey_ceremonies WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_passkey_ceremonies WHERE consumed AND expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))-86400 ORDER BY expires_at_seconds LIMIT 100)",
            "DELETE FROM customer_passkey_flows WHERE (identity_directory_id,id) IN (SELECT f.identity_directory_id,f.id FROM customer_passkey_flows f WHERE f.phase IN ('completed','expired') AND f.expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))-86400 AND NOT EXISTS(SELECT 1 FROM customer_passkey_recovery_codes c WHERE (c.identity_directory_id,c.reserved_flow_id)=(f.identity_directory_id,f.id)) ORDER BY f.expires_at_seconds LIMIT 100)",
            "UPDATE customer_provider_authorizations SET delivery_ciphertext=NULL WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_provider_authorizations WHERE delivery_ciphertext IS NOT NULL AND (revoked OR expires_at_seconds<=floor(extract(epoch FROM clock_timestamp()))) ORDER BY expires_at_seconds LIMIT 100)",
            // An abandoned exchange is uncertain, never an invitation to replay the old token.
            "WITH stale AS (UPDATE customer_connection_credentials SET state='outcome_unknown' WHERE (identity_directory_id,connection_id) IN (SELECT identity_directory_id,connection_id FROM customer_connection_credentials WHERE state='refreshing' AND refresh_started_at<clock_timestamp()-interval '60 seconds' ORDER BY refresh_started_at LIMIT 100) RETURNING identity_directory_id,connection_id,user_id,generation), changed AS (UPDATE customer_connections c SET status='reconnect_required',revision=revision+1 FROM stale s WHERE (c.identity_directory_id,c.id,c.user_id,c.consent_generation)=(s.identity_directory_id,s.connection_id,s.user_id,s.generation) AND c.status='ready' RETURNING c.identity_directory_id,c.id,c.user_id,c.revision) INSERT INTO customer_identity_audit(identity_directory_id,id,user_id,action,target_id,revision) SELECT identity_directory_id,gen_random_uuid(),user_id,'connection.refresh_uncertain',id,revision FROM changed",
            "DELETE FROM customer_connection_transactions WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_connection_transactions WHERE expires_at_seconds<=floor(extract(epoch FROM clock_timestamp()))::bigint ORDER BY expires_at_seconds LIMIT 100)",
            "WITH purged AS (DELETE FROM customer_connection_revocations WHERE (identity_directory_id,connection_id,generation) IN (SELECT identity_directory_id,connection_id,generation FROM customer_connection_revocations WHERE purge_after<=clock_timestamp() ORDER BY purge_after LIMIT 100) RETURNING identity_directory_id,connection_id,generation) UPDATE customer_connections c SET upstream_revocation='unconfirmed',revision=revision+1 FROM purged p WHERE (c.identity_directory_id,c.id,c.consent_generation)=(p.identity_directory_id,p.connection_id,p.generation) AND c.status='disconnected' AND c.upstream_revocation='pending'",
            "DELETE FROM customer_dpop_replays WHERE (identity_directory_id,proof_digest) IN (SELECT identity_directory_id,proof_digest FROM customer_dpop_replays WHERE expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))::bigint ORDER BY expires_at_seconds LIMIT 100)",
            "DELETE FROM customer_authentication_attempts WHERE bucket IN (SELECT bucket FROM customer_authentication_attempts WHERE window_start<floor(extract(epoch FROM clock_timestamp())/60)::bigint-1440 ORDER BY window_start LIMIT 100)",
            "UPDATE customer_external_transactions SET consumed=true,encrypted_payload=NULL WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_external_transactions WHERE NOT consumed AND expires_at_seconds<=floor(extract(epoch FROM clock_timestamp()))::bigint ORDER BY expires_at_seconds LIMIT 100)",
            "DELETE FROM customer_external_transactions WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_external_transactions WHERE consumed AND expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))::bigint-86400 ORDER BY expires_at_seconds LIMIT 100)",
            "DELETE FROM customer_oauth_access_tokens WHERE (identity_directory_id,id) IN (SELECT identity_directory_id,id FROM customer_oauth_access_tokens WHERE expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))::bigint-86400 ORDER BY expires_at_seconds LIMIT 100)",
            "DELETE FROM customer_oauth_codes WHERE (identity_directory_id,id) IN (SELECT c.identity_directory_id,c.id FROM customer_oauth_codes c LEFT JOIN customer_oauth_grants g ON (g.identity_directory_id,g.id)=(c.identity_directory_id,c.exchanged_grant_id) WHERE c.expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))::bigint-86400 AND (g.id IS NULL OR g.expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))::bigint-86400) ORDER BY c.expires_at_seconds LIMIT 100)",
            "DELETE FROM customer_oauth_refresh_tokens WHERE (identity_directory_id,id) IN (SELECT t.identity_directory_id,t.id FROM customer_oauth_refresh_tokens t JOIN customer_oauth_grants g ON (g.identity_directory_id,g.id)=(t.identity_directory_id,t.grant_id) WHERE g.expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))::bigint-86400 AND NOT EXISTS(SELECT 1 FROM customer_oauth_refresh_tokens p WHERE p.identity_directory_id=t.identity_directory_id AND p.successor_id=t.id) ORDER BY t.expires_at_seconds LIMIT 100)",
            "DELETE FROM customer_oauth_consents WHERE (identity_directory_id,id) IN (SELECT c.identity_directory_id,c.id FROM customer_oauth_consents c JOIN customer_oauth_interactions i ON (i.identity_directory_id,i.id)=(c.identity_directory_id,c.interaction_id) WHERE i.expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))::bigint-86400 ORDER BY i.expires_at_seconds LIMIT 100)",
            "DELETE FROM customer_oauth_interactions WHERE (identity_directory_id,id) IN (SELECT i.identity_directory_id,i.id FROM customer_oauth_interactions i WHERE i.expires_at_seconds<floor(extract(epoch FROM clock_timestamp()))::bigint-86400 AND NOT EXISTS(SELECT 1 FROM customer_oauth_consents c WHERE c.identity_directory_id=i.identity_directory_id AND c.interaction_id=i.id) AND NOT EXISTS(SELECT 1 FROM customer_connection_transactions t WHERE t.identity_directory_id=i.identity_directory_id AND t.interaction_id=i.id) ORDER BY i.expires_at_seconds LIMIT 100)",
        ] {
            sqlx::query(query)
                .execute(&mut *tx)
                .await
                .map_err(|_| Unavailable)?;
        }
        tx.commit().await.map_err(|_| Unavailable)
    }
}
/// Readiness requires a successful bounded cleanup pass and a running worker.
#[derive(Clone)]
pub struct CleanupReadiness<P> {
    /// Underlying dependency/worker readiness.
    probe: P,
    /// Worker health, cleared on cancellation/panic.
    healthy: Arc<AtomicBool>,
}
impl<P: ReadinessProbe> ReadinessProbe for CleanupReadiness<P> {
    async fn check(&self) -> Result<(), Unavailable> {
        self.probe.check().await?;
        if self.healthy.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(Unavailable)
        }
    }
}
/// Owns the required maintenance loop and cancellation lifecycle.
pub struct CleanupRuntime {
    /// Cancellation signal.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    /// Task joined or aborted during shutdown.
    task: tokio::task::JoinHandle<()>,
    /// Current readiness signal.
    healthy: Arc<AtomicBool>,
}
impl CleanupRuntime {
    /// Schedules immediate and periodic bounded passes without retaining sensitive request context.
    pub fn start<P: Cleanup + 'static>(port: P) -> Self {
        Self::start_observed(port, crate::telemetry::Measurements::disabled())
    }
    /// Starts maintenance with explicitly injected operational instruments.
    pub fn start_observed<P: Cleanup + 'static>(
        port: P,
        measurements: crate::telemetry::Measurements,
    ) -> Self {
        let healthy = Arc::new(AtomicBool::new(false));
        let state = healthy.clone();
        let (stop, mut stopping) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _guard = HealthGuard(state.clone());
            loop {
                tokio::select! {_=&mut stopping=>break,result=tokio::time::timeout(Duration::from_secs(5),measurements.observe(crate::telemetry::Operation::Cleanup, port.cleanup()))=>{state.store(matches!(result,Ok(Ok(()))),Ordering::Release);}}
                tokio::select! {_=&mut stopping=>break,_=tokio::time::sleep(Duration::from_secs(30))=>{}}
            }
        });
        Self {
            stop: Some(stop),
            task,
            healthy,
        }
    }
    /// Layers this required worker over existing readiness dependencies.
    pub fn readiness<P: ReadinessProbe>(&self, probe: P) -> CleanupReadiness<P> {
        CleanupReadiness {
            probe,
            healthy: self.healthy.clone(),
        }
    }
    /// Cancels and bounds joining; incomplete transactions roll back on cancellation.
    pub async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if tokio::time::timeout(Duration::from_secs(2), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
        }
        self.healthy.store(false, Ordering::Release);
    }
}
impl Drop for CleanupRuntime {
    /// Failed startup paths cannot leave a worker running against discarded service state.
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.task.abort();
        self.healthy.store(false, Ordering::Release);
    }
}
/// Clears health even when the task panics or is aborted.
struct HealthGuard(Arc<AtomicBool>);
impl Drop for HealthGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
