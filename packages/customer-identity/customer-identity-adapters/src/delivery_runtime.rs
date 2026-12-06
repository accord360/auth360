//! Runtime lifecycle and readiness for the explicitly configured delivery worker.
use crate::{
    auth_config::AuthenticationConfig, delivery_config::DeliveryConfig,
    delivery_store::PgDeliveryQueue, identity_store::PgIdentityStore, mail::EncryptedMailDelivery,
    relay_mail::ConfiguredMailTransport,
};
use customer_identity_application::{ReadinessProbe, Unavailable, delivery::DeliveryWorker};
use identity_core_adapters::envelope::LocalSecretEnvelope;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

/// Required worker readiness layered over the existing persistence capability.
#[derive(Clone)]
pub struct DeliveryReadiness<P> {
    /// Existing database/schema readiness.
    probe: P,
    /// Last successful queue and selected transport probe, false before the first check or after shutdown.
    healthy: Arc<AtomicBool>,
}
impl<P: ReadinessProbe> ReadinessProbe for DeliveryReadiness<P> {
    /// No provider details or message contents enter readiness responses.
    async fn check(&self) -> Result<(), Unavailable> {
        self.probe.check().await?;
        if self.healthy.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(Unavailable)
        }
    }
}
/// Owns cancellation and task joining; dropping it requests cancellation too.
pub struct DeliveryRuntime {
    /// Explicit cancellation signal; in-flight leases are recovered after their deadline.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    /// Worker task, always joined or aborted during bounded shutdown.
    task: tokio::task::JoinHandle<()>,
    /// Shared readiness state.
    healthy: Arc<AtomicBool>,
}
impl DeliveryRuntime {
    /// Constructs selected adapters and starts a bounded loop without blocking the listener.
    pub fn start(
        config: DeliveryConfig,
        authentication: &AuthenticationConfig,
        pool: sqlx::PgPool,
    ) -> Result<Self, Unavailable> {
        Self::start_observed(
            config,
            authentication,
            pool,
            crate::telemetry::Measurements::disabled(),
        )
    }
    /// Starts delivery with explicitly injected operational instruments.
    pub fn start_observed(
        config: DeliveryConfig,
        authentication: &AuthenticationConfig,
        pool: sqlx::PgPool,
        measurements: crate::telemetry::Measurements,
    ) -> Result<Self, Unavailable> {
        let transport = ConfiguredMailTransport::new(config.transport).map_err(|_| Unavailable)?;
        let worker = DeliveryWorker::new(
            PgDeliveryQueue::new(PgIdentityStore::new(
                pool,
                &authentication.admin_key,
                &authentication.user_key,
            )),
            EncryptedMailDelivery::new(
                LocalSecretEnvelope::new(&config.encryption_key).map_err(|_| Unavailable)?,
                transport.clone(),
            ),
        );
        let healthy = Arc::new(AtomicBool::new(false));
        let state = healthy.clone();
        let (stop, mut stopping) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _guard = WorkerHealthGuard(state.clone());
            loop {
                tokio::select! {
                    _=&mut stopping=>break,
                    result=measurements.observe(crate::telemetry::Operation::Delivery, async {
                        worker.maintain().await?;
                        transport.check().await?;
                        worker.run_batch().await
                    })=>{state.store(result.is_ok_and(|v|v.failed==0),Ordering::Release);}
                }
                tokio::select! {_=&mut stopping=>break,_=tokio::time::sleep(Duration::from_secs(2))=>{}}
            }
            state.store(false, Ordering::Release);
        });
        Ok(Self {
            stop: Some(stop),
            task,
            healthy,
        })
    }
    /// Decorates persistence readiness with this required worker's current health.
    pub fn readiness<P: ReadinessProbe>(&self, probe: P) -> DeliveryReadiness<P> {
        DeliveryReadiness {
            probe,
            healthy: self.healthy.clone(),
        }
    }
    /// Cancels promptly; unfinished leases remain durable and safely resumable.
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
impl Drop for DeliveryRuntime {
    /// Failure paths cannot leave a worker running against a discarded process state.
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        self.task.abort();
        self.healthy.store(false, Ordering::Release);
    }
}

/// Clears readiness on cancellation, task panic or normal completion.
struct WorkerHealthGuard(Arc<AtomicBool>);
impl Drop for WorkerHealthGuard {
    /// A stopped worker cannot retain a successful health snapshot.
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
