//! Customer identity API composition root. No business or persistence rules live here.
use customer_identity_adapters::{
    config::Config, http, postgres::PostgresProbe, telemetry::Telemetry,
};
use std::{process::ExitCode, time::Duration};

/// Validates configuration and initializes telemetry before creating an async runtime.
fn main() -> ExitCode {
    let config = match Config::parse(|key| std::env::var(key).ok()) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{{\"error\":\"{error}\"}}");
            return ExitCode::FAILURE;
        }
    };
    let telemetry = match Telemetry::initialize(&config.telemetry) {
        Ok(value) => value,
        Err(_) => {
            eprintln!("{{\"error\":\"telemetry initialization unavailable\"}}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(value) => value,
        Err(_) => return ExitCode::FAILURE,
    };
    let result = runtime.block_on(run(config, telemetry.measurements.clone()));
    runtime.shutdown_timeout(Duration::ZERO);
    // SDK implementations may exceed their own timeout. A detached OS thread and
    // timed receive impose the process-level flush budget without waiting on drop.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        telemetry.shutdown();
        let _ = done_tx.send(());
    });
    let _ = done_rx.recv_timeout(Duration::from_secs(3));
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("{{\"error\":\"customer service unavailable\"}}");
        ExitCode::FAILURE
    }
}

/// Constructs infrastructure, serves requests, then bounds draining and pool cleanup.
async fn run(
    config: Config,
    measurements: customer_identity_adapters::telemetry::Measurements,
) -> Result<(), ()> {
    let authentication = config.authentication.as_ref().ok_or(())?;
    let probe = PostgresProbe::initialize(&config, measurements.clone())
        .await
        .map_err(|_| ())?;
    customer_identity_adapters::ovh_config::pin(&probe.pool(), &config)
        .await
        .map_err(|_| ())?;
    let business = customer_identity_adapters::business_http::BusinessState::initialize_with_vault(
        probe.pool(),
        authentication,
        config.delivery.as_ref(),
        config.signing.as_ref(),
        config.vault.as_ref(),
        measurements.clone(),
    )
    .await
    .map_err(|_| ())?;
    let business = business
        .configure_passkeys(config.passkeys.as_ref())
        .await
        .map_err(|error| {
            tracing::error!(error=%error,"passkey startup validation failed");
        })?;
    let delivery = config
        .delivery
        .map(|settings| {
            customer_identity_adapters::delivery_runtime::DeliveryRuntime::start_observed(
                settings,
                authentication,
                probe.pool(),
                measurements.clone(),
            )
        })
        .transpose()
        .map_err(|_| ())?;
    let revocations =
        customer_identity_adapters::connection_revocation::ConnectionRevocationRuntime::start(
            business.clone(),
            probe.pool(),
        );
    let cleanup = customer_identity_adapters::cleanup::CleanupRuntime::start_observed(
        customer_identity_adapters::identity_store::PgIdentityStore::new(
            probe.pool(),
            &authentication.admin_key,
            &authentication.user_key,
        ),
        measurements.clone(),
    );
    let operational = match &delivery {
        Some(worker) => http::operational(cleanup.readiness(worker.readiness(probe.clone()))),
        None => http::operational(cleanup.readiness(probe.clone())),
    };
    let routes = http::instrument(
        operational.merge(customer_identity_adapters::business_http::router(business)),
        measurements,
    );
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|_| ())?;
    tracing::info!("customer service listening");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let serving = axum::serve(
        listener,
        routes.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = stop_rx.await;
    });
    let task = tokio::spawn(async move { serving.await });
    tokio::pin!(task);
    let result = tokio::select! {
        result=&mut task=> result.map_err(|_|()).and_then(|result| result.map_err(|_|())),
        _=termination()=> {
            let _=stop_tx.send(());
            let drain=async {let _=(&mut task).await;};
            if tokio::time::timeout(Duration::from_secs(10),drain).await.is_err() {task.abort();}
            Ok(())
        }
    };
    if let Some(worker) = delivery {
        worker.shutdown().await;
    }
    if let Some(worker) = revocations {
        worker.shutdown().await;
    }
    cleanup.shutdown().await;
    probe.close().await;
    result
}
/// Waits for either supported termination signal.
async fn termination() {
    #[cfg(unix)]
    {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _=tokio::signal::ctrl_c()=>{},_=signal.recv()=>{} }
        } else {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
