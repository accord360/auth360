//! Offline operator recovery entry point. Never starts an HTTP server or uses platform identity.
use customer_identity_adapters::{
    config::Config, identity_store::PgIdentityStore, operator_recovery::RecoveryConfig,
    postgres::PostgresProbe, telemetry::Telemetry,
};
use std::process::ExitCode;
/// Parses explicit recovery authorization and invokes the isolated recovery capability.
fn main() -> ExitCode {
    let result = (|| {
        if std::env::args().len() != 1 {
            return Err(());
        }
        let recovery = RecoveryConfig::parse(&|key| std::env::var(key).ok()).map_err(|_| ())?;
        let config = Config::parse(|key| std::env::var(key).ok()).map_err(|_| ())?;
        let telemetry = Telemetry::initialize(&config.telemetry).map_err(|_| ())?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| ())?;
        let result = runtime.block_on(async {
            let auth = config.authentication.as_ref().ok_or(())?;
            let probe = PostgresProbe::initialize(&config, telemetry.measurements.clone())
                .await
                .map_err(|_| ())?;
            let store = PgIdentityStore::new(probe.pool(), &auth.admin_key, &auth.user_key);
            let result = customer_identity_adapters::operator_recovery::execute(recovery, &store)
                .await
                .map_err(|_| ());
            probe.close().await;
            result
        });
        runtime.shutdown_timeout(std::time::Duration::ZERO);
        result
    })();
    if result.is_ok() {
        println!("Administrator recovered; credential rotation is required at next login.");
        ExitCode::SUCCESS
    } else {
        eprintln!("Operator recovery failed; no credential material is reported.");
        ExitCode::FAILURE
    }
}
