//! One-time administrator bootstrap orchestration and rotation restriction.
use crate::Unavailable;
use std::future::Future;

/// Atomic installation capability; implementations commit credential/owner/audit together.
pub trait AdministratorBootstrap: Send + Sync {
    /// Initializes at most once; completed installations preserve all existing credentials.
    fn initialize_owner(&self) -> impl Future<Output = Result<(), Unavailable>> + Send;
}
/// Performs bootstrap through one narrow atomic capability.
pub struct BootstrapAdministrator<P> {
    /// Validated operator inputs and atomic persistence selected outside the use case.
    port: P,
}
/// Constructor-injected startup workflow.
impl<P: AdministratorBootstrap> BootstrapAdministrator<P> {
    /// Selects the independently configured persistence implementation.
    pub fn new(port: P) -> Self {
        Self { port }
    }
    /// Commits the bootstrap operation or returns a sanitized failure.
    pub async fn execute(&self) -> Result<(), Unavailable> {
        self.port.initialize_owner().await
    }
}
/// Allowed administrator operation classes before initial credential replacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdministratorOperation {
    /// Replace the initial bootstrap password.
    RotateCredential,
    /// Complete a bounded independently verified recovery flow.
    RecoverCredential,
    /// Ordinary profile, session or directory administration.
    Administer,
}
/// Initial credential possession is insufficient for ordinary administration.
pub fn initial_credential_allows(must_rotate: bool, operation: AdministratorOperation) -> bool {
    !must_rotate
        || matches!(
            operation,
            AdministratorOperation::RotateCredential | AdministratorOperation::RecoverCredential
        )
}
