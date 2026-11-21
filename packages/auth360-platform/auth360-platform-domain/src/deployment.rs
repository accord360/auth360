//! Explicit platform deployment lifecycle, independent of Docker and storage.

/// Product catalog keys accepted by deployment creation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Product {
    /// Working independently deployed customer identity product.
    CustomerIdentity,
    /// Catalog-only product; never accepted for provisioning.
    WorkforceIdentity,
}
impl Product {
    /// Parse only known catalog keys.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "customer-identity" => Some(Self::CustomerIdentity),
            "workforce-identity" => Some(Self::WorkforceIdentity),
            _ => None,
        }
    }
    /// Whether creation is supported in the first release.
    pub const fn provisionable(self) -> bool {
        matches!(self, Self::CustomerIdentity)
    }
}
/// Stable observed lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    Requested,
    Provisioning,
    Ready,
    Stopping,
    Stopped,
    Starting,
    Failed,
    Retiring,
    Retired,
}
/// Explicit user intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Start,
    Stop,
    Retry,
    Retire,
}
impl Status {
    /// Parse a persisted state without fallback.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "requested" => Some(Self::Requested),
            "provisioning" => Some(Self::Provisioning),
            "ready" => Some(Self::Ready),
            "stopping" => Some(Self::Stopping),
            "stopped" => Some(Self::Stopped),
            "starting" => Some(Self::Starting),
            "failed" => Some(Self::Failed),
            "retiring" => Some(Self::Retiring),
            "retired" => Some(Self::Retired),
            _ => None,
        }
    }
    /// Stable database/wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Provisioning => "provisioning",
            Self::Ready => "ready",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Failed => "failed",
            Self::Retiring => "retiring",
            Self::Retired => "retired",
        }
    }
    /// Admission to lifecycle work; worker completion is independently fenced.
    pub const fn command(self, command: Command) -> Option<Self> {
        match (self, command) {
            (Self::Stopped, Command::Start) => Some(Self::Starting),
            (Self::Ready, Command::Stop) => Some(Self::Stopping),
            (Self::Failed, Command::Retry) => Some(Self::Requested),
            (Self::Ready | Self::Stopped | Self::Failed, Command::Retire) => Some(Self::Retiring),
            _ => None,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_and_terminal_states_fail_closed() {
        assert!(!Product::WorkforceIdentity.provisionable());
        assert!(Product::parse("unknown").is_none());
        for command in [
            Command::Start,
            Command::Stop,
            Command::Retry,
            Command::Retire,
        ] {
            assert_eq!(Status::Retired.command(command), None);
            assert_eq!(Status::Provisioning.command(command), None);
        }
        assert_eq!(Status::Ready.command(Command::Stop), Some(Status::Stopping));
        assert_eq!(
            Status::Stopped.command(Command::Start),
            Some(Status::Starting)
        );
        assert_eq!(
            Status::Failed.command(Command::Retry),
            Some(Status::Requested)
        );
        assert_eq!(Status::Requested.command(Command::Start), None);
    }
}
