use std::{fmt, sync::Arc};

use crate::{config::CommunicationMode, error::KernelError};

#[derive(Clone, Copy)]
pub(crate) enum CommunicationKind {
    VerifySignup,
    AccessInvitation,
}

impl CommunicationKind {
    fn label(self) -> &'static str {
        match self {
            Self::VerifySignup => "verify_signup",
            Self::AccessInvitation => "access_invitation",
        }
    }
}

pub(crate) struct Communication {
    pub kind: CommunicationKind,
    pub recipient: String,
    pub action_url: String,
}

impl fmt::Debug for Communication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Communication")
            .field("kind", &self.kind.label())
            .field("recipient", &"[REDACTED]")
            .field("action_url", &"[REDACTED]")
            .finish()
    }
}

pub(crate) trait CommunicationPort: Send + Sync {
    fn send(&self, communication: &Communication) -> Result<(), KernelError>;
}

struct DisabledCommunication;

impl CommunicationPort for DisabledCommunication {
    fn send(&self, _communication: &Communication) -> Result<(), KernelError> {
        Err(KernelError::configuration(
            "communication delivery is disabled",
        ))
    }
}

struct DevelopmentLogCommunication;

impl CommunicationPort for DevelopmentLogCommunication {
    fn send(&self, communication: &Communication) -> Result<(), KernelError> {
        // This is an explicitly selected local-only sink. Normal request tracing never receives
        // the action URL, which can contain a one-time verifier.
        eprintln!(
            "[auth360-development-communication] kind={} recipient={} action_url={}",
            communication.kind.label(),
            communication.recipient,
            communication.action_url
        );
        Ok(())
    }
}

pub(crate) fn from_mode(mode: CommunicationMode) -> Arc<dyn CommunicationPort> {
    match mode {
        CommunicationMode::Disabled => Arc::new(DisabledCommunication),
        CommunicationMode::DevelopmentLog => Arc::new(DevelopmentLogCommunication),
    }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestCommunication {
    messages: std::sync::Mutex<Vec<(String, String, String)>>,
}

#[cfg(test)]
impl TestCommunication {
    pub(crate) fn messages(&self) -> Vec<(String, String, String)> {
        self.messages.lock().expect("test sink lock").clone()
    }
}

#[cfg(test)]
impl CommunicationPort for TestCommunication {
    fn send(&self, communication: &Communication) -> Result<(), KernelError> {
        self.messages.lock().expect("test sink lock").push((
            communication.kind.label().into(),
            communication.recipient.clone(),
            communication.action_url.clone(),
        ));
        Ok(())
    }
}

/// A communication sink that always fails, for exercising the delivery-failure path of Realm
/// User creation/provisioning/recovery without needing a real `DisabledCommunication` config.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct FailingCommunication;

#[cfg(test)]
impl CommunicationPort for FailingCommunication {
    fn send(&self, _communication: &Communication) -> Result<(), KernelError> {
        Err(KernelError::configuration(
            "communication delivery is disabled",
        ))
    }
}
