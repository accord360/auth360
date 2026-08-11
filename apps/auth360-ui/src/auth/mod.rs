#![allow(dead_code)]

#[cfg(feature = "server")]
pub(crate) mod server;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleAccessMode {
    DevelopmentBootstrap,
    OperatorSession,
    Unavailable,
}

impl ConsoleAccessMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::DevelopmentBootstrap => "Development bootstrap",
            Self::OperatorSession => "Operator session",
            Self::Unavailable => "Unavailable",
        }
    }
}
