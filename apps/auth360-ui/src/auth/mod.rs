#![allow(dead_code)]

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
