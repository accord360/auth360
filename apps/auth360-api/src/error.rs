use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use shared::{ControlErrorBody, ControlErrorResponse};

#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Configuration(String),
    #[error("internal server error")]
    Internal,
}

impl KernelError {
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation(message.into())
    }

    pub fn unauthorized() -> Self {
        Self::Unauthorized("administrator authentication required".into())
    }

    pub fn not_found(resource: &str) -> Self {
        Self::NotFound(format!("{resource} not found"))
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    pub fn configuration(message: impl Into<String>) -> Self {
        Self::Configuration(message.into())
    }

    pub fn from_write(error: sqlx::Error, conflict_message: &'static str) -> Self {
        if let sqlx::Error::Database(database) = &error {
            if database.code().as_deref() == Some("23505") {
                return Self::conflict(conflict_message);
            }
            if database.code().as_deref() == Some("23503") {
                return Self::not_found("related object");
            }
            if database.code().as_deref() == Some("23514") {
                return Self::validation("request violates a security constraint");
            }
        }
        tracing::error!(%error, "auth kernel database write failed");
        Self::Internal
    }

    fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Validation(_) => (StatusCode::BAD_REQUEST, "VALIDATION_ERROR"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "CONFLICT"),
            Self::Configuration(_) | Self::Internal => {
                (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR")
            }
        }
    }
}

impl From<sqlx::Error> for KernelError {
    fn from(error: sqlx::Error) -> Self {
        tracing::error!(%error, "auth kernel database request failed");
        Self::Internal
    }
}

impl IntoResponse for KernelError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        let message = match self {
            Self::Configuration(_) | Self::Internal => "internal server error".to_owned(),
            other => other.to_string(),
        };
        (
            status,
            Json(ControlErrorResponse {
                error: ControlErrorBody {
                    code: code.into(),
                    message,
                    request_id: None,
                },
            }),
        )
            .into_response()
    }
}
