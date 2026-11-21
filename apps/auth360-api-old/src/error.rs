use crate::contracts::errors::{ControlErrorBody, ControlErrorResponse, FieldError};
use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};

#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("requested scope is not authorized")]
    InvalidScope,
    #[error("{message}")]
    Validation {
        message: String,
        field_errors: Vec<FieldError>,
    },
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{message}")]
    Conflict {
        message: String,
        current_revision: Option<i64>,
    },
    #[error("{0}")]
    UnavailableCapability(String),
    #[error("{0}")]
    Configuration(String),
    #[error("internal server error")]
    Internal,
}

impl KernelError {
    pub fn validation(message: impl Into<String>) -> Self {
        Self::Validation {
            message: message.into(),
            field_errors: Vec::new(),
        }
    }

    pub fn field_validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        let message = message.into();
        Self::Validation {
            message: "request validation failed".into(),
            field_errors: vec![FieldError {
                field: field.into(),
                code: "INVALID_VALUE".into(),
                message,
            }],
        }
    }

    pub fn unauthorized() -> Self {
        Self::Unauthorized("administrator authentication required".into())
    }

    pub fn invalid_credentials() -> Self {
        Self::Unauthorized("authentication failed".into())
    }

    pub fn invalid_user_session() -> Self {
        Self::Unauthorized("User Session is not active".into())
    }

    pub fn not_found(resource: &str) -> Self {
        Self::NotFound(format!("{resource} not found"))
    }

    pub fn forbidden() -> Self {
        Self::Forbidden("user is not permitted to perform this action".into())
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
            current_revision: None,
        }
    }

    pub fn revision_conflict(message: impl Into<String>, current_revision: i64) -> Self {
        Self::Conflict {
            message: message.into(),
            current_revision: Some(current_revision),
        }
    }

    pub fn unavailable_capability(capability: &str) -> Self {
        Self::UnavailableCapability(format!(
            "capability `{capability}` is not available in this deployment"
        ))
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
            Self::InvalidScope => (StatusCode::BAD_REQUEST, "invalid_scope"),
            Self::Validation { .. } => (StatusCode::BAD_REQUEST, "VALIDATION_ERROR"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED"),
            Self::Forbidden(_) => (StatusCode::FORBIDDEN, "FORBIDDEN"),
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "NOT_FOUND"),
            Self::Conflict { .. } => (StatusCode::CONFLICT, "CONFLICT"),
            Self::UnavailableCapability(_) => {
                (StatusCode::NOT_IMPLEMENTED, "CAPABILITY_UNAVAILABLE")
            }
            Self::Configuration(_) => (StatusCode::SERVICE_UNAVAILABLE, "CONFIGURATION_ERROR"),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR"),
        }
    }

    fn public_message(&self) -> String {
        match self {
            Self::Configuration(message) => message.clone(),
            Self::Internal => "internal server error".into(),
            other => other.to_string(),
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
        let field_errors = match &self {
            Self::Validation { field_errors, .. } => field_errors.clone(),
            _ => Vec::new(),
        };
        let current_revision = match &self {
            Self::Conflict {
                current_revision, ..
            } => *current_revision,
            _ => None,
        };
        let message = self.public_message();
        (
            status,
            Json(ControlErrorResponse {
                error: ControlErrorBody {
                    code: code.into(),
                    message,
                    request_id: None,
                    field_errors,
                    current_revision,
                },
            }),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::KernelError;

    #[test]
    fn configuration_errors_are_actionable_and_distinct_from_internal_errors() {
        let configuration = KernelError::configuration("signing backend is unavailable");
        assert_eq!(
            configuration.status_and_code(),
            (StatusCode::SERVICE_UNAVAILABLE, "CONFIGURATION_ERROR")
        );
        assert_eq!(
            configuration.public_message(),
            "signing backend is unavailable"
        );

        let internal = KernelError::Internal;
        assert_eq!(
            internal.status_and_code(),
            (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR")
        );
        assert_eq!(internal.public_message(), "internal server error");
    }
}
