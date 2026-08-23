//! UI-only presentation helpers.
//!
//! Tenant, Realm, permission, and session state is derived by server functions for each route;
//! it is never retained as a client-side authority context.

use shared::ControlErrorBody;

const CONTROL_ERROR_PREFIX: &str = "AUTH360_CONTROL_ERROR:";

/// Converts the structured, display-safe API error envelope into a concise message for the UI.
/// The envelope carries no credential, token, or verifier material.
pub fn safe_error_message(error: &impl std::fmt::Display) -> String {
    let rendered = error.to_string();
    let Some(encoded) = rendered
        .split_once(CONTROL_ERROR_PREFIX)
        .map(|(_, value)| value)
    else {
        return rendered;
    };
    let Ok(body) = serde_json::from_str::<ControlErrorBody>(encoded) else {
        return rendered;
    };
    let mut message = body.message;
    for field in body.field_errors {
        message.push_str(&format!(" {}: {}.", field.field, field.message));
    }
    if let Some(request_id) = body.request_id {
        message.push_str(&format!(" Request: {request_id}."));
    }
    message
}

#[cfg(test)]
mod tests {
    use super::safe_error_message;

    #[test]
    fn plain_errors_remain_displayable() {
        assert_eq!(
            safe_error_message(&"service unavailable"),
            "service unavailable"
        );
    }
}
