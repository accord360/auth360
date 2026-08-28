//! UI-only presentation helpers.
//!
//! Tenant, Realm, permission, and session state is derived by server functions for each route;
//! it is never retained as a client-side authority context.

use shared::ControlErrorBody;

const CONTROL_ERROR_PREFIX: &str = "AUTH360_CONTROL_ERROR:";

/// Parses the API's error envelope out of a rendered error string.
///
/// The envelope is embedded in a larger message and is followed by trailing text the server-fn
/// layer appends, e.g.
/// `error running server function: AUTH360_CONTROL_ERROR:{...} (details: None)`.
/// A plain `from_str` rejects that trailing content, which used to make every such error fall
/// back to dumping the whole raw string — internals and all — into the UI. Deserializing from a
/// stream stops cleanly at the end of the JSON object instead.
fn control_error_body(error: &impl std::fmt::Display) -> Option<ControlErrorBody> {
    let rendered = error.to_string();
    let encoded = rendered
        .split_once(CONTROL_ERROR_PREFIX)
        .map(|(_, value)| value)?;
    serde_json::Deserializer::from_str(encoded)
        .into_iter::<ControlErrorBody>()
        .next()?
        .ok()
}

/// The BFF's own rejection when the request carries no usable session cookie at all. It never
/// reaches the API, so it has no error envelope — `auth::server::management_credential` raises it
/// directly. Defined here so the producer and this matcher cannot drift apart.
pub const MANAGEMENT_SESSION_REQUIRED: &str = "management session is required";

/// True when a call failed for lack of a usable management session, so a screen can invite the
/// visitor to sign in instead of presenting an error they cannot act on.
///
/// Both unauthenticated paths count: the API's `UNAUTHORIZED` envelope (a cookie was sent but is
/// invalid or expired) and the BFF's own message (no cookie at all). They surface as completely
/// different strings, so matching only the envelope leaves the far more common signed-out case
/// rendering a raw internal error.
pub fn is_unauthorized(error: &impl std::fmt::Display) -> bool {
    if let Some(body) = control_error_body(error) {
        return body.code == "UNAUTHORIZED";
    }
    error.to_string().contains(MANAGEMENT_SESSION_REQUIRED)
}

/// Converts the structured, display-safe API error envelope into a concise message for the UI.
/// The envelope carries no credential, token, or verifier material.
pub fn safe_error_message(error: &impl std::fmt::Display) -> String {
    let rendered = error.to_string();
    let Some(body) = control_error_body(error) else {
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
    use super::{MANAGEMENT_SESSION_REQUIRED, is_unauthorized, safe_error_message};

    /// The exact shape the server-fn layer produces: the envelope is wrapped in a prefix *and*
    /// followed by trailing text. This used to defeat the parser, so the console rendered
    /// `error running server function: AUTH360_CONTROL_ERROR:{"code":...} (details: None)`
    /// verbatim instead of the human-readable message inside it.
    const SERVER_FN_UNAUTHORIZED: &str = r#"error running server function: AUTH360_CONTROL_ERROR:{"code":"UNAUTHORIZED","message":"administrator authentication required"} (details: None)"#;

    #[test]
    fn plain_errors_remain_displayable() {
        assert_eq!(
            safe_error_message(&"service unavailable"),
            "service unavailable"
        );
    }

    #[test]
    fn trailing_text_after_the_envelope_does_not_defeat_parsing() {
        assert_eq!(
            safe_error_message(&SERVER_FN_UNAUTHORIZED),
            "administrator authentication required"
        );
    }

    #[test]
    fn an_unparseable_envelope_still_shows_something() {
        let broken = "error running server function: AUTH360_CONTROL_ERROR:{not json";
        assert_eq!(safe_error_message(&broken), broken);
    }

    /// The BFF's own no-cookie rejection is the *common* signed-out case and carries no error
    /// envelope, so matching only the API's `UNAUTHORIZED` code left it rendering a raw internal
    /// string in the console.
    #[test]
    fn the_bff_no_session_message_also_counts_as_unauthorized() {
        let no_cookie =
            format!("error running server function: {MANAGEMENT_SESSION_REQUIRED} (details: None)");
        assert!(is_unauthorized(&no_cookie));
    }

    #[test]
    fn unauthorized_is_distinguished_from_other_failures() {
        assert!(is_unauthorized(&SERVER_FN_UNAUTHORIZED));
        assert!(!is_unauthorized(&"service unavailable"));
        assert!(!is_unauthorized(
            &r#"AUTH360_CONTROL_ERROR:{"code":"NOT_FOUND","message":"no such Tenant"}"#
        ));
    }
}
