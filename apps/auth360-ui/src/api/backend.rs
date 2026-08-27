//! Server-only HTTP forwarding for the management/Tenant BFF.

use std::time::Duration;

use dioxus::prelude::{ServerFnError, ServerFnResult};
use serde::{Serialize, de::DeserializeOwned};
use shared::ControlErrorResponse;

fn client() -> ServerFnResult<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(3))
        .build()
        .map_err(ServerFnError::new)
}

pub(crate) async fn get<T: DeserializeOwned>(
    path: &str,
    query: &[(String, String)],
) -> ServerFnResult<T> {
    let (base, session_handle) = crate::auth::server::management_credential().await?;
    send(
        client()?
            .get(format!("{base}{path}"))
            .header(
                reqwest::header::COOKIE,
                management_session_cookie(&session_handle),
            )
            .query(query),
    )
    .await
}

pub(crate) async fn public_json<T: DeserializeOwned>(
    method: &str,
    path: &str,
    body: &impl Serialize,
) -> ServerFnResult<T> {
    let base = crate::auth::server::api_base()?;
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
    send(
        client()?
            .request(method, format!("{}{path}", base.trim_end_matches('/')))
            .json(body),
    )
    .await
}

pub(crate) async fn call<T: DeserializeOwned>(method: &str, path: &str) -> ServerFnResult<T> {
    let (base, session_handle) = crate::auth::server::management_credential().await?;
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
    send(client()?.request(method, format!("{base}{path}")).header(
        reqwest::header::COOKIE,
        management_session_cookie(&session_handle),
    ))
    .await
}

/// Like [`call`], for management mutations whose success response has no body (204 No Content) —
/// revoke and delete endpoints throughout the Tenant/Realm administration API. `send`'s generic
/// `.json()` decode would fail against an empty body, so this checks only the status.
pub(crate) async fn call_no_content(method: &str, path: &str) -> ServerFnResult<()> {
    let (base, session_handle) = crate::auth::server::management_credential().await?;
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
    let response = client()?
        .request(method, format!("{base}{path}"))
        .header(
            reqwest::header::COOKIE,
            management_session_cookie(&session_handle),
        )
        .send()
        .await
        .map_err(|error| ServerFnError::ServerError {
            message: "Auth360 management API is unavailable".into(),
            code: 502,
            details: Some(serde_json::Value::String(error.without_url().to_string())),
        })?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let error = response.json::<ControlErrorResponse>().await.ok();
    Err(upstream_error(status.as_u16(), error))
}

/// Like [`json`], for management mutations that carry a request body but whose success response
/// has no body (`201 Created` with an empty body, as `add_redirect_uri` returns) — `json`'s
/// `send()` would fail decoding that empty body as `T`.
pub(crate) async fn json_no_content(
    method: &str,
    path: &str,
    body: &impl Serialize,
) -> ServerFnResult<()> {
    let (base, session_handle) = crate::auth::server::management_credential().await?;
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
    let response = client()?
        .request(method, format!("{base}{path}"))
        .header(
            reqwest::header::COOKIE,
            management_session_cookie(&session_handle),
        )
        .json(body)
        .send()
        .await
        .map_err(|error| ServerFnError::ServerError {
            message: "Auth360 management API is unavailable".into(),
            code: 502,
            details: Some(serde_json::Value::String(error.without_url().to_string())),
        })?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let error = response.json::<ControlErrorResponse>().await.ok();
    Err(upstream_error(status.as_u16(), error))
}

pub(crate) async fn json<T: DeserializeOwned>(
    method: &str,
    path: &str,
    body: &impl Serialize,
) -> ServerFnResult<T> {
    let (base, session_handle) = crate::auth::server::management_credential().await?;
    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(ServerFnError::new)?;
    send(
        client()?
            .request(method, format!("{base}{path}"))
            .header(
                reqwest::header::COOKIE,
                management_session_cookie(&session_handle),
            )
            .json(body),
    )
    .await
}

fn management_session_cookie(session_handle: &str) -> String {
    format!(
        "{}={session_handle}",
        crate::auth::server::MANAGEMENT_SESSION_COOKIE
    )
}

async fn send<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> ServerFnResult<T> {
    let response = request
        .send()
        .await
        .map_err(|error| ServerFnError::ServerError {
            message: "Auth360 management API is unavailable".into(),
            code: 502,
            details: Some(serde_json::Value::String(error.without_url().to_string())),
        })?;
    let status = response.status();
    if status.is_success() {
        return response
            .json()
            .await
            .map_err(|_| ServerFnError::ServerError {
                message: "Auth360 management API returned an invalid response".into(),
                code: 502,
                details: None,
            });
    }
    let error = response.json::<ControlErrorResponse>().await.ok();
    Err(upstream_error(status.as_u16(), error))
}

fn upstream_error(status: u16, error: Option<ControlErrorResponse>) -> ServerFnError {
    let message = error
        .and_then(|response| serde_json::to_string(&response.error).ok())
        .map(|encoded| format!("AUTH360_CONTROL_ERROR:{encoded}"))
        .unwrap_or_else(|| "Auth360 management API request failed".into());
    ServerFnError::ServerError {
        message,
        code: status,
        details: None,
    }
}

#[cfg(test)]
mod tests {
    use super::management_session_cookie;

    #[test]
    fn management_requests_forward_the_opaque_session_as_the_api_cookie() {
        assert_eq!(
            management_session_cookie("mss.opaque-handle"),
            "auth360_management_session=mss.opaque-handle"
        );
    }
}
