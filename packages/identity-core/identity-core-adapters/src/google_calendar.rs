//! Fixed-destination Google Calendar transport. No arbitrary URL or calendar selector.
use identity_core_application::{
    ports::error::DependencyError,
    vault::{
        OAuthConnectionProvider, ProviderSecret, RefreshRequest, RefreshResult,
        RefreshedCredentials,
    },
};
use identity_core_domain::connection::RefreshOutcome;
use jiff::Timestamp;
use serde::Deserialize;
use std::time::Duration;

/// Reusable bounded Google connector, independent of product sessions and persistence.
pub struct GoogleCalendar {
    client: reqwest::Client,
}
pub use identity_core_application::connected_action::BusyInterval;
/// Calendar permission required by the sole supported action.
pub const FREEBUSY_SCOPE: &str = "https://www.googleapis.com/auth/calendar.freebusy";
pub use identity_core_application::vault::{ConnectExchange, ConnectedCredentials};
impl GoogleCalendar {
    /// Disables redirects and uses TLS with bounded connect/response time.
    pub fn new() -> Result<Self, DependencyError> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .https_only(true)
            .build()
            .map_err(|_| DependencyError::Unavailable)?;
        Ok(Self { client })
    }
    /// Creates an upstream destination from fixed endpoints and server-owned transaction data.
    pub fn authorization_url(
        client: &str,
        callback: &str,
        state: &str,
        nonce: &str,
        challenge: &str,
    ) -> Result<String, DependencyError> {
        if [client, callback, state, nonce, challenge]
            .iter()
            .any(|s| s.is_empty() || s.len() > 2048 || s.chars().any(char::is_control))
        {
            return Err(DependencyError::InvalidData);
        }
        let mut url = reqwest::Url::parse("https://accounts.google.com/o/oauth2/v2/auth")
            .map_err(|_| DependencyError::InvalidData)?;
        url.query_pairs_mut().extend_pairs([
            ("client_id", client),
            ("redirect_uri", callback),
            ("response_type", "code"),
            (
                "scope",
                "openid https://www.googleapis.com/auth/calendar.freebusy",
            ),
            ("access_type", "offline"),
            ("prompt", "consent"),
            ("state", state),
            ("nonce", nonce),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
        ]);
        Ok(url.into())
    }
    /// Exchanges once and verifies the upstream identity independently of email or login links.
    pub async fn connect(
        &self,
        request: ConnectExchange,
    ) -> Result<ConnectedCredentials, DependencyError> {
        let response = self
            .client
            .post("https://oauth2.googleapis.com/token")
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", request.client_id.as_str()),
                ("client_secret", request.client_secret.expose()),
                ("code", request.code.expose()),
                ("redirect_uri", request.callback.as_str()),
                ("code_verifier", request.verifier.expose()),
            ])
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        if !response.status().is_success() {
            return Err(DependencyError::InvalidData);
        }
        #[derive(Deserialize)]
        struct Response {
            access_token: String,
            refresh_token: String,
            token_type: String,
            expires_in: u32,
            scope: String,
            id_token: String,
        }
        let response: Response = serde_json::from_slice(&bounded_body(response, 32768).await?)
            .map_err(|_| DependencyError::InvalidData)?;
        let scopes: Vec<String> = response
            .scope
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if !response.token_type.eq_ignore_ascii_case("bearer")
            || response.expires_in == 0
            || response.expires_in > 86400
            || scopes.len() > 20
            || !scopes.iter().any(|s| s == FREEBUSY_SCOPE)
            || !scopes.iter().any(|s| s == "openid")
        {
            return Err(DependencyError::InvalidData);
        }
        let keys = self
            .client
            .get("https://www.googleapis.com/oauth2/v3/certs")
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        if !keys.status().is_success() {
            return Err(DependencyError::Unavailable);
        }
        let jwks = serde_json::from_slice(&bounded_body(keys, 65536).await?)
            .map_err(|_| DependencyError::InvalidData)?;
        let claims = crate::provider_token::validate(
            &response.id_token,
            &jwks,
            "https://accounts.google.com",
            &request.client_id,
            &request.nonce,
        )?;
        Ok(ConnectedCredentials {
            subject: claims.sub,
            scopes,
            credentials: RefreshedCredentials {
                access_token: ProviderSecret::new(response.access_token)?,
                refresh_token: Some(ProviderSecret::new(response.refresh_token)?),
                expires_in: response.expires_in,
            },
        })
    }
    /// Revokes only a server-selected credential at the fixed provider endpoint.
    /// A failure is unconfirmed; local disconnect must already have committed.
    pub async fn revoke(&self, token: &ProviderSecret) -> Result<(), DependencyError> {
        let response = self
            .client
            .post("https://oauth2.googleapis.com/revoke")
            .form(&[("token", token.expose())])
            .send()
            .await
            .map_err(|_| DependencyError::Unavailable)?;
        if !response.status().is_success() {
            return Err(DependencyError::Unavailable);
        }
        bounded_body(response, 8192).await?;
        Ok(())
    }
    /// Queries only the credential owner's primary calendar within the consented demo bounds.
    pub async fn availability(
        &self,
        access: &ProviderSecret,
        now: Timestamp,
        start: Timestamp,
        end: Timestamp,
    ) -> Result<Vec<BusyInterval>, DependencyError> {
        identity_core_application::connected_action::validate_window(now, start, end)?;
        let response=self.client.post("https://www.googleapis.com/calendar/v3/freeBusy").bearer_auth(access.expose()).json(&serde_json::json!({"timeMin":start.to_string(),"timeMax":end.to_string(),"items":[{"id":"primary"}]})).send().await.map_err(|_|DependencyError::Unavailable)?;
        if !response.status().is_success() {
            return Err(DependencyError::Unavailable);
        }
        let body = bounded_body(response, 65536).await?;
        project_busy(&body, start, end)
    }
}
impl identity_core_application::connected_action::ConnectedActionExecutor for GoogleCalendar {
    async fn availability(
        &self,
        access: &ProviderSecret,
        now: Timestamp,
        start: Timestamp,
        end: Timestamp,
    ) -> Result<Vec<BusyInterval>, DependencyError> {
        GoogleCalendar::availability(self, access, now, start, end).await
    }
}
async fn bounded_body(
    mut response: reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, DependencyError> {
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(DependencyError::InvalidData);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| DependencyError::Unavailable)?
    {
        if body.len() + chunk.len() > limit {
            return Err(DependencyError::InvalidData);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u32,
    refresh_token: Option<String>,
}
impl OAuthConnectionProvider for GoogleCalendar {
    async fn refresh(&self, request: RefreshRequest) -> RefreshResult {
        let response = self
            .client
            .post("https://oauth2.googleapis.com/token")
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", request.client_id.as_str()),
                ("client_secret", request.client_secret.expose()),
                ("refresh_token", request.refresh_token.expose()),
            ])
            .send()
            .await;
        let Ok(response) = response else {
            return RefreshResult::Failure(RefreshOutcome::Uncertain);
        };
        let status = response.status();
        let Ok(body) = bounded_body(response, 32768).await else {
            return RefreshResult::Failure(RefreshOutcome::Uncertain);
        };
        if !status.is_success() {
            return RefreshResult::Failure(classify_rejection(status, &body));
        }

        let parsed = (|| {
            let value: TokenResponse =
                serde_json::from_slice(&body).map_err(|_| DependencyError::InvalidData)?;
            if !value.token_type.eq_ignore_ascii_case("bearer")
                || value.expires_in == 0
                || value.expires_in > 86400
            {
                return Err(DependencyError::InvalidData);
            }
            Ok(RefreshedCredentials {
                access_token: ProviderSecret::new(value.access_token)?,
                refresh_token: value.refresh_token.map(ProviderSecret::new).transpose()?,
                expires_in: value.expires_in,
            })
        })();
        match parsed {
            Ok(tokens) => RefreshResult::Credentials(tokens),
            Err(_) => RefreshResult::Failure(RefreshOutcome::Uncertain),
        }
    }
}
fn classify_rejection(status: reqwest::StatusCode, body: &[u8]) -> RefreshOutcome {
    let code = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(|x| x.as_str()).map(str::to_owned));
    match (status.as_u16(), code.as_deref()) {
        (400, Some("invalid_grant")) => RefreshOutcome::InvalidCredential,
        (429, Some("rate_limit_exceeded" | "temporarily_unavailable")) => {
            RefreshOutcome::RateLimited
        }
        (400, Some("temporarily_unavailable")) => RefreshOutcome::ConfirmedTransientRejection,
        // A gateway error, malformed response or timeout may follow token rotation.
        _ => RefreshOutcome::Uncertain,
    }
}
fn project_busy(
    body: &[u8],
    start: Timestamp,
    end: Timestamp,
) -> Result<Vec<BusyInterval>, DependencyError> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| DependencyError::InvalidData)?;
    let calendar = &value["calendars"]["primary"];
    if calendar
        .get("errors")
        .is_some_and(|e| e.as_array().is_none_or(|a| !a.is_empty()))
    {
        return Err(DependencyError::Unavailable);
    }
    let busy = calendar["busy"]
        .as_array()
        .filter(|a| a.len() <= 512)
        .ok_or(DependencyError::InvalidData)?;
    busy.iter()
        .map(|item| {
            let a: Timestamp = item["start"]
                .as_str()
                .ok_or(DependencyError::InvalidData)?
                .parse()
                .map_err(|_| DependencyError::InvalidData)?;
            let b: Timestamp = item["end"]
                .as_str()
                .ok_or(DependencyError::InvalidData)?
                .parse()
                .map_err(|_| DependencyError::InvalidData)?;
            if b <= a || b <= start || a >= end {
                return Err(DependencyError::InvalidData);
            }
            Ok(BusyInterval {
                start: a.max(start),
                end: b.min(end),
            })
        })
        .collect()
}

impl identity_core_application::vault::ConnectionProvider for GoogleCalendar {
    async fn connect(
        &self,
        request: ConnectExchange,
    ) -> Result<ConnectedCredentials, DependencyError> {
        GoogleCalendar::connect(self, request).await
    }
    async fn revoke(&self, token: &ProviderSecret) -> Result<(), DependencyError> {
        GoogleCalendar::revoke(self, token).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ambiguous_errors_never_authorize_refresh_replay() {
        use reqwest::StatusCode as S;
        assert_eq!(
            classify_rejection(S::BAD_GATEWAY, br#"{"error":"temporarily_unavailable"}"#),
            RefreshOutcome::Uncertain
        );
        assert_eq!(
            classify_rejection(S::TOO_MANY_REQUESTS, b"gateway error"),
            RefreshOutcome::Uncertain
        );
        assert_eq!(
            classify_rejection(S::BAD_REQUEST, br#"{"error":"invalid_grant"}"#),
            RefreshOutcome::InvalidCredential
        );
        assert_eq!(
            classify_rejection(S::TOO_MANY_REQUESTS, br#"{"error":"rate_limit_exceeded"}"#),
            RefreshOutcome::RateLimited
        );
        assert_eq!(
            classify_rejection(S::BAD_REQUEST, br#"{"error":"temporarily_unavailable"}"#),
            RefreshOutcome::ConfirmedTransientRejection
        );
    }
    #[test]
    fn output_projects_only_bounded_busy_intervals() {
        let start = "2026-10-25T00:00:00Z".parse().unwrap();
        let end = "2026-10-25T01:00:00Z".parse().unwrap();
        let result=project_busy(br#"{"calendars":{"primary":{"busy":[{"start":"2026-10-24T23:00:00Z","end":"2026-10-25T00:30:00Z","title":"must-not-leak"}]}}}"#,start,end).unwrap();
        assert_eq!(result[0].start, start);
        assert!(!format!("{result:?}").contains("must-not-leak"));
        assert!(
            project_busy(
                br#"{"calendars":{"primary":{"errors":[{"reason":"forbidden"}],"busy":[]}}}"#,
                start,
                end
            )
            .is_err()
        );
    }
}
