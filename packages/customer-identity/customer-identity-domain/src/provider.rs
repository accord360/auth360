//! Exact upstream issuer policy; email addresses never identify an external account.
/// Validated provider registration identity; these fields are immutable after creation.
pub struct ProviderRegistration {
    /// Human-readable label.
    pub name: String,
    /// Google, Microsoft or generic OIDC.
    pub kind: String,
    /// Exact issuer, including a specific Microsoft tenant when applicable.
    pub issuer: String,
    /// Upstream client registration identifier.
    pub client_id: String,
}
impl ProviderRegistration {
    /// Validates provider identity before any remote request. Local fixture policy is separately explicit.
    pub fn validate(&self, fixture_origin: Option<&str>) -> bool {
        if self.name.trim().is_empty()
            || self.name.chars().count() > 200
            || self.client_id.is_empty()
            || self.client_id.len() > 512
            || self.issuer.len() > 2048
        {
            return false;
        }
        let Ok(url) = url::Url::parse(&self.issuer) else {
            return false;
        };
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.host_str().is_none()
            || self.issuer.ends_with('/')
        {
            return false;
        }
        let local =
            fixture_origin.is_some_and(|origin| url.origin().ascii_serialization() == origin);
        if url.scheme() != "https" && !(local && url.scheme() == "http") {
            return false;
        }
        match self.kind.as_str() {
            "google" => self.issuer == "https://accounts.google.com",
            "microsoft" => {
                url.origin().ascii_serialization() == "https://login.microsoftonline.com" && {
                    let parts: Vec<_> = url.path().trim_start_matches('/').split('/').collect();
                    parts.len() == 2
                        && uuid::Uuid::parse_str(parts[0]).is_ok()
                        && parts[1] == "v2.0"
                }
            }
            "oidc" => true,
            _ => false,
        }
    }
}
