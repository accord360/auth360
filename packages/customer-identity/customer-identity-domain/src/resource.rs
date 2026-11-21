//! Stable resource-scope identities and validated protocol names.

/// Invalid resource naming input, without echoing untrusted data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidResource;

/// Resource namespace used as the first component of qualified scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSlug(String);

impl ResourceSlug {
    /// Accepts 1–63 lowercase ASCII letters, digits and internal hyphens.
    pub fn new(value: String) -> Result<Self, InvalidResource> {
        let bytes = value.as_bytes();
        if !(1..=63).contains(&bytes.len())
            || !bytes[0].is_ascii_lowercase()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(InvalidResource);
        }
        Ok(Self(value))
    }

    /// Returns the exact validated namespace; no implicit renaming occurs.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A resource-local scope name, distinct from intrinsic OIDC scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeName(String);

impl ScopeName {
    /// Accepts bounded ASCII names, preserving case and internal separators.
    pub fn new(value: String) -> Result<Self, InvalidResource> {
        if value.is_empty()
            || value.len() > 128
            || !value.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphanumeric()
                    || (index > 0 && matches!(byte, b'.' | b'_' | b':' | b'-'))
            })
        {
            return Err(InvalidResource);
        }
        Ok(Self(value))
    }

    /// Returns the exact resource-local name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Qualifies a local name without treating it as a grant or stable identity.
    pub fn qualified(&self, resource: &ResourceSlug) -> String {
        format!("{}:{}", resource.as_str(), self.as_str())
    }
}

/// Recognizes protocol-owned scopes that must not be used as resource-scope IDs.
pub fn is_intrinsic_scope(value: &str) -> bool {
    matches!(value, "openid" | "profile" | "email")
}

/// Splits a qualified scope only at its first separator.
pub fn parse_qualified_scope(value: &str) -> Result<(ResourceSlug, ScopeName), InvalidResource> {
    let (resource, name) = value.split_once(':').ok_or(InvalidResource)?;
    Ok((
        ResourceSlug::new(resource.into())?,
        ScopeName::new(name.into())?,
    ))
}

/// Validates an exact audience identifier without network access or normalization.
/// HTTPS is required except for explicit loopback HTTP development audiences.
pub fn validate_audience(value: &str) -> Result<(), InvalidResource> {
    if value.len() > 2048
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
        || value.contains('\\')
    {
        return Err(InvalidResource);
    }
    let url = url::Url::parse(value).map_err(|_| InvalidResource)?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain("localhost")) => true,
        _ => false,
    };
    if url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
    {
        return Err(InvalidResource);
    }
    Ok(())
}

/// Bounds descriptive scope metadata independently of transport and persistence.
pub fn validate_scope_description(value: &str) -> Result<(), InvalidResource> {
    if value.chars().count() > 1000 || value.chars().any(char::is_control) {
        Err(InvalidResource)
    } else {
        Ok(())
    }
}
