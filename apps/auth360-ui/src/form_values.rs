//! Client-side suggestions for values that remain validated by the API.

/// Produces the URL-safe suggestion shown beside name fields. The API remains
/// authoritative for the final value, including uniqueness and length rules.
pub(crate) fn slug_from_name(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut needs_separator = false;

    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            if needs_separator && !slug.is_empty() {
                slug.push('-');
            }
            slug.push(character.to_ascii_lowercase());
            needs_separator = false;
        } else {
            needs_separator = !slug.is_empty();
        }
    }

    slug
}

/// Builds a provisional Realm issuer from the browser origin and visible slug.
pub(crate) fn issuer_from_origin(origin: &str, slug: &str) -> String {
    let origin = origin.trim_end_matches('/');
    let slug = slug.trim_matches('/');
    if origin.is_empty() || slug.is_empty() {
        String::new()
    } else {
        format!("{origin}/realms/{slug}")
    }
}

#[cfg(test)]
mod tests {
    use super::{issuer_from_origin, slug_from_name};

    #[test]
    fn slug_suggestion_is_lowercase_and_url_safe() {
        assert_eq!(slug_from_name("FinSnap Dev / India"), "finsnap-dev-india");
        assert_eq!(slug_from_name("  Already--Safe  "), "already-safe");
    }

    #[test]
    fn issuer_suggestion_uses_the_console_origin_and_slug() {
        assert_eq!(
            issuer_from_origin("https://console.example/", "finsnap-dev"),
            "https://console.example/realms/finsnap-dev"
        );
        assert!(issuer_from_origin("", "finsnap-dev").is_empty());
    }
}
