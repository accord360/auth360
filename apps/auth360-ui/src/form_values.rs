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

#[cfg(test)]
mod tests {
    use super::slug_from_name;

    #[test]
    fn slug_suggestion_is_lowercase_and_url_safe() {
        assert_eq!(slug_from_name("FinSnap Dev / India"), "finsnap-dev-india");
        assert_eq!(slug_from_name("  Already--Safe  "), "already-safe");
    }
}
