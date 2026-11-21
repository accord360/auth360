//! Private entropy seam tests and production RNG smoke coverage.
use super::*;
use std::collections::HashSet;

/// Fills bytes with their indices or fails before/after a partial write.
struct Bytes(Option<usize>);
/// Deterministic source used only inside this module's tests.
impl Entropy for Bytes {
    /// Writes the configured prefix and reports any injected failure.
    fn fill(&self, bytes: &mut [u8]) -> Result<(), DependencyError> {
        for (index, byte) in bytes.iter_mut().enumerate() {
            if self.0 == Some(index) {
                return Err(DependencyError::Unavailable);
            }
            *byte = index as u8;
        }
        Ok(())
    }
}
/// UUID and bearer use disjoint source bytes, with full unpadded URL-safe encoding.
#[test]
fn deterministic_mapping_and_redaction() {
    let material = generate_with(&Bytes(None)).unwrap();
    assert_eq!(
        material.id.as_uuid().to_string(),
        "00010203-0405-4607-8809-0a0b0c0d0e0f"
    );
    let token = material.token.expose_secret();
    assert_eq!(token.len(), 43);
    assert_eq!(
        URL_SAFE_NO_PAD.decode(token).unwrap(),
        (16u8..48).collect::<Vec<_>>()
    );
    assert!(!format!("{material:?}").contains(token));
    assert!(!token.contains('='));
}
/// Neither initial nor partial entropy failure returns any material or fallback.
#[test]
fn entropy_failure_is_atomic() {
    for offset in [0, 1, 16, 47] {
        assert!(matches!(
            generate_with(&Bytes(Some(offset))),
            Err(DependencyError::Unavailable)
        ));
    }
}
/// Sample uniqueness catches wiring errors; it does not prove entropy quality.
#[test]
fn production_rng_smoke() {
    let factory = SecureSessionTokenFactory;
    let mut ids = HashSet::new();
    let mut tokens = HashSet::new();
    for _ in 0..128 {
        let material = factory.generate().unwrap();
        assert_eq!(material.id.as_uuid().get_version_num(), 4);
        assert_eq!(material.id.as_uuid().get_variant(), uuid::Variant::RFC4122);
        assert_eq!(material.token.expose_secret().len(), 43);
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(material.token.expose_secret())
                .unwrap()
                .len(),
            32
        );
        assert!(ids.insert(material.id));
        assert!(tokens.insert(material.token.expose_secret().to_owned()));
    }
}
