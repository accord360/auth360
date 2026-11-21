//! Deterministic customer OpenAPI export without config, database or network access.

/// Writes the adapter-owned public contract to stdout for generation tooling.
fn main() {
    println!(
        "{}",
        customer_identity_adapters::docs::openapi()
            .to_pretty_json()
            .expect("static OpenAPI serializes")
    );
}
