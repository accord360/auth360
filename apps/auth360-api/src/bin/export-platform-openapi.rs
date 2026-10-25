//! Deterministic export of the independently owned platform contract.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "{}",
        auth360_platform_adapters::http::openapi().to_pretty_json()?
    );
    Ok(())
}
