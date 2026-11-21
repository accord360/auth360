//! Ensures embedded migrations rebuild when SQL assets change.
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
