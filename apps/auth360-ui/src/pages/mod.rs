//! Routed screens, one module per `Route` variant, laid out as a TanStack Start-style file
//! router: `index.rs` is a segment's own page, a `$param` directory marks a segment that fans
//! out into child routes, `route.rs` inside a `$param` directory is that segment's layout, and
//! `__root.rs` is the outermost layout. See `openspec/changes/restructure-ui-into-pages/design.md`.

pub mod console;
pub mod index;
pub mod not_found;
pub mod realm;
#[path = "__root.rs"]
pub mod root;
pub mod signup;
pub mod tenants;
