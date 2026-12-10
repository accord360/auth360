//! Platform-owned persistence, authentication, transport and trusted provisioning.
pub mod authentication;
pub mod config;
pub mod deployments;
pub mod enrollment;
pub mod http;
pub mod invitations;
pub mod jobs;
pub mod notification;
pub mod postgres;
pub mod provisioner;
pub mod rotation;
pub mod telemetry;
pub mod workspaces;

use axum::{
    Router,
    http::{StatusCode, header},
    routing::get,
};

/// Build the foundation router without advertising incomplete capabilities.
pub fn router() -> Router {
    Router::new()
        .route(
            "/health/live",
            get(|| async { ([(header::CACHE_CONTROL, "no-store")], "alive") }),
        )
        .route(
            "/health/ready",
            get(|| async {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::CACHE_CONTROL, "no-store")],
                    "unavailable",
                )
            }),
        )
}

pub mod runtime;

pub mod kubernetes;

pub mod entitlements;
