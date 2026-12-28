//! `selod` binary entry point: binds the relay HTTP server.
//!
//! Configuration via environment: `SELO_DOMAIN` (default `relay.example`),
//! `SELO_BIND` (default `127.0.0.1:8080`). TOML config arrives with the
//! persistence slice; see `infra/docker-compose.yml` for Postgres/MinIO.

use selo_relay::{AppState, router};

#[tokio::main]
async fn main() {
    let domain = std::env::var("SELO_DOMAIN").unwrap_or_else(|_| "relay.example".to_owned());
    let bind = std::env::var("SELO_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .expect("bind relay listener");
    eprintln!("selod listening on {bind} for domain {domain}");
    axum::serve(listener, router(AppState::new(domain)))
        .await
        .expect("relay server error");
}
