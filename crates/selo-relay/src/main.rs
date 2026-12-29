//! `selod` binary entry point: binds the relay HTTP server.
//!
//! Configuration via environment: `SELO_DOMAIN` (default `relay.example`),
//! `SELO_BIND` (default `127.0.0.1:8080`). TOML config arrives with the
//! persistence slice; see `infra/docker-compose.yml` for Postgres/MinIO.

use selo_relay::{AppState, S3Client, router};

#[tokio::main]
async fn main() {
    let filter = std::env::var("SELO_LOG")
        .ok()
        .and_then(|v| tracing_subscriber::EnvFilter::try_new(v).ok())
        .unwrap_or_else(|| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();
    let domain = std::env::var("SELO_DOMAIN").unwrap_or_else(|_| "relay.example".to_owned());
    let bind = std::env::var("SELO_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let mut state = match std::env::var("SELO_DATABASE_URL") {
        Ok(url) => {
            eprintln!("selod using Postgres persistence");
            AppState::with_database_url(domain.clone(), &url)
                .await
                .expect("connect to Postgres and migrate")
        }
        Err(_) => {
            eprintln!("selod using in-memory state (SELO_DATABASE_URL unset)");
            AppState::new(domain.clone())
        }
    };
    if let Ok(endpoint) = std::env::var("SELO_S3_ENDPOINT") {
        let bucket = std::env::var("SELO_S3_BUCKET").unwrap_or_else(|_| "selo-blobs".to_owned());
        let access_key =
            std::env::var("SELO_S3_ACCESS_KEY").unwrap_or_else(|_| "minioadmin".to_owned());
        let secret_key =
            std::env::var("SELO_S3_SECRET_KEY").unwrap_or_else(|_| "minioadmin".to_owned());
        let region = std::env::var("SELO_S3_REGION").unwrap_or_else(|_| "us-east-1".to_owned());
        state
            .enable_s3(S3Client::new(
                endpoint, bucket, access_key, secret_key, region,
            ))
            .await
            .expect("connect to S3 and ensure bucket");
        eprintln!("selod using S3 blob storage");
    }
    if let Ok(ttl) = std::env::var("SELO_TTL_SECS")
        && let Ok(secs) = ttl.parse::<u64>()
    {
        state.set_ttl_secs(secs);
    }
    let janitor_state = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            if let Err(err) = selo_relay::run_janitor(&janitor_state).await {
                eprintln!("janitor error: {err}");
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .expect("bind relay listener");
    eprintln!("selod listening on {bind} for domain {domain}");
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .expect("relay server error");
}
