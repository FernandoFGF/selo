//! `selod` binary entry point: binds the relay HTTP server.
//!
//! Configuration: TOML file at `SELO_CONFIG` (see `config.rs` and
//! `docs/SELF_HOSTING.md`), with per-field environment overrides
//! (`SELO_DOMAIN`, `SELO_BIND`, `SELO_DATABASE_URL`, `SELO_S3_*`,
//! `SELO_TTL_SECS`, `SELO_LOG`). Without a database URL the relay runs
//! in-memory (development/tests only).

use selo_relay::{AppState, S3Client, SelodConfig, router};

#[tokio::main]
async fn main() {
    let config = match SelodConfig::load() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("warning: failed to load config ({err}); using defaults");
            SelodConfig::default()
        }
    };
    let filter = config
        .log
        .as_deref()
        .and_then(|v| tracing_subscriber::EnvFilter::try_new(v).ok())
        .unwrap_or_else(|| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();

    let domain = config.domain_or_default();
    let bind = config.bind_or_default();

    let mut state = match &config.database_url {
        Some(url) => {
            eprintln!("selod using Postgres persistence");
            AppState::with_database_url(domain.clone(), url)
                .await
                .expect("connect to Postgres and migrate")
        }
        None => {
            eprintln!("selod using in-memory state (no database_url configured)");
            AppState::new(domain.clone())
        }
    };
    if let Some(ttl) = config.ttl_secs {
        state.set_ttl_secs(ttl);
    }
    if let Ok(scheme) = std::env::var("SELO_PUBLIC_SCHEME") {
        state.scheme = scheme;
    }
    if let Some(s3) = &config.s3
        && let Some(endpoint) = &s3.endpoint
    {
        state
            .enable_s3(S3Client::new(
                endpoint.clone(),
                s3.bucket.clone().unwrap_or_else(|| "selo-blobs".to_owned()),
                s3.access_key
                    .clone()
                    .unwrap_or_else(|| "minioadmin".to_owned()),
                s3.secret_key
                    .clone()
                    .unwrap_or_else(|| "minioadmin".to_owned()),
                s3.region.clone().unwrap_or_else(|| "us-east-1".to_owned()),
            ))
            .await
            .expect("connect to S3 and ensure bucket");
        eprintln!("selod using S3 blob storage");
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
