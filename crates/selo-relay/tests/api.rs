//! HTTP API integration tests (RFC-0004 subset) via axum oneshot — no
//! sockets, no database yet (in-memory skeleton state).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use selo_core::{
    AliasPolicy, Category, Grant, GrantConstraints, Grantee, PolicyDevice, PolicyLimits,
    PolicyState, Revocation, derive_alias,
};
use selo_relay::{AppState, router};
use tower::util::ServiceExt;

fn fixture() -> ([u8; 16], selo_core::DerivedAlias, ed25519_dalek::SigningKey) {
    let root_seed = [3u8; 64];
    let alias_id = [7u8; 16];
    let derived = derive_alias(&root_seed, &alias_id);
    let key = selo_core::alias_signing_key(&derived);
    (alias_id, derived, key)
}

fn signed_policy(
    alias_id: [u8; 16],
    derived: &selo_core::DerivedAlias,
    key: &ed25519_dalek::SigningKey,
    serial: u64,
) -> AliasPolicy {
    AliasPolicy::signed(
        key,
        alias_id,
        "relay.example".to_owned(),
        "https://relay.example".to_owned(),
        serial,
        PolicyState::Active,
        vec![PolicyDevice {
            device_id: [1u8; 16],
            sign_pub: derived.sign_pub,
            enc_pub: derived.agree_pub,
        }],
        vec![Category::Documents],
        selo_core::Admission::GrantsOnly,
        PolicyLimits {
            max_message_bytes: 1_048_576,
            max_attachment_bytes: 10_485_760,
            contact_request_max_bytes: 16_384,
        },
        1_767_225_600,
    )
    .unwrap()
}

async fn request(
    app: axum::Router,
    method: &str,
    uri: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/cbor")
        .body(Body::from(body))
        .unwrap();
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 10_000_000)
        .await
        .unwrap();
    (status, bytes.to_vec())
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_health_and_alias_lifecycle() {
    let (alias_id, derived, key) = fixture();
    let app = router(AppState::new("relay.example"));
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);

    let (status, body) = request(app.clone(), "GET", "/healthz", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("\"ok\""));

    let (status, body) = request(app.clone(), "GET", "/.well-known/selo", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let discovery: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(discovery["domain"], "relay.example");
    assert_eq!(discovery["api_base"], "https://relay.example/v1");

    let (status, _) = request(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/policy"),
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let policy1 = signed_policy(alias_id, &derived, &key, 1);
    let bytes1 = policy1.to_bytes().unwrap();
    let (status, _) = request(app.clone(), "POST", "/v1/aliases", bytes1.clone()).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = request(app.clone(), "POST", "/v1/aliases", bytes1.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, body) = request(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/policy"),
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, bytes1);

    let policy2 = signed_policy(alias_id, &derived, &key, 2);
    let (status, _) = request(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/policy"),
        policy2.to_bytes().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Replaying serial 2 conflicts.
    let (status, _) = request(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/policy"),
        policy2.to_bytes().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test(flavor = "multi_thread")]
async fn grant_registration_revocation_and_usage() {
    let (alias_id, derived, key) = fixture();
    let app = router(AppState::new("relay.example"));
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);

    let (status, _) = request(
        app.clone(),
        "POST",
        "/v1/aliases",
        signed_policy(alias_id, &derived, &key, 1)
            .to_bytes()
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let grant = Grant::signed(
        alias_id,
        "relay.example".to_owned(),
        Grantee::Key { pubkey: [9u8; 32] },
        Category::Documents,
        GrantConstraints {
            max_messages: 10,
            period_days: 30,
            rate_per_day: 2,
            max_message_bytes: None,
            delegation: None,
        },
        1_767_225_600,
        1_798_761_600,
        "https://relay.example".to_owned(),
        Some("Purchases".to_owned()),
        &key,
    )
    .unwrap();
    let grant_bytes = grant.to_bytes().unwrap();

    let (status, _) = request(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant_bytes.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Idempotent re-registration of the identical grant.
    let (status, _) = request(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant_bytes,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let revocation =
        Revocation::signed(&key, alias_id, grant.grant_id, 1_767_312_000, None).unwrap();
    let (status, _) = request(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/revocations"),
        revocation.to_bytes().unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = request(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/usage"),
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let usage: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(usage["grants"][0]["revoked"], true);
    assert_eq!(usage["grants"][0]["max_messages"], 10);
}
