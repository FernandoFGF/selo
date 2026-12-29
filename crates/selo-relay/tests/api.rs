//! HTTP API integration tests (RFC-0004 subset) via axum oneshot — no
//! sockets, no database yet (in-memory skeleton state).

use axum::body::Body;
use axum::http::{Request, StatusCode};
use selo_core::{
    AliasPolicy, Category, Grant, GrantConstraints, Grantee, PolicyDevice, PolicyLimits,
    PolicyState, Revocation, derive_alias,
};
use selo_relay::{AppState, S3Client, router};
use std::sync::atomic::{AtomicU64, Ordering};
use tower::util::ServiceExt;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// These tests sign `@target-uri: https://relay.example...`, i.e. they
/// simulate a public relay behind TLS; pin the reconstructed scheme.
fn test_state() -> AppState {
    let mut state = AppState::new("relay.example");
    state.scheme = "https".to_owned();
    state
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Builds RFC 9421 headers for a test request signed by `key`.
fn sign_headers(
    method: &str,
    uri: &str,
    body: &[u8],
    key: &ed25519_dalek::SigningKey,
) -> Vec<(String, String)> {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    use sha2::{Digest as _, Sha256};

    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (uri, None),
    };
    let target_uri = format!("https://relay.example{path}");
    let query_owned = query.map(|q| format!("?{q}"));
    let content_digest = if body.is_empty() {
        None
    } else {
        Some(format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body))
        ))
    };
    let created = now_unix();
    let nonce_seq = NONCE_COUNTER.fetch_add(1, Ordering::SeqCst);
    let nonce = format!("nonce-{nonce_seq}");
    let keyid = selo_core::base32::encode(&key.verifying_key().to_bytes());
    let input = selo_core::SignatureBaseInput {
        method,
        target_uri: &target_uri,
        query: query_owned.as_deref(),
        date: "Tue, 29 Dec 2026 00:00:00 GMT",
        content_digest: content_digest.as_deref(),
        created,
        expires: created + 300,
        nonce: &nonce,
        keyid: &keyid,
    };
    let base = selo_core::signature_base(&input);
    let params = base.rsplit_once(": ").unwrap().1.to_owned();
    let signature = key.sign(base.as_bytes()).to_bytes();
    let mut headers = vec![
        ("host".to_owned(), "relay.example".to_owned()),
        ("signature-input".to_owned(), format!("sig1={params}")),
        (
            "signature".to_owned(),
            format!(
                "sig1=:{}:",
                base64::engine::general_purpose::STANDARD.encode(signature)
            ),
        ),
        (
            "date".to_owned(),
            "Tue, 29 Dec 2026 00:00:00 GMT".to_owned(),
        ),
    ];
    if let Some(digest) = &content_digest {
        headers.push(("content-digest".to_owned(), digest.clone()));
    }
    headers
}

async fn request_signed(
    app: axum::Router,
    method: &str,
    uri: &str,
    body: Vec<u8>,
    key: &ed25519_dalek::SigningKey,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in sign_headers(method, uri, &body, key) {
        builder = builder.header(name, value);
    }
    if !body.is_empty() {
        builder = builder.header("content-type", "application/cbor");
    }
    let req = builder.body(Body::from(body)).unwrap();
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 10_000_000)
        .await
        .unwrap();
    (status, bytes.to_vec())
}

fn submission_bytes(envelope: &selo_core::Envelope, pow: Option<u64>) -> Vec<u8> {
    let mut entries = vec![(
        selo_core::Value::Text("envelope".into()),
        selo_core::Value::Bytes(envelope.to_bytes().unwrap()),
    )];
    if let Some(nonce) = pow {
        entries.push((
            selo_core::Value::Text("pow_solution".into()),
            selo_core::Value::Unsigned(nonce),
        ));
    }
    selo_core::encode(&selo_core::Value::Map(entries)).unwrap()
}

fn seal_test_envelope(
    header: &mut selo_core::ClearHeader,
    payload: &selo_core::Payload,
    device_id: [u8; 16],
    enc_pub: [u8; 32],
) -> selo_core::Envelope {
    selo_core::seal_envelope(
        header,
        payload,
        &[(device_id, enc_pub)],
        [7u8; 32],
        [8u8; 24],
    )
    .unwrap()
}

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
    signed_policy_admission(
        alias_id,
        derived,
        key,
        serial,
        selo_core::Admission::GrantsOnly,
    )
}

fn signed_policy_admission(
    alias_id: [u8; 16],
    derived: &selo_core::DerivedAlias,
    key: &ed25519_dalek::SigningKey,
    serial: u64,
    admission: selo_core::Admission,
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
        admission,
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
    let app = router(test_state());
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
    let (status, _) =
        request_signed(app.clone(), "POST", "/v1/aliases", bytes1.clone(), &key).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) =
        request_signed(app.clone(), "POST", "/v1/aliases", bytes1.clone(), &key).await;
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
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/policy"),
        policy2.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Replaying serial 2 conflicts.
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/policy"),
        policy2.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test(flavor = "multi_thread")]
async fn grant_registration_revocation_and_usage() {
    let (alias_id, derived, key) = fixture();
    let app = router(test_state());
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        signed_policy(alias_id, &derived, &key, 1)
            .to_bytes()
            .unwrap(),
        &key,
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

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant_bytes.clone(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Idempotent re-registration of the identical grant.
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant_bytes,
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let revocation =
        Revocation::signed(&key, alias_id, grant.grant_id, 1_767_312_000, None).unwrap();
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/revocations"),
        revocation.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = request_signed(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/usage"),
        vec![],
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let usage: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(usage["grants"][0]["revoked"], true);
    assert_eq!(usage["grants"][0]["max_messages"], 10);
}

#[tokio::test(flavor = "multi_thread")]
async fn message_flow_grant_quota_idempotency_inbox_events() {
    let (alias_id, derived, key) = fixture();
    let app = router(test_state());
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        signed_policy(alias_id, &derived, &key, 1)
            .to_bytes()
            .unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let sender_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let sender_pub = sender_key.verifying_key().to_bytes();
    let grant = Grant::signed(
        alias_id,
        "relay.example".to_owned(),
        Grantee::Key { pubkey: sender_pub },
        Category::Documents,
        GrantConstraints {
            max_messages: 1,
            period_days: 30,
            rate_per_day: 10,
            max_message_bytes: None,
            delegation: None,
        },
        1_767_225_600,
        1_798_761_600,
        "https://relay.example".to_owned(),
        None,
        &key,
    )
    .unwrap();
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let build_submission = |message_id: [u8; 16]| {
        let mut header = selo_core::ClearHeader {
            message_id,
            alias_id,
            domain: "relay.example".to_owned(),
            created_at: now_unix(),
            expires_at: None,
            kind: selo_core::MessageKind::Message,
            content_size: 0,
            grant_id: Some(grant.grant_id),
            provenance: None,
            admission: None,
            blobs: vec![],
        };
        let payload = selo_core::Payload {
            sender: selo_core::Sender::Key {
                pubkey: sender_pub,
                display: None,
            },
            subject: "Invoice".to_owned(),
            text: "hello".to_owned(),
            html_sanitized: None,
            attachments: vec![],
            thread_id: None,
            reply_to: None,
            created_at: now_unix(),
            legacy: None,
        };
        let mut envelope = seal_test_envelope(&mut header, &payload, [1u8; 16], derived.agree_pub);
        envelope.sender_signature =
            Some(selo_core::sign_sender(&header, &envelope.ciphertext, &sender_key).unwrap());
        submission_bytes(&envelope, None)
    };

    let submission = build_submission([42u8; 16]);
    let (status, body) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        submission.clone(),
        &sender_key,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    let accepted: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(accepted["space"], "documents");

    // Idempotent retry: same envelope, fresh request signature.
    let (status, _) =
        request_signed(app.clone(), "POST", "/v1/messages", submission, &sender_key).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // Second distinct message exceeds max_messages = 1.
    let (status, body) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        build_submission([43u8; 16]),
        &sender_key,
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(String::from_utf8_lossy(&body).contains("quota_exceeded"));

    // Unsigned submission is rejected before anything else.
    let (status, _) = request(
        app.clone(),
        "POST",
        "/v1/messages",
        build_submission([44u8; 16]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Inbox returns the one stored envelope; events reports it.
    let (status, body) = request_signed(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/inbox?since=0&limit=10"),
        vec![],
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let decoded = selo_core::decode_strict(&body).unwrap();
    let selo_core::Value::Map(entries) = decoded else {
        panic!("inbox response is not a map");
    };
    let messages = entries
        .iter()
        .find(|(k, _)| matches!(k, selo_core::Value::Text(k) if k == "messages"))
        .map(|(_, v)| v.clone())
        .unwrap();
    let selo_core::Value::Array(items) = messages else {
        panic!("messages is not an array");
    };
    assert_eq!(items.len(), 1);

    let (status, body) = request_signed(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/events?since=0&timeout=0"),
        vec![],
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(events["events"].as_array().unwrap().len(), 1);
    assert_eq!(events["next_since"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn contact_request_pow_flow() {
    let root_seed = [3u8; 64];
    let alias_id = [8u8; 16];
    let derived = derive_alias(&root_seed, &alias_id);
    let key = selo_core::alias_signing_key(&derived);
    let app = router(test_state());
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);

    let policy = signed_policy_admission(
        alias_id,
        &derived,
        &key,
        1,
        selo_core::Admission::ContactRequests { pow_difficulty: 8 },
    );
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        policy.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = request(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/admission/challenge"),
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let challenge_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let challenge_id: [u8; 32] =
        selo_core::base32::decode(challenge_json["challenge_id"].as_str().unwrap()).unwrap();
    let solution = selo_core::find_pow_solution(&challenge_id, &alias_id, 8, 1_000_000).unwrap();

    let build = |message_id: [u8; 16]| {
        let mut header = selo_core::ClearHeader {
            message_id,
            alias_id,
            domain: "relay.example".to_owned(),
            created_at: now_unix(),
            expires_at: None,
            kind: selo_core::MessageKind::ContactRequest,
            content_size: 0,
            grant_id: None,
            provenance: None,
            admission: Some(selo_core::AdmissionRef { challenge_id }),
            blobs: vec![],
        };
        let payload = selo_core::Payload {
            sender: selo_core::Sender::Declared {
                address: "someone@example.com".to_owned(),
                display: None,
            },
            subject: "Hello".to_owned(),
            text: "hi".to_owned(),
            html_sanitized: None,
            attachments: vec![],
            thread_id: None,
            reply_to: None,
            created_at: now_unix(),
            legacy: None,
        };
        let envelope = seal_test_envelope(&mut header, &payload, [2u8; 16], derived.agree_pub);
        submission_bytes(&envelope, Some(solution))
    };

    let submission = build([51u8; 16]);
    let (status, body) = request(app.clone(), "POST", "/v1/messages", submission.clone()).await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "body: {}",
        String::from_utf8_lossy(&body)
    );
    let accepted: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(accepted["space"], "Quarantine");

    // Idempotent retry succeeds even though the challenge is now used.
    let (status, _) = request(app.clone(), "POST", "/v1/messages", submission).await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // Reusing the consumed challenge for a new message fails.
    let (status, body) = request(app.clone(), "POST", "/v1/messages", build([52u8; 16])).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("pow_invalid"));
}

#[tokio::test(flavor = "multi_thread")]
async fn blob_upload_download_and_auth() {
    let app = router(test_state());
    let uploader = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let (blob_id, ciphertext) = selo_core::encrypt_blob(b"blobby", &[4u8; 32], &[5u8; 24]).unwrap();
    let blob_text = selo_core::base32::encode(&blob_id);

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/blobs/{blob_text}"),
        ciphertext.clone(),
        &uploader,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = request_signed(
        app.clone(),
        "GET",
        &format!("/v1/blobs/{blob_text}"),
        vec![],
        &uploader,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, ciphertext);

    let (status, _) = request(
        app.clone(),
        "GET",
        &format!("/v1/blobs/{blob_text}"),
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn postgres_persistence_roundtrip() {
    let Ok(url) = std::env::var("SELO_TEST_DATABASE_URL") else {
        eprintln!("skipping postgres test: SELO_TEST_DATABASE_URL unset");
        return;
    };
    let (alias_id, derived, key) = fixture();
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);
    let pool = sqlx::PgPool::connect(&url).await.expect("connect test db");
    selo_relay::run_migrations(&pool).await.expect("migrate");
    sqlx::query("DELETE FROM aliases WHERE alias_id = $1")
        .bind(alias_id.as_slice())
        .execute(&pool)
        .await
        .unwrap();

    let policy_doc = signed_policy(alias_id, &derived, &key, 1)
        .to_bytes()
        .unwrap();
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
        None,
        &key,
    )
    .unwrap();

    {
        let mut pool_state = selo_relay::AppState::with_pool("relay.example", pool.clone())
            .await
            .unwrap();
        pool_state.scheme = "https".to_owned();
        let app = router(pool_state);
        let (status, _) =
            request_signed(app.clone(), "POST", "/v1/aliases", policy_doc.clone(), &key).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, _) = request_signed(
            app.clone(),
            "POST",
            &format!("/v1/aliases/{alias_text}/grants"),
            grant.to_bytes().unwrap(),
            &key,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }

    // Fresh state hydrated from Postgres sees alias, policy and grant.
    let mut pool_state = selo_relay::AppState::with_pool("relay.example", pool.clone())
        .await
        .unwrap();
    pool_state.scheme = "https".to_owned();
    let app = router(pool_state);
    let (status, body) = request(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/policy"),
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, policy_doc);
    let (status, body) = request_signed(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/usage"),
        vec![],
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let usage: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(usage["grants"].as_array().unwrap().len(), 1);

    sqlx::query("DELETE FROM aliases WHERE alias_id = $1")
        .bind(alias_id.as_slice())
        .execute(&pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn janitor_deletes_expired_message() {
    let (alias_id, derived, key) = fixture();
    let state = test_state();
    let app = router(state.clone());
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        signed_policy(alias_id, &derived, &key, 1)
            .to_bytes()
            .unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let sender_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let sender_pub = sender_key.verifying_key().to_bytes();
    let grant = Grant::signed(
        alias_id,
        "relay.example".to_owned(),
        Grantee::Key { pubkey: sender_pub },
        Category::Documents,
        GrantConstraints {
            max_messages: 10,
            period_days: 30,
            rate_per_day: 10,
            max_message_bytes: None,
            delegation: None,
        },
        1_767_225_600,
        1_798_761_600,
        "https://relay.example".to_owned(),
        None,
        &key,
    )
    .unwrap();
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut header = selo_core::ClearHeader {
        message_id: [61u8; 16],
        alias_id,
        domain: "relay.example".to_owned(),
        created_at: now_unix(),
        expires_at: Some(now_unix() - 10),
        kind: selo_core::MessageKind::Message,
        content_size: 0,
        grant_id: Some(grant.grant_id),
        provenance: None,
        admission: None,
        blobs: vec![],
    };
    let payload = selo_core::Payload {
        sender: selo_core::Sender::Key {
            pubkey: sender_pub,
            display: None,
        },
        subject: "Expiring".to_owned(),
        text: "gone soon".to_owned(),
        html_sanitized: None,
        attachments: vec![],
        thread_id: None,
        reply_to: None,
        created_at: now_unix(),
        legacy: None,
    };
    let mut envelope = seal_test_envelope(&mut header, &payload, [1u8; 16], derived.agree_pub);
    envelope.sender_signature =
        Some(selo_core::sign_sender(&header, &envelope.ciphertext, &sender_key).unwrap());
    let (status, body) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        submission_bytes(&envelope, None),
        &sender_key,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "body: {}",
        String::from_utf8_lossy(&body)
    );

    selo_relay::run_janitor(&state).await.unwrap();

    let (status, body) = request_signed(
        app.clone(),
        "GET",
        &format!("/v1/aliases/{alias_text}/events?since=0&timeout=0"),
        vec![],
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(events["events"].as_array().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn s3_blob_roundtrip_when_configured() {
    let Ok(endpoint) = std::env::var("SELO_TEST_S3_ENDPOINT") else {
        eprintln!("skipping S3 test: SELO_TEST_S3_ENDPOINT unset");
        return;
    };
    let client = S3Client::new(
        endpoint,
        "selo-test-blobs",
        "minioadmin",
        "minioadmin",
        "us-east-1",
    );
    let mut state = test_state();
    state.enable_s3(client.clone()).await.unwrap();
    let app = router(state);

    let uploader = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
    let (blob_id, ciphertext) =
        selo_core::encrypt_blob(b"s3 blob", &[4u8; 32], &[5u8; 24]).unwrap();
    let blob_text = selo_core::base32::encode(&blob_id);

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/blobs/{blob_text}"),
        ciphertext.clone(),
        &uploader,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // The object really is in S3, and the relay serves it back.
    assert_eq!(client.get_object(&blob_text).await.unwrap(), ciphertext);
    let (status, body) = request_signed(
        app.clone(),
        "GET",
        &format!("/v1/blobs/{blob_text}"),
        vec![],
        &uploader,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, ciphertext);

    client.delete_object(&blob_text).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn domain_grantee_requires_dns_attestation() {
    let (alias_id, derived, key) = fixture();
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);
    let sender_key = ed25519_dalek::SigningKey::from_bytes(&[12u8; 32]);
    let sender_pub = sender_key.verifying_key().to_bytes();

    let mut state = test_state();
    state.set_test_txt_records(std::collections::HashMap::from([(
        "shop.example".to_owned(),
        vec![format!(
            "v=selo; key={}; relay=https://relay.example",
            selo_core::base32::encode(&sender_pub)
        )],
    )]));
    let app = router(state.clone());

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        signed_policy(alias_id, &derived, &key, 1)
            .to_bytes()
            .unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let grant = Grant::signed(
        alias_id,
        "relay.example".to_owned(),
        Grantee::Domain {
            domain: "shop.example".to_owned(),
            key: sender_pub,
        },
        Category::Documents,
        GrantConstraints {
            max_messages: 10,
            period_days: 30,
            rate_per_day: 10,
            max_message_bytes: None,
            delegation: None,
        },
        1_767_225_600,
        1_798_761_600,
        "https://relay.example".to_owned(),
        None,
        &key,
    )
    .unwrap();
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let build = |message_id: [u8; 16]| {
        let mut header = selo_core::ClearHeader {
            message_id,
            alias_id,
            domain: "relay.example".to_owned(),
            created_at: now_unix(),
            expires_at: None,
            kind: selo_core::MessageKind::Message,
            content_size: 0,
            grant_id: Some(grant.grant_id),
            provenance: None,
            admission: None,
            blobs: vec![],
        };
        let payload = selo_core::Payload {
            sender: selo_core::Sender::Domain {
                domain: "shop.example".to_owned(),
                key: sender_pub,
                display: None,
            },
            subject: "Domain hello".to_owned(),
            text: "hi".to_owned(),
            html_sanitized: None,
            attachments: vec![],
            thread_id: None,
            reply_to: None,
            created_at: now_unix(),
            legacy: None,
        };
        let mut envelope = seal_test_envelope(&mut header, &payload, [1u8; 16], derived.agree_pub);
        envelope.sender_signature =
            Some(selo_core::sign_sender(&header, &envelope.ciphertext, &sender_key).unwrap());
        submission_bytes(&envelope, None)
    };

    // With the TXT record injected, attestation passes.
    let (status, body) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        build([71u8; 16]),
        &sender_key,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "body: {}",
        String::from_utf8_lossy(&body)
    );

    // Without it (fresh router state, same store), attestation fails.
    let mut state_no_records = state.clone();
    state_no_records.set_test_txt_records(std::collections::HashMap::new());
    let app2 = router(state_no_records);
    let (status, body) =
        request_signed(app2, "POST", "/v1/messages", build([72u8; 16]), &sender_key).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("grant_invalid"));
}

#[tokio::test(flavor = "multi_thread")]
async fn events_sse_streams_existing_message() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (alias_id, derived, key) = fixture();
    let state = test_state();
    let app = router(state.clone());
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        signed_policy(alias_id, &derived, &key, 1)
            .to_bytes()
            .unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let sender_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let sender_pub = sender_key.verifying_key().to_bytes();
    let grant = Grant::signed(
        alias_id,
        "relay.example".to_owned(),
        Grantee::Key { pubkey: sender_pub },
        Category::Documents,
        GrantConstraints {
            max_messages: 10,
            period_days: 30,
            rate_per_day: 10,
            max_message_bytes: None,
            delegation: None,
        },
        1_767_225_600,
        1_798_761_600,
        "https://relay.example".to_owned(),
        None,
        &key,
    )
    .unwrap();
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let mut header = selo_core::ClearHeader {
        message_id: [81u8; 16],
        alias_id,
        domain: "relay.example".to_owned(),
        created_at: now_unix(),
        expires_at: None,
        kind: selo_core::MessageKind::Message,
        content_size: 0,
        grant_id: Some(grant.grant_id),
        provenance: None,
        admission: None,
        blobs: vec![],
    };
    let payload = selo_core::Payload {
        sender: selo_core::Sender::Key {
            pubkey: sender_pub,
            display: None,
        },
        subject: "SSE hello".to_owned(),
        text: "hi".to_owned(),
        html_sanitized: None,
        attachments: vec![],
        thread_id: None,
        reply_to: None,
        created_at: now_unix(),
        legacy: None,
    };
    let mut envelope = seal_test_envelope(&mut header, &payload, [1u8; 16], derived.agree_pub);
    envelope.sender_signature =
        Some(selo_core::sign_sender(&header, &envelope.ciphertext, &sender_key).unwrap());
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        submission_bytes(&envelope, None),
        &sender_key,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // Serve the same router on a real socket and read the SSE stream raw.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let uri = format!("/v1/aliases/{alias_text}/events?since=0&stream=1");
    let headers = sign_headers("GET", &uri, &[], &key);
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut request_text = format!("GET {uri} HTTP/1.1\r\n");
    for (name, value) in &headers {
        request_text.push_str(&format!("{name}: {value}\r\n"));
    }
    request_text.push_str("\r\n");
    stream.write_all(request_text.as_bytes()).await.unwrap();

    let mut received = String::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while !received.contains("\"seq\":1") && tokio::time::Instant::now() < deadline {
        let mut buf = [0u8; 1024];
        match tokio::time::timeout(std::time::Duration::from_millis(500), stream.read(&mut buf))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => received.push_str(&String::from_utf8_lossy(&buf[..n])),
            _ => {}
        }
    }
    server.abort();
    assert!(
        received.contains("event: message"),
        "stream was: {received}"
    );
    assert!(received.contains("\"seq\":1"), "stream was: {received}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_on_challenges_and_metrics_endpoint() {
    let (alias_id, derived, key) = fixture();
    let app = router(test_state());
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);

    let policy = signed_policy_admission(
        alias_id,
        &derived,
        &key,
        1,
        selo_core::Admission::ContactRequests { pow_difficulty: 8 },
    );
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        policy.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // 10 challenges per minute per IP are allowed, the 11th is limited.
    for i in 0..10 {
        let (status, _) = request(
            app.clone(),
            "POST",
            &format!("/v1/aliases/{alias_text}/admission/challenge"),
            vec![],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "challenge {i}");
    }
    let (status, body) = request(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/admission/challenge"),
        vec![],
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(String::from_utf8_lossy(&body).contains("rate_limited"));

    let (status, body) = request(app.clone(), "GET", "/metrics", vec![]).await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.contains("selo_http_responses_total{code=\"429\"} 1"),
        "metrics: {text}"
    );
    assert!(
        text.contains("selo_messages_accepted_total 0"),
        "metrics: {text}"
    );
}

fn signed_policy_full(
    alias_id: [u8; 16],
    derived: &selo_core::DerivedAlias,
    key: &ed25519_dalek::SigningKey,
    serial: u64,
    categories: Vec<Category>,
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
        categories,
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

fn seal_submission(
    alias_id: [u8; 16],
    derived: &selo_core::DerivedAlias,
    grant_id: [u8; 32],
    sender_key: &ed25519_dalek::SigningKey,
    message_id: [u8; 16],
) -> Vec<u8> {
    let mut header = selo_core::ClearHeader {
        message_id,
        alias_id,
        domain: "relay.example".to_owned(),
        created_at: now_unix(),
        expires_at: None,
        kind: selo_core::MessageKind::Message,
        content_size: 0,
        grant_id: Some(grant_id),
        provenance: None,
        admission: None,
        blobs: vec![],
    };
    let payload = selo_core::Payload {
        sender: selo_core::Sender::Key {
            pubkey: sender_key.verifying_key().to_bytes(),
            display: None,
        },
        subject: "scenario".to_owned(),
        text: "hi".to_owned(),
        html_sanitized: None,
        attachments: vec![],
        thread_id: None,
        reply_to: None,
        created_at: now_unix(),
        legacy: None,
    };
    let mut envelope = seal_test_envelope(&mut header, &payload, [1u8; 16], derived.agree_pub);
    envelope.sender_signature =
        Some(selo_core::sign_sender(&header, &envelope.ciphertext, sender_key).unwrap());
    submission_bytes(&envelope, None)
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_and_revoked_grants_are_rejected_on_delivery() {
    let (alias_id, derived, key) = fixture();
    let app = router(test_state());
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);
    let sender_key = ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]);
    let sender_pub = sender_key.verifying_key().to_bytes();

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        signed_policy(alias_id, &derived, &key, 1)
            .to_bytes()
            .unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let make_grant = |not_before: u64, not_after: u64, max_messages: u64| {
        Grant::signed(
            alias_id,
            "relay.example".to_owned(),
            Grantee::Key { pubkey: sender_pub },
            Category::Documents,
            GrantConstraints {
                max_messages,
                period_days: 30,
                rate_per_day: 10,
                max_message_bytes: None,
                delegation: None,
            },
            not_before,
            not_after,
            "https://relay.example".to_owned(),
            None,
            &key,
        )
        .unwrap()
    };

    // Expired (not yet valid beyond the 300 s skew) grant.
    let now = now_unix();
    let expired = make_grant(now + 100_000, now + 200_000, 10);
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        expired.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        seal_submission(
            alias_id,
            &derived,
            expired.grant_id,
            &sender_key,
            [91u8; 16],
        ),
        &sender_key,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("grant_expired"));

    // Valid grant: first delivery works, then revocation blocks the next.
    let grant = make_grant(now - 1000, now + 100_000, 10);
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        seal_submission(alias_id, &derived, grant.grant_id, &sender_key, [92u8; 16]),
        &sender_key,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let revocation = Revocation::signed(&key, alias_id, grant.grant_id, now_unix(), None).unwrap();
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/revocations"),
        revocation.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, body) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        seal_submission(alias_id, &derived, grant.grant_id, &sender_key, [93u8; 16]),
        &sender_key,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("grant_revoked"));
}

#[tokio::test(flavor = "multi_thread")]
async fn category_removed_invalid_signature_replay_and_oversized() {
    let (alias_id, derived, key) = fixture();
    let app = router(test_state());
    let alias_text = selo_core::base32::encode_alias_id(&alias_id);
    let sender_key = ed25519_dalek::SigningKey::from_bytes(&[22u8; 32]);
    let sender_pub = sender_key.verifying_key().to_bytes();

    let (status, _) = request_signed(
        app.clone(),
        "POST",
        "/v1/aliases",
        signed_policy_full(
            alias_id,
            &derived,
            &key,
            1,
            vec![Category::Documents, Category::Personal],
        )
        .to_bytes()
        .unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let now = now_unix();
    let grant = Grant::signed(
        alias_id,
        "relay.example".to_owned(),
        Grantee::Key { pubkey: sender_pub },
        Category::Documents,
        GrantConstraints {
            max_messages: 10,
            period_days: 30,
            rate_per_day: 10,
            max_message_bytes: None,
            delegation: None,
        },
        now - 1000,
        now + 100_000,
        "https://relay.example".to_owned(),
        None,
        &key,
    )
    .unwrap();
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/grants"),
        grant.to_bytes().unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Owner removes Documents from the policy; the grant stops applying.
    let (status, _) = request_signed(
        app.clone(),
        "POST",
        &format!("/v1/aliases/{alias_text}/policy"),
        signed_policy_full(alias_id, &derived, &key, 2, vec![Category::Personal])
            .to_bytes()
            .unwrap(),
        &key,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let submission = seal_submission(alias_id, &derived, grant.grant_id, &sender_key, [95u8; 16]);
    let (status, body) = request_signed(
        app.clone(),
        "POST",
        "/v1/messages",
        submission.clone(),
        &sender_key,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(String::from_utf8_lossy(&body).contains("category_not_allowed"));

    // Tampered RFC 9421 signature -> 401.
    let mut headers = sign_headers("POST", "/v1/messages", &submission, &sender_key);
    for (name, value) in headers.iter_mut() {
        if name == "signature" {
            let pos = value.find(':').unwrap() + 1;
            let replacement = if value.as_bytes()[pos] == b'A' {
                'B'
            } else {
                'A'
            };
            value.replace_range(pos..pos + 1, &replacement.to_string());
        }
    }
    let mut builder = Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("content-type", "application/cbor");
    for (name, value) in &headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    let req = builder.body(Body::from(submission.clone())).unwrap();
    let response = app.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Replaying the identical signed grant registration reuses the nonce -> 401.
    let grant2 = Grant::signed(
        alias_id,
        "relay.example".to_owned(),
        Grantee::Key { pubkey: sender_pub },
        Category::Personal,
        GrantConstraints {
            max_messages: 5,
            period_days: 30,
            rate_per_day: 5,
            max_message_bytes: None,
            delegation: None,
        },
        now - 1000,
        now + 100_000,
        "https://relay.example".to_owned(),
        None,
        &key,
    )
    .unwrap();
    let grant2_bytes = grant2.to_bytes().unwrap();
    let grants_uri = format!("/v1/aliases/{alias_text}/grants");
    let replay_headers = sign_headers("POST", &grants_uri, &grant2_bytes, &key);
    for attempt in 0..2 {
        let mut builder = Request::builder()
            .method("POST")
            .uri(&grants_uri)
            .header("content-type", "application/cbor");
        for (name, value) in &replay_headers {
            builder = builder.header(name.as_str(), value.as_str());
        }
        let req = builder.body(Body::from(grant2_bytes.clone())).unwrap();
        let response = app.clone().oneshot(req).await.unwrap();
        if attempt == 0 {
            assert_eq!(response.status(), StatusCode::CREATED);
        } else {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    // Body over the 1 MiB limit is rejected before the handler.
    let (status, _) = request(app.clone(), "POST", "/v1/messages", vec![0u8; 1_100_000]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}
