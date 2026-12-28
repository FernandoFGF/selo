//! `selo-relay` (`selod`): the SELO reference relay server (RFC-0004).
//!
//! Phase 3 skeleton slice: discovery, alias registration/publication,
//! grant/revocation registration and usage — with object signatures
//! verified via `selo-core`. State is in-memory for now; Postgres
//! persistence, RFC 9421 request authentication, message endpoints,
//! PoW admission, blobs and the janitor land in the following slices.
//! The relay never sees plaintext, never handles money (ADR-0003), and
//! never signs for users.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value as JsonValue, json};
use tokio::sync::RwLock;

use selo_core::base32::decode_alias_id;
use selo_core::{AliasPolicy, Grant, Revocation};

/// Stored per-alias relay state (in-memory skeleton).
pub struct StoredAlias {
    policy: AliasPolicy,
    doc: Vec<u8>,
    grants: HashMap<[u8; 32], Grant>,
    revocations: HashSet<[u8; 32]>,
}

/// Shared relay state.
#[derive(Clone)]
pub struct AppState {
    /// This relay's authoritative domain.
    pub domain: String,
    aliases: Arc<RwLock<HashMap<[u8; 16], StoredAlias>>>,
}

impl AppState {
    /// Creates empty state for one relay domain.
    pub fn new(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            aliases: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

fn error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"code": code, "message": code}))).into_response()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_path_alias(id: &str) -> Option<[u8; 16]> {
    decode_alias_id(id).ok()
}

/// Builds the HTTP router (RFC-0004 subset, Phase 3 skeleton).
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/.well-known/selo", get(discovery))
        .route("/v1/aliases", post(register_alias))
        .route(
            "/v1/aliases/{id}/policy",
            get(get_policy).post(publish_policy),
        )
        .route("/v1/aliases/{id}/grants", post(register_grant))
        .route("/v1/aliases/{id}/revocations", post(register_revocation))
        .route("/v1/aliases/{id}/usage", get(usage))
        .layer(DefaultBodyLimit::max(1_048_576))
        .with_state(state)
}

async fn healthz() -> Json<JsonValue> {
    Json(json!({"status": "ok"}))
}

async fn discovery(State(state): State<AppState>) -> Json<JsonValue> {
    Json(json!({
        "v": 1,
        "domain": state.domain,
        "api_base": format!("https://{}/v1", state.domain),
    }))
}

fn validate_policy_shape(
    state: &AppState,
    policy: &AliasPolicy,
) -> std::result::Result<(), Response> {
    if policy.domain != state.domain || policy.relay_url != format!("https://{}", state.domain) {
        return Err(error(StatusCode::BAD_REQUEST, "invalid_object"));
    }
    policy
        .verify()
        .map_err(|_| error(StatusCode::FORBIDDEN, "invalid_signature"))
}

async fn register_alias(State(state): State<AppState>, body: Bytes) -> Response {
    let policy = match AliasPolicy::from_bytes(&body) {
        Ok(p) => p,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_object"),
    };
    if let Err(resp) = validate_policy_shape(&state, &policy) {
        return resp;
    }
    if policy.policy_serial != 1 {
        return error(StatusCode::CONFLICT, "conflict");
    }
    let mut aliases = state.aliases.write().await;
    if aliases.contains_key(&policy.alias_id) {
        return error(StatusCode::CONFLICT, "conflict");
    }
    let alias_id = policy.alias_id;
    aliases.insert(
        alias_id,
        StoredAlias {
            policy,
            doc: body.to_vec(),
            grants: HashMap::new(),
            revocations: HashSet::new(),
        },
    );
    (
        StatusCode::CREATED,
        Json(json!({"alias_id": selo_core::base32::encode_alias_id(&alias_id)})),
    )
        .into_response()
}

async fn get_policy(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let aliases = state.aliases.read().await;
    match aliases.get(&alias_id) {
        Some(stored) => (
            [(axum::http::header::CONTENT_TYPE, "application/cbor")],
            stored.doc.clone(),
        )
            .into_response(),
        None => error(StatusCode::NOT_FOUND, "alias_not_found"),
    }
}

async fn publish_policy(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let policy = match AliasPolicy::from_bytes(&body) {
        Ok(p) => p,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_object"),
    };
    if let Err(resp) = validate_policy_shape(&state, &policy) {
        return resp;
    }
    if policy.alias_id != alias_id {
        return error(StatusCode::BAD_REQUEST, "invalid_object");
    }
    let mut aliases = state.aliases.write().await;
    let Some(stored) = aliases.get_mut(&alias_id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if policy.sign_pub != stored.policy.sign_pub {
        return error(StatusCode::FORBIDDEN, "invalid_signature");
    }
    if policy.policy_serial <= stored.policy.policy_serial {
        return error(StatusCode::CONFLICT, "conflict");
    }
    let serial = policy.policy_serial;
    stored.policy = policy;
    stored.doc = body.to_vec();
    (StatusCode::OK, Json(json!({"policy_serial": serial}))).into_response()
}

async fn register_grant(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let grant = match Grant::from_bytes(&body) {
        Ok(g) => g,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_object"),
    };
    if grant.verify().is_err() {
        return error(StatusCode::FORBIDDEN, "grant_invalid");
    }
    let mut aliases = state.aliases.write().await;
    let Some(stored) = aliases.get_mut(&alias_id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if grant.alias_id != alias_id || grant.issuer_pub != stored.policy.sign_pub {
        return error(StatusCode::FORBIDDEN, "grant_invalid");
    }
    if !stored.policy.accepted_categories.contains(&grant.category) {
        return error(StatusCode::FORBIDDEN, "category_not_allowed");
    }
    if let Some(existing) = stored.grants.get(&grant.grant_id) {
        if *existing == grant {
            return (
                StatusCode::OK,
                Json(json!({"grant_id": hex(&grant.grant_id)})),
            )
                .into_response();
        }
        return error(StatusCode::CONFLICT, "conflict");
    }
    let grant_id = grant.grant_id;
    stored.grants.insert(grant_id, grant);
    (
        StatusCode::CREATED,
        Json(json!({"grant_id": hex(&grant_id)})),
    )
        .into_response()
}

async fn register_revocation(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let revocation = match Revocation::from_bytes(&body) {
        Ok(r) => r,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_object"),
    };
    let mut aliases = state.aliases.write().await;
    let Some(stored) = aliases.get_mut(&alias_id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if revocation.alias_id != alias_id || revocation.verify(&stored.policy.sign_pub).is_err() {
        return error(StatusCode::FORBIDDEN, "grant_invalid");
    }
    let existed = !stored.revocations.insert(revocation.grant_id);
    let status = if existed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (status, Json(json!({"grant_id": hex(&revocation.grant_id)}))).into_response()
}

async fn usage(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let aliases = state.aliases.read().await;
    let Some(stored) = aliases.get(&alias_id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let mut ids: Vec<[u8; 32]> = stored.grants.keys().copied().collect();
    ids.sort();
    let grants: Vec<JsonValue> = ids
        .iter()
        .filter_map(|gid| stored.grants.get(gid))
        .map(|g| {
            json!({
                "grant_id": hex(&g.grant_id),
                "category": g.category.as_str(),
                "revoked": stored.revocations.contains(&g.grant_id),
                "not_after": g.not_after,
                "max_messages": g.constraints.max_messages,
                "count": 0,
                "remaining_in_period": g.constraints.max_messages,
            })
        })
        .collect();
    Json(json!({
        "alias_id": selo_core::base32::encode_alias_id(&alias_id),
        "policy_serial": stored.policy.policy_serial,
        "grants": grants,
    }))
    .into_response()
}
