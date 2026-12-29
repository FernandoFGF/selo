//! `selo-relay` (`selod`): the SELO reference relay server (RFC-0004).
//!
//! Phase 3: RFC 9421 request authentication with roles, alias registry
//! and signed policies, grant/revocation registration, message delivery
//! with admission (grants / PoW contact requests), atomic quota counters,
//! idempotency, inbox/events, usage and encrypted blobs.
//!
//! Persistence: when built with `AppState::with_database_url` (or
//! `SELO_DATABASE_URL` in `selod`), state is mirrored to Postgres via
//! sqlx (migrations in `migrations/`) and hydrated at startup; blob
//! ciphertext currently lives in Postgres too (S3 object storage is a
//! later slice). Without a database the relay runs in-memory for tests.
//! Domain attestation DNS lookups for `domain`/`bridge` grantees are
//! deferred (grantee key matching is enforced here).
//! The relay never sees plaintext and never handles money (ADR-0003).

pub mod admission;
pub mod auth;
pub mod config;
pub mod s3;

pub use config::SelodConfig;

pub use s3::S3Client;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use rand::RngCore;
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use selo_core::base32::{decode, decode_alias_id, encode as base32_encode};
use selo_core::{AliasPolicy, ClearHeader, Envelope, Grant, Grantee, MessageKind, Revocation};

/// A stored PoW challenge (RFC-0004 §4.2).
struct Challenge {
    difficulty: u32,
    expires_at: u64,
    used: bool,
}

/// A stored envelope with its server-assigned sequence and space.
#[derive(Clone)]
struct StoredMessage {
    seq: u64,
    message_id: [u8; 16],
    envelope_bytes: Vec<u8>,
    sha256: [u8; 32],
    space: String,
    kind: String,
    grant_id: Option<[u8; 32]>,
    accepted_at: u64,
}

/// Stored per-alias relay state (in-memory skeleton).
pub struct StoredAlias {
    policy: AliasPolicy,
    doc: Vec<u8>,
    grants: HashMap<[u8; 32], Grant>,
    revocations: HashSet<[u8; 32]>,
    usage_periods: HashMap<([u8; 32], u64), u64>,
    grant_timestamps: HashMap<[u8; 32], Vec<u64>>,
    challenges: HashMap<[u8; 32], Challenge>,
    messages: Vec<StoredMessage>,
    message_index: HashMap<([u8; 16], [u8; 16]), usize>,
    device_progress: HashMap<[u8; 32], u64>,
}

/// A stored encrypted blob.
struct StoredBlob {
    ciphertext: Vec<u8>,
    uploader: [u8; 32],
    alias_id: Option<[u8; 16]>,
    expires_at: u64,
}

/// Sliding-window buckets: `(scope, key) -> request timestamps`.
type RateBuckets = Arc<Mutex<HashMap<(String, String), VecDeque<u64>>>>;

/// Request/message counters exported at `/metrics` (no content, no
/// per-alias labels — aggregates only, per ARCHITECTURE §6.2 `obs`).
#[derive(Default)]
pub struct MetricsState {
    responses: Mutex<HashMap<u16, u64>>,
    messages_accepted: AtomicU64,
    messages_rejected: AtomicU64,
}

impl MetricsState {
    fn record_response(&self, status: u16) {
        let mut responses = self.responses.lock().expect("metrics lock poisoned");
        *responses.entry(status).or_insert(0) += 1;
    }

    fn render(&self) -> String {
        let mut out = String::new();
        let responses = self.responses.lock().expect("metrics lock poisoned");
        let mut codes: Vec<u16> = responses.keys().copied().collect();
        codes.sort_unstable();
        for code in codes {
            out.push_str(&format!(
                "selo_http_responses_total{{code=\"{code}\"}} {}\n",
                responses[&code]
            ));
        }
        drop(responses);
        out.push_str(&format!(
            "selo_messages_accepted_total {}\n",
            self.messages_accepted.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "selo_messages_rejected_total {}\n",
            self.messages_rejected.load(Ordering::Relaxed)
        ));
        out
    }
}

/// Shared relay state.
#[derive(Clone)]
pub struct AppState {
    /// This relay's authoritative domain.
    pub domain: String,
    /// Public scheme used to reconstruct `@target-uri` for signature
    /// verification when no forwarded proto is present (default `http`:
    /// `selod` serves plain HTTP itself; behind a TLS terminator set
    /// `SELO_PUBLIC_SCHEME=https` or forward the proto).
    pub scheme: String,
    aliases: Arc<RwLock<HashMap<[u8; 16], StoredAlias>>>,
    blobs: Arc<RwLock<HashMap<[u8; 32], StoredBlob>>>,
    nonces: Arc<Mutex<HashMap<(String, String), u64>>>,
    pool: Option<sqlx::PgPool>,
    s3: Option<Arc<S3Client>>,
    ttl_secs: u64,
    test_txt_records: Option<HashMap<String, Vec<String>>>,
    metrics: Arc<MetricsState>,
    rate_buckets: RateBuckets,
}

impl AppState {
    /// Creates empty state for one relay domain.
    pub fn new(domain: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            scheme: "http".to_owned(),
            aliases: Arc::new(RwLock::new(HashMap::new())),
            blobs: Arc::new(RwLock::new(HashMap::new())),
            nonces: Arc::new(Mutex::new(HashMap::new())),
            pool: None,
            s3: None,
            ttl_secs: 30 * 86_400,
            test_txt_records: None,
            metrics: Arc::new(MetricsState::default()),
            rate_buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Injects canned `_selo.<domain>` TXT records (tests/demo only;
    /// production resolution goes through DNS in `resolve_attestation_txt`).
    pub fn set_test_txt_records(&mut self, records: HashMap<String, Vec<String>>) {
        self.test_txt_records = Some(records);
    }

    /// Enables S3 blob storage (ensures the bucket exists first).
    pub async fn enable_s3(
        &mut self,
        client: S3Client,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        client.ensure_bucket().await?;
        self.s3 = Some(Arc::new(client));
        Ok(())
    }

    /// Sets the message/blob retention TTL used by the janitor.
    pub fn set_ttl_secs(&mut self, ttl_secs: u64) {
        self.ttl_secs = ttl_secs;
    }

    /// Creates state backed by Postgres: connects, migrates and hydrates
    /// the in-memory mirrors from the database.
    pub async fn with_database_url(
        domain: impl Into<String>,
        database_url: &str,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let pool = sqlx::PgPool::connect(database_url).await?;
        Self::with_pool(domain, pool).await
    }

    /// Creates state backed by an existing Postgres pool (migrates and
    /// hydrates). Used by `selod` startup and integration tests.
    pub async fn with_pool(
        domain: impl Into<String>,
        pool: sqlx::PgPool,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        run_migrations(&pool).await?;
        let state = Self {
            domain: domain.into(),
            scheme: "http".to_owned(),
            aliases: Arc::new(RwLock::new(HashMap::new())),
            blobs: Arc::new(RwLock::new(HashMap::new())),
            nonces: Arc::new(Mutex::new(HashMap::new())),
            pool: Some(pool),
            s3: None,
            ttl_secs: 30 * 86_400,
            test_txt_records: None,
            metrics: Arc::new(MetricsState::default()),
            rate_buckets: Arc::new(Mutex::new(HashMap::new())),
        };
        state.hydrate().await?;
        Ok(state)
    }

    async fn hydrate(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use sqlx::Row;
        let Some(pool) = &self.pool else {
            return Ok(());
        };
        let mut aliases = self.aliases.write().await;
        for row in sqlx::query("SELECT alias_id, policy_doc FROM aliases ORDER BY alias_id")
            .fetch_all(pool)
            .await?
        {
            let alias_id: Vec<u8> = row.try_get("alias_id")?;
            let doc: Vec<u8> = row.try_get("policy_doc")?;
            let policy = AliasPolicy::from_bytes(&doc)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            let key: [u8; 16] = alias_id.try_into().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "alias_id length")
            })?;
            aliases.insert(
                key,
                StoredAlias {
                    policy,
                    doc,
                    grants: HashMap::new(),
                    revocations: HashSet::new(),
                    usage_periods: HashMap::new(),
                    grant_timestamps: HashMap::new(),
                    challenges: HashMap::new(),
                    messages: Vec::new(),
                    message_index: HashMap::new(),
                    device_progress: HashMap::new(),
                },
            );
        }
        for row in sqlx::query("SELECT alias_id, doc FROM grants")
            .fetch_all(pool)
            .await?
        {
            let alias_id: Vec<u8> = row.try_get("alias_id")?;
            let doc: Vec<u8> = row.try_get("doc")?;
            let alias_key: [u8; 16] = alias_id.as_slice().try_into().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "alias_id length")
            })?;
            if let Ok(grant) = Grant::from_bytes(&doc)
                && let Some(stored) = aliases.get_mut(&alias_key)
            {
                stored.grants.insert(grant.grant_id, grant);
            }
        }
        for row in sqlx::query("SELECT alias_id, grant_id FROM revocations")
            .fetch_all(pool)
            .await?
        {
            let alias_id: Vec<u8> = row.try_get("alias_id")?;
            let grant_id: Vec<u8> = row.try_get("grant_id")?;
            if let (Ok(a), Ok(g)) = (
                <[u8; 16]>::try_from(alias_id.as_slice()),
                <[u8; 32]>::try_from(grant_id.as_slice()),
            ) && let Some(stored) = aliases.get_mut(&a)
            {
                stored.revocations.insert(g);
            }
        }
        for row in sqlx::query("SELECT grant_id, period_start, count FROM usage")
            .fetch_all(pool)
            .await?
        {
            let grant_id: Vec<u8> = row.try_get("grant_id")?;
            let period_start: i64 = row.try_get("period_start")?;
            let count: i64 = row.try_get("count")?;
            if let Ok(g) = <[u8; 32]>::try_from(grant_id.as_slice())
                && let Ok(start) = u64::try_from(period_start)
                && let Ok(count) = u64::try_from(count)
            {
                for stored in aliases.values_mut() {
                    if stored.grants.contains_key(&g) {
                        stored.usage_periods.insert((g, start), count);
                    }
                }
            }
        }
        for row in sqlx::query(
            "SELECT challenge_id, alias_id, difficulty, expires_at, used FROM challenges",
        )
        .fetch_all(pool)
        .await?
        {
            let challenge_id: Vec<u8> = row.try_get("challenge_id")?;
            let alias_id: Vec<u8> = row.try_get("alias_id")?;
            let difficulty: i32 = row.try_get("difficulty")?;
            let expires_at: i64 = row.try_get("expires_at")?;
            let used: bool = row.try_get("used")?;
            if let Ok(c) = <[u8; 32]>::try_from(challenge_id.as_slice())
                && let Ok(a) = <[u8; 16]>::try_from(alias_id.as_slice())
                && let Ok(exp) = u64::try_from(expires_at)
                && let Some(stored) = aliases.get_mut(&a)
            {
                stored.challenges.insert(
                    c,
                    Challenge {
                        difficulty: difficulty.max(0) as u32,
                        expires_at: exp,
                        used,
                    },
                );
            }
        }
        for row in sqlx::query(
            "SELECT alias_id, seq, message_id, envelope, sha256, space, kind, grant_id, accepted_at \
             FROM messages ORDER BY alias_id, seq",
        )
        .fetch_all(pool)
        .await?
        {
            let alias_id: Vec<u8> = row.try_get("alias_id")?;
            let seq: i64 = row.try_get("seq")?;
            let message_id: Vec<u8> = row.try_get("message_id")?;
            let envelope: Vec<u8> = row.try_get("envelope")?;
            let sha: Vec<u8> = row.try_get("sha256")?;
            let space: String = row.try_get("space")?;
            let kind: String = row.try_get("kind")?;
            let grant_id: Option<Vec<u8>> = row.try_get("grant_id")?;
            let accepted_at: i64 = row.try_get("accepted_at")?;
            let a = <[u8; 16]>::try_from(alias_id.as_slice()).ok();
            let mid = <[u8; 16]>::try_from(message_id.as_slice()).ok();
            let sha_arr = <[u8; 32]>::try_from(sha.as_slice()).ok();
            let gid = grant_id
                .as_deref()
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            if let (Some(a), Some(mid), Some(sha_arr), Ok(seq), Ok(accepted_at)) =
                (a, mid, sha_arr, u64::try_from(seq), u64::try_from(accepted_at))
                && let Some(stored) = aliases.get_mut(&a)
            {
                let index = stored.messages.len();
                stored.message_index.insert((a, mid), index);
                if let Some(g) = gid {
                    stored.grant_timestamps.entry(g).or_default().push(accepted_at);
                }
                stored.messages.push(StoredMessage {
                    seq,
                    message_id: mid,
                    envelope_bytes: envelope,
                    sha256: sha_arr,
                    space,
                    kind,
                    grant_id: gid,
                    accepted_at,
                });
            }
        }
        drop(aliases);
        let mut blobs = self.blobs.write().await;
        for row in
            sqlx::query("SELECT blob_id, ciphertext, uploader, alias_id, expires_at FROM blobs")
                .fetch_all(pool)
                .await?
        {
            let blob_id: Vec<u8> = row.try_get("blob_id")?;
            let ciphertext: Vec<u8> = row.try_get("ciphertext")?;
            let uploader: Vec<u8> = row.try_get("uploader")?;
            let alias_id: Option<Vec<u8>> = row.try_get("alias_id")?;
            let expires_at: i64 = row.try_get("expires_at")?;
            if let (Ok(bid), Ok(up)) = (
                <[u8; 32]>::try_from(blob_id.as_slice()),
                <[u8; 32]>::try_from(uploader.as_slice()),
            ) {
                blobs.insert(
                    bid,
                    StoredBlob {
                        ciphertext,
                        uploader: up,
                        alias_id: alias_id
                            .as_deref()
                            .and_then(|b| <[u8; 16]>::try_from(b).ok()),
                        expires_at: u64::try_from(expires_at).unwrap_or(0),
                    },
                );
            }
        }
        Ok(())
    }

    /// Records a nonce until `expires`; returns false if already seen
    /// (replay). Expired entries are purged opportunistically.
    pub(crate) fn try_record_nonce(
        &self,
        keyid: &str,
        nonce: &str,
        expires: u64,
        now: u64,
    ) -> bool {
        let mut seen = self.nonces.lock().expect("nonce lock poisoned");
        seen.retain(|_, exp| *exp > now);
        let key = (keyid.to_owned(), nonce.to_owned());
        if seen.contains_key(&key) {
            return false;
        }
        seen.insert(key, expires);
        true
    }
}

impl AppState {
    /// Sliding-window rate limiter. Returns `Some(response)` when the
    /// caller is over `limit` requests in `window` seconds (the current
    /// request is not counted), `None` when it may proceed (and is counted).
    pub(crate) fn check_rate(
        &self,
        scope: &str,
        key: &str,
        limit: usize,
        window: u64,
    ) -> Option<Response> {
        let now = auth::now_unix();
        let mut buckets = self.rate_buckets.lock().expect("rate limit lock poisoned");
        let entry = buckets
            .entry((scope.to_owned(), key.to_owned()))
            .or_default();
        while entry.front().is_some_and(|ts| *ts + window <= now) {
            entry.pop_front();
        }
        if entry.len() >= limit {
            let retry = entry
                .front()
                .map(|ts| ts + window - now)
                .unwrap_or(window)
                .max(1);
            return Some(rate_limited_response(retry));
        }
        entry.push_back(now);
        None
    }
}

fn rate_limited_response(retry_after: u64) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, retry_after.to_string())],
        Json(json!({
            "code": "rate_limited",
            "message": "rate_limited",
            "details": {"retry_after": retry_after},
        })),
    )
        .into_response()
}

/// Client IP for rate-limit keys: socket peer if the server provided one,
/// else the first `X-Forwarded-For` hop (only meaningful behind a trusted
/// proxy), else a shared `unknown` bucket.
fn client_ip(headers: &HeaderMap, connect: Option<&SocketAddr>) -> String {
    if let Some(addr) = connect {
        return addr.ip().to_string();
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff.split(',').next()
        && !first.trim().is_empty()
    {
        return first.trim().to_owned();
    }
    "unknown".to_owned()
}

async fn metrics(State(state): State<AppState>) -> Response {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4",
        )],
        state.metrics.render(),
    )
        .into_response()
}

/// Runs the embedded migrations against `pool` (idempotent via a
/// `schema_migrations` ledger; avoids the sqlx `macros` feature, whose
/// driver fan-out pulls unused database backends into the lockfile).
pub async fn run_migrations(
    pool: &sqlx::PgPool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    const MIGRATION_1: &str = include_str!("../../../migrations/0001_init.sql");
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())",
    )
    .execute(pool)
    .await?;
    // Tolerate databases previously migrated by the sqlx macro runner
    // (ledger row absent but tables present): record and skip.
    let applied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = '0001') \
         OR to_regclass('public.aliases') IS NOT NULL",
    )
    .fetch_one(pool)
    .await?;
    if applied {
        sqlx::query(
            "INSERT INTO schema_migrations (version) VALUES ('0001') ON CONFLICT DO NOTHING",
        )
        .execute(pool)
        .await?;
        return Ok(());
    }
    let mut tx = pool.begin().await?;
    sqlx::raw_sql(MIGRATION_1).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO schema_migrations (version) VALUES ('0001')")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

type PersistResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

async fn persist_alias(
    pool: &sqlx::PgPool,
    alias_id: &[u8; 16],
    policy: &AliasPolicy,
    doc: &[u8],
) -> PersistResult {
    sqlx::query(
        "INSERT INTO aliases (alias_id, sign_pub, policy_serial, policy_doc, state) \
         VALUES ($1, $2, $3, $4, $5) \
         ON CONFLICT (alias_id) DO UPDATE SET sign_pub = EXCLUDED.sign_pub, \
           policy_serial = EXCLUDED.policy_serial, policy_doc = EXCLUDED.policy_doc, \
           state = EXCLUDED.state, updated_at = now()",
    )
    .bind(alias_id.as_slice())
    .bind(policy.sign_pub.as_slice())
    .bind(policy.policy_serial as i64)
    .bind(doc)
    .bind(policy.state.as_str())
    .execute(pool)
    .await?;
    Ok(())
}

async fn persist_grant(pool: &sqlx::PgPool, alias_id: &[u8; 16], grant: &Grant) -> PersistResult {
    sqlx::query(
        "INSERT INTO grants (grant_id, alias_id, category, doc) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (grant_id) DO NOTHING",
    )
    .bind(grant.grant_id.as_slice())
    .bind(alias_id.as_slice())
    .bind(grant.category.as_str())
    .bind(grant.to_bytes()?)
    .execute(pool)
    .await?;
    Ok(())
}

async fn persist_revocation(pool: &sqlx::PgPool, revocation: &Revocation) -> PersistResult {
    sqlx::query(
        "INSERT INTO revocations (alias_id, grant_id, doc, revoked_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (alias_id, grant_id) DO NOTHING",
    )
    .bind(revocation.alias_id.as_slice())
    .bind(revocation.grant_id.as_slice())
    .bind(revocation.to_bytes()?)
    .bind(revocation.revoked_at as i64)
    .execute(pool)
    .await?;
    Ok(())
}

async fn persist_challenge(
    pool: &sqlx::PgPool,
    alias_id: &[u8; 16],
    challenge_id: &[u8; 32],
    difficulty: u32,
    expires_at: u64,
) -> PersistResult {
    sqlx::query(
        "INSERT INTO challenges (challenge_id, alias_id, difficulty, expires_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (challenge_id) DO NOTHING",
    )
    .bind(challenge_id.as_slice())
    .bind(alias_id.as_slice())
    .bind(difficulty as i32)
    .bind(expires_at as i64)
    .execute(pool)
    .await?;
    Ok(())
}

async fn persist_blob(pool: &sqlx::PgPool, blob_id: &[u8; 32], blob: &StoredBlob) -> PersistResult {
    sqlx::query(
        "INSERT INTO blobs (blob_id, ciphertext, uploader, alias_id, expires_at) \
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT (blob_id) DO NOTHING",
    )
    .bind(blob_id.as_slice())
    .bind(blob.ciphertext.clone())
    .bind(blob.uploader.as_slice())
    .bind(blob.alias_id.map(|a| a.to_vec()))
    .bind(blob.expires_at as i64)
    .execute(pool)
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn persist_message(
    pool: &sqlx::PgPool,
    message: &StoredMessage,
    alias_id: &[u8; 16],
    message_id: &[u8; 16],
    consumed_challenge: Option<[u8; 32]>,
    usage_update: Option<([u8; 32], u64, u64)>,
    blob_ids: &[[u8; 32]],
) -> PersistResult {
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO messages (alias_id, seq, message_id, envelope, sha256, space, kind, grant_id, accepted_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (alias_id, message_id) DO NOTHING",
    )
    .bind(alias_id.as_slice())
    .bind(message.seq as i64)
    .bind(message_id.as_slice())
    .bind(message.envelope_bytes.clone())
    .bind(message.sha256.as_slice())
    .bind(&message.space)
    .bind(&message.kind)
    .bind(message.grant_id.map(|g| g.to_vec()))
    .bind(message.accepted_at as i64)
    .execute(&mut *tx)
    .await?;
    if let Some((grant_id, period_start, count)) = usage_update {
        sqlx::query(
            "INSERT INTO usage (grant_id, period_start, count) VALUES ($1, $2, $3) \
             ON CONFLICT (grant_id, period_start) DO UPDATE SET count = EXCLUDED.count",
        )
        .bind(grant_id.as_slice())
        .bind(period_start as i64)
        .bind(count as i64)
        .execute(&mut *tx)
        .await?;
    }
    if let Some(challenge_id) = consumed_challenge {
        sqlx::query("UPDATE challenges SET used = true WHERE challenge_id = $1")
            .bind(challenge_id.as_slice())
            .execute(&mut *tx)
            .await?;
    }
    for blob_id in blob_ids {
        sqlx::query("UPDATE blobs SET alias_id = $2 WHERE blob_id = $1")
            .bind(blob_id.as_slice())
            .bind(alias_id.as_slice())
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Retention pass (RFC-0004 §6): deletes delivered or expired messages,
/// blobs that are no longer referenced (and orphan blobs past their
/// upload TTL), expired challenges and stale rate timestamps — in memory
/// first, then in Postgres/S3 when configured. Safe to call repeatedly.
pub async fn run_janitor(state: &AppState) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let now = auth::now_unix();
    let mut deleted_messages: Vec<([u8; 16], u64)> = Vec::new();
    let mut deleted_challenges: Vec<([u8; 16], [u8; 32])> = Vec::new();
    let mut referenced_blobs: HashSet<[u8; 32]> = HashSet::new();
    let mut candidate_blobs: HashSet<[u8; 32]> = HashSet::new();

    {
        let mut aliases = state.aliases.write().await;
        for (alias_id, stored) in aliases.iter_mut() {
            let device_pub_by_id: HashMap<[u8; 16], [u8; 32]> = stored
                .policy
                .devices
                .iter()
                .map(|d| (d.device_id, d.sign_pub))
                .collect();
            let mut retained: Vec<StoredMessage> = Vec::new();
            for msg in stored.messages.drain(..) {
                let parsed = Envelope::from_bytes(&msg.envelope_bytes).ok();
                let expired = match &parsed {
                    Some(env) => match env.clear_header.expires_at {
                        Some(exp) => now >= exp,
                        None => now >= msg.accepted_at.saturating_add(state.ttl_secs),
                    },
                    None => false,
                };
                let delivered = match &parsed {
                    Some(env) => {
                        let current: Vec<_> = env
                            .recipients
                            .iter()
                            .filter(|r| device_pub_by_id.contains_key(&r.device_id))
                            .collect();
                        (!current.is_empty()
                            && current.iter().all(|r| {
                                let pubkey = device_pub_by_id[&r.device_id];
                                stored.device_progress.get(&pubkey).copied().unwrap_or(0) >= msg.seq
                            }))
                            || (!env.recipients.is_empty()
                                && env
                                    .recipients
                                    .iter()
                                    .all(|r| !device_pub_by_id.contains_key(&r.device_id)))
                    }
                    None => false,
                };
                if expired || delivered {
                    deleted_messages.push((*alias_id, msg.seq));
                    if let Some(env) = &parsed {
                        for blob_id in &env.clear_header.blobs {
                            candidate_blobs.insert(*blob_id);
                        }
                    }
                } else {
                    if let Some(env) = &parsed {
                        for blob_id in &env.clear_header.blobs {
                            referenced_blobs.insert(*blob_id);
                        }
                    }
                    retained.push(msg);
                }
            }
            stored.messages = retained;
            stored.message_index.clear();
            for (index, msg) in stored.messages.iter().enumerate() {
                stored
                    .message_index
                    .insert((*alias_id, msg.message_id), index);
            }
            for (challenge_id, challenge) in stored.challenges.iter() {
                if challenge.expires_at <= now {
                    deleted_challenges.push((*alias_id, *challenge_id));
                }
            }
            stored.challenges.retain(|_, ch| ch.expires_at > now);
            for timestamps in stored.grant_timestamps.values_mut() {
                timestamps.retain(|ts| ts + 86_400 > now);
            }
        }
    }

    let mut deleted_blobs: Vec<[u8; 32]> = Vec::new();
    {
        let mut blobs = state.blobs.write().await;
        for blob_id in candidate_blobs {
            if !referenced_blobs.contains(&blob_id) {
                deleted_blobs.push(blob_id);
            }
        }
        let orphans: Vec<[u8; 32]> = blobs
            .iter()
            .filter(|(_, blob)| blob.alias_id.is_none() && blob.expires_at <= now)
            .map(|(id, _)| *id)
            .collect();
        deleted_blobs.extend(orphans);
        for blob_id in &deleted_blobs {
            blobs.remove(blob_id);
        }
    }

    if let Some(pool) = &state.pool {
        let mut tx = pool.begin().await?;
        for (alias_id, seq) in &deleted_messages {
            sqlx::query("DELETE FROM messages WHERE alias_id = $1 AND seq = $2")
                .bind(alias_id.as_slice())
                .bind(*seq as i64)
                .execute(&mut *tx)
                .await?;
        }
        for blob_id in &deleted_blobs {
            sqlx::query("DELETE FROM blobs WHERE blob_id = $1")
                .bind(blob_id.as_slice())
                .execute(&mut *tx)
                .await?;
        }
        for (alias_id, challenge_id) in &deleted_challenges {
            sqlx::query("DELETE FROM challenges WHERE alias_id = $1 AND challenge_id = $2")
                .bind(alias_id.as_slice())
                .bind(challenge_id.as_slice())
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
    }

    if let Some(s3) = &state.s3 {
        for blob_id in &deleted_blobs {
            let _ = s3.delete_object(&base32_encode(blob_id)).await;
        }
    }
    Ok(())
}

/// Resolves `_selo.<domain>` TXT records for attestation checks.
/// Test/demo injection wins when set; otherwise live DNS via
/// hickory-resolver (system configuration). Any failure yields no
/// records, which fails attestation for domain/bridge grantees.
async fn resolve_attestation_txt(state: &AppState, domain: &str) -> Vec<String> {
    if let Some(map) = &state.test_txt_records {
        return map.get(domain).cloned().unwrap_or_default();
    }
    let resolver = match hickory_resolver::TokioResolver::builder_tokio().and_then(|b| b.build()) {
        Ok(resolver) => resolver,
        Err(_) => return Vec::new(),
    };
    let name = format!("_selo.{domain}");
    match resolver.txt_lookup(&name).await {
        Ok(lookup) => lookup
            .answers()
            .iter()
            .filter_map(|record| match &record.data {
                hickory_resolver::proto::rr::RData::TXT(txt) => Some(
                    txt.txt_data
                        .iter()
                        .map(|segment| String::from_utf8_lossy(segment))
                        .collect::<Vec<_>>()
                        .join(""),
                ),
                _ => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn internal_error() -> Response {
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
}

fn error(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({"code": code, "message": code}))).into_response()
}

fn error_details(status: StatusCode, code: &str, details: JsonValue) -> Response {
    (
        status,
        Json(json!({"code": code, "message": code, "details": details})),
    )
        .into_response()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn parse_path_alias(id: &str) -> Option<[u8; 16]> {
    decode_alias_id(id).ok()
}

/// Builds the HTTP router (RFC-0004 subset, Phase 3).
pub fn router(state: AppState) -> Router {
    let metrics_capture = state.metrics.clone();
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/.well-known/selo", get(discovery))
        .route("/v1/aliases", post(register_alias))
        .route("/v1/aliases/{id}", delete(delete_alias))
        .route(
            "/v1/aliases/{id}/policy",
            get(get_policy).post(publish_policy),
        )
        .route("/v1/aliases/{id}/grants", post(register_grant))
        .route("/v1/aliases/{id}/revocations", post(register_revocation))
        .route("/v1/aliases/{id}/usage", get(usage))
        .route(
            "/v1/aliases/{id}/admission/challenge",
            post(create_challenge),
        )
        .route("/v1/messages", post(submit_message))
        .route("/v1/aliases/{id}/inbox", get(inbox))
        .route("/v1/aliases/{id}/events", get(events))
        .route("/v1/blobs/{blob_id}", post(upload_blob).get(download_blob))
        .layer(DefaultBodyLimit::max(1_048_576))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(30),
        ))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn_with_state(
            metrics_capture,
            |State(metrics): State<Arc<MetricsState>>,
             request: axum::http::Request<axum::body::Body>,
             next: axum::middleware::Next| async move {
                let response = next.run(request).await;
                metrics.record_response(response.status().as_u16());
                response
            },
        ))
        // Fallback peer address for tests/oneshot; a real socket peer
        // (into_make_service_with_connect_info) takes precedence.
        .layer(axum::extract::connect_info::MockConnectInfo(
            std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        ))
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

// ---------------------------------------------------------------------------
// Authorization helpers
// ---------------------------------------------------------------------------

async fn stored_sign_pub(state: &AppState, alias_id: &[u8; 16]) -> Option<[u8; 32]> {
    state
        .aliases
        .read()
        .await
        .get(alias_id)
        .map(|stored| stored.policy.sign_pub)
}

/// Verifies the request signature and that the signer is the alias key.
async fn require_owner_alias(
    state: &AppState,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    body: &[u8],
    alias_id: &[u8; 16],
) -> Result<auth::AuthInfo, Response> {
    let expected = stored_sign_pub(state, alias_id)
        .await
        .ok_or_else(|| error(StatusCode::NOT_FOUND, "alias_not_found"))?;
    let info = auth::verify_request(state, headers, method.as_str(), uri, body)?;
    if info.pubkey != expected {
        return Err(error(StatusCode::UNAUTHORIZED, "authentication_failed"));
    }
    Ok(info)
}

/// Verifies the request signature and that the signer is the alias key or
/// a device key in the current policy (read/sync operations).
async fn require_owner_any(
    state: &AppState,
    headers: &HeaderMap,
    method: &Method,
    uri: &Uri,
    body: &[u8],
    alias_id: &[u8; 16],
) -> Result<auth::AuthInfo, Response> {
    let allowed: Vec<[u8; 32]> = {
        let aliases = state.aliases.read().await;
        let Some(stored) = aliases.get(alias_id) else {
            return Err(error(StatusCode::NOT_FOUND, "alias_not_found"));
        };
        let mut keys = vec![stored.policy.sign_pub];
        keys.extend(stored.policy.devices.iter().map(|d| d.sign_pub));
        keys
    };
    let info = auth::verify_request(state, headers, method.as_str(), uri, body)?;
    if !allowed.contains(&info.pubkey) {
        return Err(error(StatusCode::UNAUTHORIZED, "authentication_failed"));
    }
    Ok(info)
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

// ---------------------------------------------------------------------------
// Alias registry / policy
// ---------------------------------------------------------------------------

async fn register_alias(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    if let Some(resp) = state.check_rate(
        "ip-register",
        &client_ip(&headers, Some(&connect.0)),
        10,
        60,
    ) {
        return resp;
    }
    let auth = match auth::verify_request(&state, &headers, method.as_str(), &uri, &body) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let policy = match AliasPolicy::from_bytes(&body) {
        Ok(p) => p,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_object"),
    };
    if auth.pubkey != policy.sign_pub {
        return error(StatusCode::UNAUTHORIZED, "authentication_failed");
    }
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
    if let Some(pool) = state.pool.clone()
        && persist_alias(&pool, &alias_id, &policy, &body)
            .await
            .is_err()
    {
        return internal_error();
    }
    aliases.insert(
        alias_id,
        StoredAlias {
            policy,
            doc: body.to_vec(),
            grants: HashMap::new(),
            revocations: HashSet::new(),
            usage_periods: HashMap::new(),
            grant_timestamps: HashMap::new(),
            challenges: HashMap::new(),
            messages: Vec::new(),
            message_index: HashMap::new(),
            device_progress: HashMap::new(),
        },
    );
    (
        StatusCode::CREATED,
        Json(json!({"alias_id": selo_core::base32::encode_alias_id(&alias_id)})),
    )
        .into_response()
}

/// Deletes an alias and everything stored under it (grants, revocations,
/// usage, challenges, messages cascade in Postgres; blob objects become
/// orphans for the retention janitor). Signed by the alias key.
async fn delete_alias(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(id): Path<String>,
) -> Response {
    if let Some(resp) = state.check_rate(
        "ip-delete-alias",
        &client_ip(&headers, Some(&connect.0)),
        10,
        60,
    ) {
        return resp;
    }
    let auth = match auth::verify_request(&state, &headers, method.as_str(), &uri, &[]) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let sign_pub = {
        let aliases = state.aliases.read().await;
        aliases.get(&alias_id).map(|a| a.policy.sign_pub)
    };
    let Some(sign_pub) = sign_pub else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if auth.pubkey != sign_pub {
        return error(StatusCode::UNAUTHORIZED, "authentication_failed");
    }
    if let Some(pool) = state.pool.clone()
        && sqlx::query("DELETE FROM aliases WHERE alias_id = $1")
            .bind(alias_id.as_slice())
            .execute(&pool)
            .await
            .is_err()
    {
        return internal_error();
    }
    state.aliases.write().await.remove(&alias_id);
    StatusCode::NO_CONTENT.into_response()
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
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if let Err(resp) = require_owner_alias(&state, &headers, &method, &uri, &body, &alias_id).await
    {
        return resp;
    }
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
    if policy.policy_serial <= stored.policy.policy_serial {
        return error(StatusCode::CONFLICT, "conflict");
    }
    if let Some(pool) = state.pool.clone()
        && persist_alias(&pool, &alias_id, &policy, &body)
            .await
            .is_err()
    {
        return internal_error();
    }
    let serial = policy.policy_serial;
    stored.policy = policy;
    stored.doc = body.to_vec();
    (StatusCode::OK, Json(json!({"policy_serial": serial}))).into_response()
}

// ---------------------------------------------------------------------------
// Grants, revocations, usage
// ---------------------------------------------------------------------------

async fn register_grant(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if let Err(resp) = require_owner_alias(&state, &headers, &method, &uri, &body, &alias_id).await
    {
        return resp;
    }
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
    if let Some(pool) = state.pool.clone()
        && persist_grant(&pool, &alias_id, &grant).await.is_err()
    {
        return internal_error();
    }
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
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if let Err(resp) = require_owner_alias(&state, &headers, &method, &uri, &body, &alias_id).await
    {
        return resp;
    }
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
    if let Some(pool) = state.pool.clone()
        && persist_revocation(&pool, &revocation).await.is_err()
    {
        return internal_error();
    }
    let existed = !stored.revocations.insert(revocation.grant_id);
    let status = if existed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    (status, Json(json!({"grant_id": hex(&revocation.grant_id)}))).into_response()
}

/// Current quota period start and length for a grant at `now`.
fn period_bounds(grant: &Grant, now: u64) -> Option<(u64, u64)> {
    let period_len = grant.constraints.period_days.checked_mul(86_400)?;
    if period_len == 0 || now < grant.not_before {
        return None;
    }
    let index = (now - grant.not_before) / period_len;
    let start = grant.not_before + index * period_len;
    Some((start, period_len))
}

async fn usage(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if let Err(resp) = require_owner_any(&state, &headers, &method, &uri, &body, &alias_id).await {
        return resp;
    }
    let now = auth::now_unix();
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
            let (period_start, count) = match period_bounds(g, now) {
                Some((start, _)) => (
                    start,
                    stored
                        .usage_periods
                        .get(&(g.grant_id, start))
                        .copied()
                        .unwrap_or(0),
                ),
                None => (g.not_before, 0),
            };
            json!({
                "grant_id": hex(&g.grant_id),
                "category": g.category.as_str(),
                "revoked": stored.revocations.contains(&g.grant_id),
                "not_before": g.not_before,
                "not_after": g.not_after,
                "period_start": period_start,
                "count": count,
                "max_messages": g.constraints.max_messages,
                "remaining_in_period": g.constraints.max_messages.saturating_sub(count),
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

// ---------------------------------------------------------------------------
// Admission challenges (PoW)
// ---------------------------------------------------------------------------

async fn create_challenge(
    State(state): State<AppState>,
    Path(id): Path<String>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Some(resp) = state.check_rate("ip", &client_ip(&headers, Some(&connect.0)), 10, 60) {
        return resp;
    }
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let admission = {
        let aliases = state.aliases.read().await;
        match aliases.get(&alias_id) {
            Some(stored) => stored.policy.admission.clone(),
            None => return error(StatusCode::NOT_FOUND, "alias_not_found"),
        }
    };
    let difficulty = match admission {
        selo_core::Admission::ContactRequests { pow_difficulty } => pow_difficulty as u32,
        selo_core::Admission::GrantsOnly => {
            return error(StatusCode::CONFLICT, "admission_required");
        }
        selo_core::Admission::Extension { .. } => {
            return error(StatusCode::CONFLICT, "extension_required");
        }
    };
    let mut challenge_id = [0u8; 32];
    rand::rng().fill_bytes(&mut challenge_id);
    let expires_at = auth::now_unix() + 600;
    let mut aliases = state.aliases.write().await;
    let Some(stored) = aliases.get_mut(&alias_id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if let Some(pool) = state.pool.clone()
        && persist_challenge(&pool, &alias_id, &challenge_id, difficulty, expires_at)
            .await
            .is_err()
    {
        return internal_error();
    }
    stored.challenges.insert(
        challenge_id,
        Challenge {
            difficulty,
            expires_at,
            used: false,
        },
    );
    Json(json!({
        "challenge_id": base32_encode(&challenge_id),
        "difficulty": difficulty,
        "expires_at": expires_at,
    }))
    .into_response()
}

// ---------------------------------------------------------------------------
// Message submission (RFC-0004 §4.3)
// ---------------------------------------------------------------------------

fn wrapper_field<'a>(
    entries: &'a [(selo_core::Value, selo_core::Value)],
    key: &str,
) -> Option<&'a selo_core::Value> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, selo_core::Value::Text(k) if k == key))
        .map(|(_, v)| v)
}

async fn submit_message(
    State(state): State<AppState>,
    connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    // Parse the wrapper {"envelope": bytes, "pow_solution": uint?}.
    let wrapper = match selo_core::decode_strict(&body) {
        Ok(selo_core::Value::Map(entries)) => entries,
        _ => return error(StatusCode::BAD_REQUEST, "invalid_object"),
    };
    let envelope_bytes = match wrapper_field(&wrapper, "envelope") {
        Some(selo_core::Value::Bytes(b)) => b.clone(),
        _ => return error(StatusCode::BAD_REQUEST, "invalid_object"),
    };
    let pow_solution = match wrapper_field(&wrapper, "pow_solution") {
        Some(selo_core::Value::Unsigned(n)) => Some(*n),
        Some(_) => return error(StatusCode::BAD_REQUEST, "invalid_object"),
        None => None,
    };
    let envelope = match Envelope::from_bytes(&envelope_bytes) {
        Ok(e) => e,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid_object"),
    };
    let header: &ClearHeader = &envelope.clear_header;
    if header.content_size as usize != envelope.ciphertext.len() {
        return error(StatusCode::BAD_REQUEST, "invalid_object");
    }

    let ip = client_ip(&headers, Some(&connect.0));
    if let Some(resp) = state.check_rate("ip", &ip, 60, 60) {
        return resp;
    }

    // Authentication: required for grant deliveries; optional (but
    // verified if present) for PoW contact requests.
    let auth_pub: Option<[u8; 32]> = match header.kind {
        MessageKind::Message => {
            match auth::verify_request(&state, &headers, method.as_str(), &uri, &body) {
                Ok(info) => Some(info.pubkey),
                Err(resp) => return resp,
            }
        }
        MessageKind::ContactRequest => {
            if headers.contains_key("signature-input") {
                match auth::verify_request(&state, &headers, method.as_str(), &uri, &body) {
                    Ok(info) => Some(info.pubkey),
                    Err(resp) => return resp,
                }
            } else {
                None
            }
        }
    };

    match header.kind {
        MessageKind::Message => {
            if let Some(pubkey) = auth_pub
                && let Some(resp) = state.check_rate("key", &hex(&pubkey), 120, 60)
            {
                return resp;
            }
        }
        MessageKind::ContactRequest => {
            if let Some(resp) = state.check_rate("ip-contact", &ip, 10, 60) {
                return resp;
            }
            if let Some(resp) =
                state.check_rate("alias-contact", &base32_encode(&header.alias_id), 30, 60)
            {
                return resp;
            }
        }
    }

    let now = auth::now_unix();
    let envelope_sha = sha256(&envelope_bytes);

    // Resolve the grantee domain's attestation records before locking
    // (DNS is async I/O; the decision itself is under the write lock).
    let txt_records: Vec<String> = if header.kind == MessageKind::Message {
        let grantee_domain = {
            let aliases = state.aliases.read().await;
            header.grant_id.and_then(|gid| {
                aliases
                    .get(&header.alias_id)
                    .and_then(|stored| stored.grants.get(&gid))
                    .and_then(|grant| match &grant.grantee {
                        Grantee::Domain { domain, .. } | Grantee::Bridge { domain, .. } => {
                            Some(domain.clone())
                        }
                        Grantee::Key { .. } => None,
                    })
            })
        };
        match grantee_domain {
            Some(domain) => resolve_attestation_txt(&state, &domain).await,
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };

    // The write lock spans idempotency, quota counters, challenge
    // consumption and insertion: one atomic decision (RFC-0004 §4.3).
    let mut aliases = state.aliases.write().await;
    let Some(stored) = aliases.get_mut(&header.alias_id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if stored.policy.state != selo_core::PolicyState::Active {
        return error(StatusCode::CONFLICT, "alias_disabled");
    }
    if header.domain != stored.policy.domain {
        return error(StatusCode::FORBIDDEN, "grant_invalid");
    }
    let size_cap = match header.kind {
        MessageKind::Message => stored.policy.limits.max_message_bytes,
        MessageKind::ContactRequest => stored.policy.limits.contact_request_max_bytes,
    };
    if header.content_size > size_cap {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
    }

    // Idempotency before quota / challenge consumption.
    if let Some(&idx) = stored
        .message_index
        .get(&(header.alias_id, header.message_id))
    {
        let existing = &stored.messages[idx];
        if existing.sha256 != envelope_sha {
            return error(StatusCode::CONFLICT, "conflict");
        }
        if let Some(pool) = state.pool.clone() {
            // Re-assert the row in case the first attempt failed to persist.
            match Envelope::from_bytes(&existing.envelope_bytes) {
                Ok(existing_env) => {
                    if persist_message(
                        &pool,
                        existing,
                        &header.alias_id,
                        &header.message_id,
                        None,
                        None,
                        &existing_env.clear_header.blobs,
                    )
                    .await
                    .is_err()
                    {
                        return internal_error();
                    }
                }
                Err(_) => return internal_error(),
            }
        }
        return (
            StatusCode::ACCEPTED,
            Json(json!({
                "message_id": base32_encode(&header.message_id),
                "space": existing.space,
            })),
        )
            .into_response();
    }

    // Referenced blobs must exist (checked before consuming quota/proof).
    {
        let blobs = state.blobs.read().await;
        for blob_id in &header.blobs {
            match blobs.get(blob_id) {
                None => return error(StatusCode::NOT_FOUND, "blob_not_found"),
                Some(blob)
                    if blob.uploader != auth_pub.unwrap_or([0u8; 32])
                        && blob.alias_id != Some(header.alias_id) =>
                {
                    return error(StatusCode::NOT_FOUND, "blob_not_found");
                }
                Some(_) => {}
            }
        }
    }

    let outcome = {
        let ctx = admission::AdmissionContext {
            envelope: &envelope,
            auth_pub,
            pow_solution,
            now,
            txt_records: &txt_records,
        };
        match admission::provider_for(header.kind).decide(stored, &ctx) {
            Ok(outcome) => outcome,
            Err(resp) => {
                state
                    .metrics
                    .messages_rejected
                    .fetch_add(1, Ordering::Relaxed);
                return resp;
            }
        }
    };
    let space = outcome.space;
    let usage_update = outcome.usage_update;
    let consumed_challenge = outcome.consumed_challenge;

    // Associate blobs with this alias, then insert the message.
    {
        let mut blobs = state.blobs.write().await;
        for blob_id in &header.blobs {
            if let Some(blob) = blobs.get_mut(blob_id) {
                blob.alias_id = Some(header.alias_id);
            }
        }
    }
    // Re-acquire mutable stored alias (blobs lock released above does not
    // affect the aliases guard, but keep the borrow checker simple).
    let seq = stored.messages.len() as u64 + 1;
    stored.messages.push(StoredMessage {
        seq,
        message_id: header.message_id,
        envelope_bytes,
        sha256: envelope_sha,
        space: space.clone(),
        kind: header.kind.as_str().to_owned(),
        grant_id: header.grant_id,
        accepted_at: now,
    });
    let index = stored.messages.len() - 1;
    stored
        .message_index
        .insert((header.alias_id, header.message_id), index);

    if let Some(pool) = state.pool.clone() {
        let message = &stored.messages[index];
        if persist_message(
            &pool,
            message,
            &header.alias_id,
            &header.message_id,
            consumed_challenge,
            usage_update,
            &header.blobs,
        )
        .await
        .is_err()
        {
            return internal_error();
        }
    }

    state
        .metrics
        .messages_accepted
        .fetch_add(1, Ordering::Relaxed);
    let alias_text = base32_encode(&header.alias_id);
    tracing::info!(alias = %&alias_text[..8], space = %space, "message accepted");
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "message_id": base32_encode(&header.message_id),
            "space": space,
        })),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// Inbox / events
// ---------------------------------------------------------------------------

fn parse_query_u64(query: &HashMap<String, String>, key: &str, default: u64) -> Option<u64> {
    match query.get(key) {
        Some(v) => v.parse().ok(),
        None => Some(default),
    }
}

async fn inbox(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let auth = match require_owner_any(&state, &headers, &method, &uri, &body, &alias_id).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let (Some(since), Some(limit)) = (
        parse_query_u64(&query, "since", 0),
        parse_query_u64(&query, "limit", 100),
    ) else {
        return error(StatusCode::BAD_REQUEST, "invalid_object");
    };
    let limit = limit.clamp(1, 1000);

    let (entries, next_since) = {
        let aliases = state.aliases.read().await;
        let Some(stored) = aliases.get(&alias_id) else {
            return error(StatusCode::NOT_FOUND, "alias_not_found");
        };
        let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
        for msg in stored
            .messages
            .iter()
            .filter(|m| m.seq > since)
            .take(limit as usize)
        {
            out.push((msg.seq, msg.envelope_bytes.clone()));
        }
        let next = out.last().map(|(seq, _)| *seq).unwrap_or(since);
        (out, next)
    };

    {
        let mut aliases = state.aliases.write().await;
        if let Some(stored) = aliases.get_mut(&alias_id) {
            let progress = stored.device_progress.entry(auth.pubkey).or_insert(0);
            *progress = (*progress).max(next_since);
        }
    }

    let messages: Vec<selo_core::Value> = entries
        .iter()
        .map(|(seq, env)| {
            selo_core::Value::Map(vec![
                (
                    selo_core::Value::Text("seq".into()),
                    selo_core::Value::Unsigned(*seq),
                ),
                (
                    selo_core::Value::Text("envelope".into()),
                    selo_core::Value::Bytes(env.clone()),
                ),
            ])
        })
        .collect();
    let payload = selo_core::Value::Map(vec![
        (
            selo_core::Value::Text("messages".into()),
            selo_core::Value::Array(messages),
        ),
        (
            selo_core::Value::Text("next_since".into()),
            selo_core::Value::Unsigned(next_since),
        ),
    ]);
    match selo_core::encode(&payload) {
        Ok(bytes) => (
            [(axum::http::header::CONTENT_TYPE, "application/cbor")],
            bytes,
        )
            .into_response(),
        Err(_) => error(StatusCode::INTERNAL_SERVER_ERROR, "invalid_object"),
    }
}

async fn events(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(alias_id) = parse_path_alias(&id) else {
        return error(StatusCode::NOT_FOUND, "alias_not_found");
    };
    if let Err(resp) = require_owner_any(&state, &headers, &method, &uri, &body, &alias_id).await {
        return resp;
    }
    let (Some(since), Some(timeout)) = (
        parse_query_u64(&query, "since", 0),
        parse_query_u64(&query, "timeout", 0),
    ) else {
        return error(StatusCode::BAD_REQUEST, "invalid_object");
    };
    let timeout = timeout.min(30);
    // `?stream=1` upgrades to a Server-Sent Events stream (RFC-0004 §4.4);
    // without it this handler long-polls and returns JSON once, as before.
    if query.get("stream").map(|s| s == "1").unwrap_or(false) {
        use axum::response::sse::{Event, KeepAlive, Sse};
        let stream = futures::stream::unfold(
            (state.clone(), alias_id, since),
            |(st, aid, cursor)| async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                    let found = {
                        let aliases = st.aliases.read().await;
                        match aliases.get(&aid) {
                            None => return None,
                            Some(stored) => stored
                                .messages
                                .iter()
                                .filter(|m| m.seq > cursor)
                                .map(|m| (m.seq, m.space.clone(), m.kind.clone()))
                                .min_by_key(|(seq, _, _)| *seq),
                        }
                    };
                    let Some((seq, space, kind)) = found else {
                        continue;
                    };
                    let event = Event::default()
                        .event("message")
                        .json_data(json!({"seq": seq, "space": space, "kind": kind}))
                        .ok()?;
                    return Some((Ok::<_, std::convert::Infallible>(event), (st, aid, seq)));
                }
            },
        );
        return Sse::new(stream)
            .keep_alive(
                KeepAlive::new()
                    .interval(std::time::Duration::from_secs(15))
                    .text("heartbeat"),
            )
            .into_response();
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    loop {
        let collected: Vec<JsonValue> = {
            let aliases = state.aliases.read().await;
            match aliases.get(&alias_id) {
                Some(stored) => stored
                    .messages
                    .iter()
                    .filter(|m| m.seq > since)
                    .map(|m| json!({"seq": m.seq, "space": m.space, "kind": m.kind}))
                    .collect(),
                None => return error(StatusCode::NOT_FOUND, "alias_not_found"),
            }
        };
        let next_since = collected
            .last()
            .and_then(|e| e["seq"].as_u64())
            .unwrap_or(since);
        if !collected.is_empty() || std::time::Instant::now() >= deadline {
            return Json(json!({"events": collected, "next_since": next_since})).into_response();
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

// ---------------------------------------------------------------------------
// Blobs
// ---------------------------------------------------------------------------

async fn upload_blob(
    State(state): State<AppState>,
    Path(blob_id_text): Path<String>,
    _connect: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(blob_id) = decode::<32>(&blob_id_text).ok() else {
        return error(StatusCode::NOT_FOUND, "blob_not_found");
    };
    let auth = match auth::verify_request(&state, &headers, method.as_str(), &uri, &body) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if let Some(resp) = state.check_rate("key-blob", &hex(&auth.pubkey), 120, 60) {
        return resp;
    }
    let mut blobs = state.blobs.write().await;
    if let Some(existing) = blobs.get(&blob_id) {
        let existing_bytes = if let Some(s3) = &state.s3 {
            match s3.get_object(&base32_encode(&blob_id)).await {
                Ok(bytes) => bytes,
                Err(_) => return internal_error(),
            }
        } else {
            existing.ciphertext.clone()
        };
        if existing_bytes == body.as_ref() {
            return (
                StatusCode::OK,
                Json(json!({"blob_id": base32_encode(&blob_id), "size": existing_bytes.len()})),
            )
                .into_response();
        }
        return error(StatusCode::CONFLICT, "conflict");
    }
    if let Some(s3) = &state.s3
        && s3
            .put_object(&base32_encode(&blob_id), &body)
            .await
            .is_err()
    {
        return internal_error();
    }
    let size = body.len();
    let blob = StoredBlob {
        ciphertext: if state.s3.is_some() {
            Vec::new()
        } else {
            body.to_vec()
        },
        uploader: auth.pubkey,
        alias_id: None,
        expires_at: auth::now_unix() + 86_400,
    };
    if let Some(pool) = state.pool.clone()
        && persist_blob(&pool, &blob_id, &blob).await.is_err()
    {
        return internal_error();
    }
    blobs.insert(blob_id, blob);
    (
        StatusCode::CREATED,
        Json(json!({
            "blob_id": base32_encode(&blob_id),
            "size": size,
            "expires_at": auth::now_unix() + 86_400,
        })),
    )
        .into_response()
}

async fn download_blob(
    State(state): State<AppState>,
    Path(blob_id_text): Path<String>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let Some(blob_id) = decode::<32>(&blob_id_text).ok() else {
        return error(StatusCode::NOT_FOUND, "blob_not_found");
    };
    let auth = match auth::verify_request(&state, &headers, method.as_str(), &uri, &body) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let (ciphertext, uploader, alias_id) = {
        let blobs = state.blobs.read().await;
        match blobs.get(&blob_id) {
            Some(blob) => (blob.ciphertext.clone(), blob.uploader, blob.alias_id),
            None => return error(StatusCode::NOT_FOUND, "blob_not_found"),
        }
    };
    let authorized = auth.pubkey == uploader
        || match alias_id {
            Some(alias_id) => {
                let aliases = state.aliases.read().await;
                match aliases.get(&alias_id) {
                    Some(stored) => {
                        auth.pubkey == stored.policy.sign_pub
                            || stored
                                .policy
                                .devices
                                .iter()
                                .any(|d| d.sign_pub == auth.pubkey)
                    }
                    None => false,
                }
            }
            None => false,
        };
    if !authorized {
        return error(StatusCode::UNAUTHORIZED, "authentication_failed");
    }
    let bytes = if let Some(s3) = &state.s3 {
        match s3.get_object(&base32_encode(&blob_id)).await {
            Ok(bytes) => bytes,
            // Pre-S3 rows may only exist in memory/Postgres ciphertext.
            Err(_) if !ciphertext.is_empty() => ciphertext,
            Err(_) => return error(StatusCode::NOT_FOUND, "blob_not_found"),
        }
    } else {
        ciphertext
    };
    (
        [(axum::http::header::CONTENT_TYPE, "application/octet-stream")],
        bytes,
    )
        .into_response()
}
