# RFC-0004 — Relay API and Admission

- Status: Draft
- Date: 2026-12-28
- Related: RFC-0001 (identity, `AliasPolicy`), RFC-0002 (grants, quotas,
  errors), RFC-0003 (envelopes, blobs), ADR-0003 (payments as extension),
  ADR-0004 (legacy bridge), ARCHITECTURE.md §6

## Motivation

A relay is a store-and-forward mailbox for one domain: it authenticates
requests by signature (never passwords or sessions), enforces grants,
quotas and admission mode, stores ciphertext envelopes and blobs with TTLs,
and notifies owners of new mail — without ever reading content, holding
money, or signing for users. This RFC fixes the v1 HTTP API surface, the
RFC 9421 authentication profile, message idempotency, the proof-of-work
contact-request flow, the `AdmissionProvider` extension point, and the
typed error codes. Relay-to-relay federation is Phase 7 work; in v1 senders
deliver directly to the recipient's authoritative relay, so no federation
endpoints exist yet.

## 1. Conventions

- HTTPS only (TLS termination is the relay's own, e.g. rustls). Base path
  `/v1`. Signed objects, envelopes and submission wrappers are dCBOR
  (`application/cbor`, RFC-0002 profile); blobs are `application/octet-stream`;
  discovery and usage are `application/json`; errors are JSON (§7).
- `{id}` path segments are alias ids in canonical base32 text form
  (RFC-0001); unknown or malformed ids return `alias_not_found`.
- Every user-derived row has a TTL or is deleted on confirmed delivery
  (§6). Logs and metrics contain no subjects, sender addresses or bodies;
  identifiers appear only truncated, and metrics carry no per-alias labels.

## 2. Discovery

`GET /.well-known/selo` (public) returns deployment facts:

```json
{"v": 1, "domain": "<relay domain>", "api_base": "https://<domain>/v1"}
```

`GET /v1/aliases/{id}/policy` (public) returns the latest signed
`AliasPolicy` dCBOR bytes (RFC-0001) or `alias_not_found`.

## 3. Authentication (RFC 9421 profile, v1)

All non-public endpoints require an Ed25519 HTTP Message Signature
(RFC 9421). Covered components MUST be exactly: `@method`, `@target-uri`,
`@query` (when a query string is present), `date`, and `content-digest`
(when a body is present, SHA-256 per RFC 9530). Signature parameters MUST
include `created`, `expires`, `nonce` and `keyid`:

- `keyid`: the signer's Ed25519 public key in lowercase base32 without
  padding (52 characters). The relay resolves it per role below — an
  unknown or mismatched key is `authentication_failed` (401).
- `created` within ±300 s of relay time; `expires` REQUIRED and ≤
  `created + 300`. Renewable-by-retry, never long-lived.
- `nonce`: ≥ 128 bits of randomness (base64url). The relay records
  `(keyid, nonce)` until expiry and rejects reuse (the janitor cleans
  expired nonces).

Roles:

| Role | Keyid must match | Used for |
| ---- | ---------------- | -------- |
| OwnerAlias | alias `sign_pub` in the stored policy | publish policy, register grant/revocation, delete alias, register alias |
| OwnerDevice | a device `sign_pub` in the **current** policy | read inbox/events/usage, blob download |
| Grantee | grant grantee key (`key`), attested domain/bridge key (RFC-0002 §4) | deliver messages, upload blobs |
| Uploader | any Ed25519 key (self-asserted `keyid`) | blob upload only (§5) |
| Public | — | discovery, policy fetch, PoW challenge |

Contact requests carry no identity signature: the proof of work (§4.2) is
the credential. CORS is disabled by default in the reference relay.

## 4. Endpoints

| Method & path | Role | Request → Response |
| ------------- | ---- | ------------------ |
| `GET /.well-known/selo` | Public | → 200 JSON (§2) |
| `GET /v1/aliases/{id}/policy` | Public | → 200 `AliasPolicy` dCBOR, or 404 |
| `POST /v1/aliases` | OwnerAlias | dCBOR `AliasPolicy` (initial) → 201 `{alias_id}`; see §4.1 |
| `POST /v1/aliases/{id}/policy` | OwnerAlias | dCBOR new `AliasPolicy` → 200 `{policy_serial}`; §4.1 |
| `POST /v1/aliases/{id}/admission/challenge` | Public | → 200 challenge (§4.2) |
| `POST /v1/messages` | Grantee / Public (PoW) | dCBOR submission wrapper (§4.3) → 202 `{message_id, space}` |
| `GET /v1/aliases/{id}/inbox?since=&limit=` | OwnerAlias/Device | → 200 dCBOR `{messages: [{seq, envelope}], next_since}` (§4.4) |
| `GET /v1/aliases/{id}/events?since=` | OwnerAlias/Device | SSE stream (§4.4) |
| `POST /v1/aliases/{id}/grants` | OwnerAlias | dCBOR `Grant` → 201 (idempotent 200, §5) |
| `POST /v1/aliases/{id}/revocations` | OwnerAlias | dCBOR `Revocation` → 201 (idempotent 200, §5) |
| `GET /v1/aliases/{id}/usage` | OwnerAlias/Device | → 200 JSON usage (§4.5) |
| `POST /v1/aliases/{id}/legacy-allowlist` | OwnerAlias | Reserved (Phase 6, ADR-0004); relays MAY answer 501 |
| `POST /v1/blobs/{blob_id}` | Uploader | raw ciphertext (§6) → 201 `{blob_id, size, expires_at}` |
| `GET /v1/blobs/{blob_id}` | OwnerAlias/Device of the referencing alias, or Uploader | → 200 ciphertext bytes |
| `DELETE /v1/aliases/{id}` | OwnerAlias | → 202; §6 tombstone |

### 4.1 Alias registration and policy publication

- Registration body is the initial `AliasPolicy` (RFC-0001) with
  `policy_serial = 1` (registrations with any other serial are rejected
  `conflict`). The relay validates schemas, the alias-key signature,
  `domain`/`relay_url` matching its own host, a non-empty device list and
  category/admission validity. The alias signing key is **trust-on-first-
  use**, anchored by the domain's TLS identity and any operator invite
  (§8); it can never be rotated — key rotation means a new alias
  (RFC-0001). If the relay is invite-only, `POST /v1/aliases?invite=<token>`
  is additionally required (`invite_required` / `invite_invalid`, 403).
- Policy updates require `policy_serial` strictly greater than stored
  (else `conflict`), the same `sign_pub` as registered, and the same
  domain/relay checks. Updates are atomic: readers see old or new, never a
  mixture.
- Grant registration validates the grant exactly as RFC-0002 §3.1 (minus
  quota counters, which start at zero) and stores the parsed fields plus
  the raw document for relay-side checks.

### 4.2 Proof-of-work challenges (contact requests)

`POST /v1/aliases/{id}/admission/challenge` (public, rate-limited per IP
prefix and per alias) issues a challenge for aliases in
`contact_requests` mode, or delegates to the extension in `extension` mode
(§5). PoW challenges are 32 random bytes (`challenge_id`, returned in
base32 text), stored server-side with the alias, difficulty and expiry
(≤ 10 minutes). Difficulty comes from the policy's
`admission.pow_difficulty` when present, else relay configuration.

A solution is a `uint64 nonce` such that

```
SHA-256(challenge_id || alias_id || nonce_be64) has >= difficulty leading zero bits
```

where the concatenation uses the raw bytes. Solutions are single-use: the
relay marks the challenge used in the same transaction that accepts the
message (§4.3).

### 4.3 Message submission

Body is a dCBOR wrapper map `{"envelope": bytes, "pow_solution": uint opt}`.
For `"message"` envelopes the RFC 9421 signature is by the grantee key and
`pow_solution` MUST be absent; for `"contact_request"` there is no identity
signature and `pow_solution` is REQUIRED (or the extension proof, §5).

Processing order (one transaction where marked):

1. Strict-parse and schema-check the envelope (RFC-0002 profile,
   RFC-0003); frame and endpoint body caps → `payload_too_large`.
2. Alias exists? Policy active? (`alias_not_found` /
   `alias_disabled`).
3. **Idempotency first**: if `(alias_id, message_id)` exists with identical
   envelope hash, return the original 202 result without counting again;
   same id with different bytes → `conflict`.
4. `kind = "message"`: load the registered grant by `grant_id`; validate
   per RFC-0002 §3.1 including attestation (§4.1 of RFC-0002), revocation,
   and — atomically — quota/rate counters. Assigned space is the grant
   category, except legacy-bridge mail follows RFC-0002 §5 (the relay
   checks the delegation hash against the grant's allowlist and the
   provenance auth tokens; default threshold: `dmarc = pass` and
   (`spf = pass` or `dkim = pass`), otherwise Quarantine).
5. `kind = "contact_request"`: policy mode must be `contact_requests`
   (`grants_only` → `admission_required`); verify and consume the challenge
   (§4.2); apply IP/prefix and alias rate limits. Assigned space is always
   Quarantine.
6. Every `clear_header.blobs` id MUST exist as an uploaded blob whose
   uploader key equals the envelope sender key (or the owner), else
   `blob_not_found`. Associate blobs with the message.
7. Store the message (`queued`) and return 202 with the assigned `space`.

### 4.4 Inbox and events

- `GET inbox` returns envelopes in ascending server-assigned `seq` order
  (per-alias `uint64`, starting at 1). `since` is the last seen `seq`
  (default 0); `limit` defaults to 100, maximum 1000. Fetching with a
  device key records that device's progress (see delivery, §6).
- `GET events` is Server-Sent Events carrying only
  `{"type": "new_message", "alias_id": …, "seq": …}` JSON data lines (never
  envelope content), resumable via `since` / `Last-Event-ID`, with
  heartbeat comments. Clients still pull from `inbox`; events are a
  wake-up signal only.

### 4.5 Usage

`GET usage` returns JSON such as
`{"alias_id": …, "grants": [{"grant_id": …, "category": …, "revoked": bool,
"period_start": uint, "count": uint, "max_messages": uint,
"remaining_in_period": uint, "not_after": uint}], …}` field names here are
normative for v1 clients in `selo-proto`.

## 5. Admission engine and extensions

The relay decides admission through one interface (Rust trait in
`selod`; other implementations mirror the semantics):

```rust
pub trait AdmissionProvider: Send + Sync {
    fn id(&self) -> &str;
    fn decide(&self, ctx: &AdmissionContext,
              envelope: &ClearHeader) -> Result<AdmissionDecision, AdmissionError>;
}

pub enum AdmissionDecision {
    Accept { space: Space },
    Challenge(Challenge),
    Reject(AdmissionError),
}
```

Built-in providers are `grants` and `contact_requests` (§4.3). An alias in
`extension` mode names `admission.extension_id`; if no provider with that
id is installed the relay answers `extension_required` (409) — it does not
silently fall back to PoW. Extensions MAY expose their own endpoints under
`/v1/ext/{extension_id}/…` and answer `402` with their challenge data
(e.g. postage, RFC-0005); extension acceptance in v1 lands in Quarantine
only — extensions cannot mint grants or choose categories. The reference
relay ships **no** payment extension and handles no money (ADR-0003);
provider state is opaque per-alias storage (`extension_state`).

## 6. Storage, delivery and lifecycle

- Envelopes are stored in Postgres or the object store by size (relay
  threshold); blobs in S3/MinIO or encrypted local disk. The relay stores
  ciphertext only.
- Message state: `queued → available → delivered → deleted`. A message is
  delivered when every device in `recipients` (RFC-0003) that is *still* in
  the current policy has fetched past its `seq` via `inbox`; the janitor
  then deletes envelope and blobs. Effective expiry is
  `min(header expires_at, relay TTL)` (default TTL 30 days); expiry deletes
  undelivered mail the same way.
- Orphan blobs (uploaded, never referenced) expire after a short upload TTL
  (default 24 h, relay-configurable); per-key and per-IP blob quotas apply
  regardless of alias.
- `DELETE /v1/aliases/{id}` (OwnerAlias) disables the alias immediately,
  hard-deletes content through the janitor, and retains only a tombstone
  `(alias_id, sign_pub hash)` so the same alias id+key cannot silently
  re-register. Policy GETs after hard deletion return `alias_not_found`.

## 7. Typed errors

Body: `{"code": string, "message": string, "details": object opt}` —
messages are generic and leak no secrets or internals.

| Code | HTTP | When |
| ---- | ---- | ---- |
| `authentication_failed` | 401 | RFC 9421 verification, keyid, nonce or digest failure |
| `alias_not_found` | 404 | unknown alias id |
| `alias_disabled` | 409 | policy `state = disabled` (or deletion in progress) |
| `invite_required` / `invite_invalid` | 403 | invite-only registration (§4.1) |
| `admission_required` | 409 | contact request to a `grants_only` alias; missing challenge |
| `pow_invalid` / `pow_expired` | 403 / 410 | bad or stale/used proof of work (§4.2) |
| `rate_limited` | 429 | IP/prefix, key or alias limits (`Retry-After` set) |
| `grant_invalid` | 403 | signature, schema, attestation or policy mismatch |
| `grant_expired` | 403 | outside the grant validity window |
| `grant_revoked` | 403 | revoked grant (RFC-0002 §7) |
| `quota_exceeded` | 429 | period or rolling-day quota exhausted (`details.reset_at`) |
| `category_not_allowed` | 403 | grant category not in the policy |
| `payload_too_large` | 413 | envelope, content or blob over policy/relay caps |
| `blob_not_found` | 404 | referenced blob missing, expired or wrong uploader |
| `conflict` | 409 | serial/message/blob id reuse with different content |
| `extension_required` | 409 | alias requires an uninstalled extension (§5) |
| `extension_error` | 502 | extension provider failure |

## 8. Abuse surface (relay obligations)

Registration is invite-gated or otherwise rate-limited by operator
configuration; challenges, blob uploads and contact requests are rate
limited per IP prefix, per key and per alias before any expensive work.
The relay performs no per-alias labeled metrics, truncates ids in logs,
and never logs envelope contents (it has none in cleartext anyway).
Operators document retention of any backups; backups, if taken, are
encrypted at rest.

## 9. Test vectors and conformance tests

Implementation MUST NOT begin before vectors exist in
`tests/vectors/rfc0004-relay-api.json` (test-only keys clearly marked):

1. **RFC 9421**: fixed key/date/nonce/body → exact signature base string
   and signature; expired `created`, reused nonce, wrong `keyid` and body
   tampering MUST be rejected (test the `selo-relay` verifier directly).
2. **PoW**: fixed challenge/alias → a valid solution nonce at a small test
   difficulty, and invalid solutions at each bit boundary.
3. **Idempotency sequences** (integration): duplicate message submission
   (same bytes → one quota increment, two 202s; different bytes → 409);
   challenge single-use under concurrent submissions; serial conflict on
   policy publish.
4. **Error mapping**: each §7 code produced by its scenario in a relay
   integration test against a throwaway database.

## 10. Security considerations

- Signature freshness (created/expires/nonce) is the replay defense;
  relays MUST NOT accept clock-skew beyond §3 and MUST treat the nonce
  store as authoritative for the acceptance window.
- OwnerDevice keys can read but not administer: policy publication, grant
  registration/revocation and alias deletion require the alias key, so a
  stolen device key cannot mint permissions.
- Quota and challenge consumption are transactional (§4.3): concurrent
  retries cannot double-spend quota or reuse a proof of work.
- The relay is untrusted for content and sender identity claims: clients
  re-verify policies, grants, provenance and envelope signatures locally
  (RFC-0001–0003) and treat relay-assigned spaces as advisory.
- Invite tokens and extension state are operator secrets: store hashes,
  never plaintext tokens, and do not echo them in errors.

## 11. Compatibility and agility

`/v1` is the only API version in this RFC; new endpoints are additive,
breaking changes require `/v2`. Unknown JSON fields in requests are ignored
except in signed objects, where RFC-0002's strict schema applies.
Federation (Phase 7) will add relay-to-relay trust and delivery as a new
RFC; nothing in v1 precludes it (aliases are domain-addressed, and remote
relays only ever carry ciphertext).

## 12. Open questions

1. Invite issuance UX/operator tooling (out of band by design); confirm
   the `?invite=` carriage is acceptable or move it to a header.
2. `events`: SSE as primary with long-poll fallback — confirm clients'
   needs before implementing the fallback.
3. `usage` JSON: freeze field names with `selo-proto` before first client.
4. `/legacy-allowlist` (Phase 6): endpoint semantics deferred to
   MIGRATION.md/its future RFC; v1 stub behavior (501) to confirm.
5. Extension `Challenge` payload shape (opaque bytes vs. structured map),
   how its proof rides in the §4.3 submission wrapper, and the exact `402`
   body: fix with RFC-0005.
