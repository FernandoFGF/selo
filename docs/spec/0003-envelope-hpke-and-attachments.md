# RFC-0003 — Envelope, HPKE Encryption and Attachments

- Status: Draft
- Date: 2026-12-28
- Related: RFC-0001 (identity, devices, `AliasPolicy`), RFC-0002
  (canonicalization, `Grant`, errors), RFC-0004 (relay API, blobs endpoints),
  ADR-0003 (extension admission), ADR-0004 (legacy bridge),
  MIGRATION.md (legacy provenance, reply windows), ARCHITECTURE.md §4.5–4.7

## Motivation

The envelope is the only message format in SELO. It separates a small clear
header (what the relay needs to route, quota-check and expire the message)
from an encrypted payload (sender, subject, body, attachment references),
while the content key is wrapped separately to each of the recipient's
active devices with HPKE. This RFC pins the exact envelope and payload
schemas, the HPKE suite and info/AAD construction, sender-signature rules,
attachment blob encryption, and legacy-bridge provenance. Group messaging
via MLS is future work and out of scope.

## 1. Envelope wire format

The envelope is one dCBOR map (profile: RFC-0002 §1) with text keys:

| Field       | Type        | Meaning                                                        |
| ----------- | ----------- | -------------------------------------------------------------- |
| `v`         | text        | `"selo/envelope/v1"` (context, §2)                             |
| `clear_header` | map      | Relay-visible header, §1.1                                     |
| `ciphertext`| bytes       | XChaCha20-Poly1305 encryption of the payload (§3)               |
| `recipients`| array       | HPKE wraps of the content key, §3.2                            |
| `signatures`| map         | `{sender: bytes64}` when present (§4); no other keys in v1     |

### 1.1 `clear_header`

Visible to the relay — keep it minimal. Exactly these keys (optional ones
marked):

| Field         | Type       | Meaning                                                          |
| ------------- | ---------- | ---------------------------------------------------------------- |
| `v`           | text       | `"selo/envelope/v1"`                                             |
| `message_id`  | bytes (16) | Random per sender; uniqueness scope `(alias_id, message_id)` on the relay (idempotent retries: RFC-0004) |
| `alias_id`    | bytes (16) | Recipient alias (RFC-0001)                                       |
| `domain`      | text       | Authoritative relay domain                                       |
| `created_at`  | uint       | Sender creation time (Unix seconds)                              |
| `expires_at`  | uint, opt. | Sender-requested expiry; effective expiry is the earlier of this and the relay TTL (RFC-0004) |
| `kind`        | text       | `"message"` or `"contact_request"`                               |
| `content_size`| uint       | `len(ciphertext)`; validators MUST check equality              |
| `grant_id`    | bytes (32), opt. | Present iff `kind = "message"` under a grant (RFC-0002)   |
| `provenance`  | map, opt.  | §5; absent ≡ `{"kind": "native"}`                               |
| `admission`   | map, opt.  | Contact requests only: `{"challenge_id": bytes32}` (RFC-0004) |
| `blobs`       | array of bytes (32) | `blob_id`s of attachments (§6); empty for contact requests |

Size enforcement uses `content_size`: policy `max_message_bytes` caps it for
`"message"`, policy `contact_request_max_bytes` caps it for
`"contact_request"` (RFC-0001). The relay-assigned space (category or
Quarantine) is **not** in the header — it is derived by the relay/client from
the grant or contact-request rules (§7) and never trusted from the sender.

### 1.2 Payload (plaintext, after decryption)

One dCBOR map, visible only to the recipient's devices:

| Field              | Type          | Meaning                                                       |
| ------------------ | ------------- | ------------------------------------------------------------- |
| `sender`           | map           | §4.1                                                          |
| `subject`          | text          | May be empty                                                  |
| `text`             | text          | Plain-text body                                               |
| `html_sanitized`   | text, opt.    | Sanitized HTML alternative; rendered with no scripts, remote resources or navigation (ARCHITECTURE §7.3) |
| `attachments`      | array         | §6; MUST be empty for contact requests                        |
| `thread_id`        | bytes (16), opt. | Client-generated thread identifier                         |
| `reply_to`         | bytes (16), opt. | `message_id` being replied to                              |
| `created_at`       | uint          | Payload creation time (Unix seconds)                          |
| `legacy`           | map, opt.     | Classic-mail data for bridge deliveries, §5                   |

## 2. Suites and contexts (v1, fixed)

- **Content encryption**: XChaCha20-Poly1305 (24-byte nonce, 16-byte tag
  appended to the ciphertext).
- **Key wrapping**: HPKE (RFC 9180) base mode, suite
  `DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305`
  (kem_id `0x0020`, kdf_id `0x0001`, aead_id `0x0003`), one wrap per active
  recipient device from the current `AliasPolicy` (RFC-0001).
- **Envelope signature context**: `selo/envelope/v1` (§4). Bridge
  provenance uses `selo/bridge-legacy/v1` (§5).
- The `v` in the envelope and header pins these choices; a new suite is a
  new context version (`…/v2`), never negotiated in-band by the relay.

## 3. Encryption construction

### 3.1 Content encryption

1. `content_key`: 32 random bytes (OS CSPRNG), used for this envelope only.
2. `nonce`: 24 random bytes. (Key reuse across envelopes never happens, so
   random nonces cannot collide in practice.)
3. AAD = `dCBOR(clear_header)` — the exact header bytes. Any relay-side
   tampering with the header breaks decryption.
4. `ciphertext = XChaCha20-Poly1305(content_key, nonce, AAD, dCBOR(payload))`.

The envelope carries no separate nonce field: HPKE protects
`nonce || content_key` (56 bytes) per recipient (§3.2), and the recipient
splits it after opening. The content key appears nowhere else.

### 3.2 HPKE key wrapping (per recipient device)

For each device in the current `AliasPolicy.devices` (in policy order):

1. `info = ASCII("selo/hpke-info/v1") || alias_id (16) || message_id (16)`.
2. `aad = ""` (empty). Header binding is provided by the content AEAD AAD.
3. `(kem_ct, ct) = HPKE.SealBase(enc_pub_device, info, aad, nonce||content_key)`.
4. Append `{"device_id": bytes16, "kem_ct": bytes, "ct": bytes}` to
   `recipients`. `kem_ct` is 32 bytes for X25519.

A recipient device opens entries whose `device_id` matches its own, derives
`nonce||content_key`, then decrypts §3.1 with AAD = received
`dCBOR(clear_header)`. Duplicate `device_id` entries MUST be rejected by
clients. Devices added to the policy *after* sealing cannot read the
message (no relay-side re-wrapping, by design); a device removed after
sealing but present at sealing retains its copy.

## 4. Sender identity and signatures

### 4.1 Payload `sender`

One of (display strings are claims unless a signature verifies, §4.2):

- `{"kind": "key", "pub": bytes32, "display": text opt}` — SELO individual
- `{"kind": "domain", "domain": text, "key": bytes32, "display": text opt}` — brand/domain (key attested per RFC-0002 §4.1)
- `{"kind": "bridge", "domain": text, "key": bytes32}` — legacy bridge (§5)
- `{"kind": "declared", "address": text, "display": text opt}` — unverified claim, contact requests only

### 4.2 `signatures.sender`

Ed25519 signature by the sender/grantee key over:

```
ASCII("selo/envelope/v1") || dCBOR(clear_header) || ciphertext
```

- `kind = "message"`: REQUIRED. The signing key MUST match the grant's
  grantee key (RFC-0002 §4); clients verify against the grant and display
  the verified identity kind, never the payload `sender` alone.
- `kind = "contact_request"`: OPTIONAL. If present, the key in a
  `key`/`domain` payload sender MUST verify it, upgrading the badge from
  "Unknown" to the verified kind. If absent, the sender is displayed as
  declared/unverified.
- The RFC 9421 request signature is transport-level (verified by the relay
  at receipt, RFC-0004) and is **not** persisted in the envelope; there is
  no `signatures.request` field in v1.

## 5. Legacy-bridge provenance

For mail converted by a bridge (`selo-bridge`, ADR-0004):

- `clear_header.provenance = {"kind": "legacy_bridge", "bridge_domain": text,
  "legacy_from_hash": bytes32, "auth_results": map, "signature": bytes64}`
  where `legacy_from_hash = SHA-256(ASCII(lowercase(trimmed legacy From
  mailbox)))`, and `auth_results = {"spf": tok, "dkim": tok, "dmarc": tok}`
  with `tok ∈ {"pass","fail","neutral","none","softfail","temperror","permerror"}`.
- `signature` is the bridge key's Ed25519 signature under
  `selo/bridge-legacy/v1` over `dCBOR(provenance without signature)`.
- Payload `legacy = {"from": text, "reply_window_until": uint opt}` carries
  the original address (visible only to the recipient) and the optional
  reply-window end (Unix seconds; MIGRATION.md).
- Classification follows RFC-0002 §5: Quarantine by default; direct delivery
  into the delegation grant's category only with an allowlist match and
  acceptable auth results. The UI always badges these "via bridge", and the
  badge comes from verified provenance, never from payload claims.

## 6. Attachments and blobs

Attachments are encrypted separately as blobs; only references travel inside
the payload (this is what lets a sender upload large files without
re-encrypting per device).

1. For each file: `blob_key` = 32 random bytes, `blob_nonce` = 24 random
   bytes, `blob_id = SHA-256(plaintext)`, and
   `blob_ciphertext = XChaCha20-Poly1305(blob_key, blob_nonce, AAD = blob_id, plaintext)`.
2. The sender uploads `blob_ciphertext` (RFC-0004 `POST /v1/blobs`) to the
   recipient's authoritative relay and receives a storage reference. The
   relay stores `SHA-256(blob_ciphertext)` for storage integrity and the
   ciphertext length; uploads are authorized like deliveries (grant key,
   domain key, bridge key or the owner) and capped by the policy's
   `max_attachment_bytes` (per-attachment plaintext size in v1).
3. Payload `attachments[]` entries:
   `{"blob_id": bytes32, "filename": text, "media_type": text,
   "size": uint (plaintext), "key": bytes32, "nonce": bytes24}`.
   `key`/`nonce` ride inside the encrypted payload, so only recipient
   devices can fetch and decrypt the blob. `clear_header.blobs` lists the
   same `blob_id`s (order-insensitive set equality is checked by clients
   after decryption; the relay checks duplicates and counts only).
4. Recipients download by `blob_id`, decrypt, and MUST verify
   `SHA-256(plaintext) = blob_id` and `len = size` before display.
   Filenames and media types are untrusted input: strip path separators and
   controls, never execute, open only in the isolated viewer.
5. Blobs follow the envelope TTL (§7) and the alias storage quota (RFC-0004).

## 7. Contact requests, classification and retention

- `"contact_request"`: payload minimal (declared sender, subject, short
  text, no attachments), `admission.challenge_id` present in grants_only-
  exempt policy modes (RFC-0004 PoW flow), no `grant_id`. Always classified
  into Quarantine by the relay; the recipient accepts (choosing a category
  and issuing a `Grant` to a native SELO sender), blocks or deletes it.
- `"message"`: classified into the grant's `category` iff the grant fully
  validates (RFC-0002 §3.1) — except legacy-bridge mail, which follows
  RFC-0002 §5. Classification is recomputed client-side after decryption;
  the client MUST NOT trust a relay-assigned space blindly (defense in
  depth, AGENTS.md invariant 4).
- **Retention**: the relay deletes the envelope once delivery is confirmed
  to all devices active at sealing time, or at effective expiry (default
  TTL 30 days, RFC-0004). Blobs share the envelope's TTL.

Receiving pipeline (normative order): fetch and verify `AliasPolicy` →
select own `recipients` entry → HPKE open → content AEAD open (AAD check) →
sender-signature verification → grant/provenance validation → strict payload
schema check → attachment hash checks → classification.

## 8. Test vectors

Implementation MUST NOT begin before vectors exist in
`tests/vectors/rfc0003-envelope.json` (test-only keys clearly marked),
cross-checked against RFC 9180 (HPKE suite above), RFC 8439 and the
XChaCha20-Poly1305 draft constructions:

1. HPKE base-mode seal/open for the v1 suite (recipient test keypair),
   info/AAD as in §3.2; wrong-device open MUST fail.
2. Composed envelope: fixed payload/header/recipient set → exact
   `ciphertext` and `recipients` bytes (with test randomness pinned by the
   vector file's seeds); full decrypt round-trip.
3. Tamper cases: flipped header byte (AAD failure), flipped ciphertext byte,
   swapped `recipients` entries, bad sender signature, contact request
   carrying attachments (client-side schema rejection).
4. Blob: fixed plaintext/key/nonce → expected ciphertext and `blob_id`;
   corrupted blob MUST fail the SHA-256 check after decryption.
5. Legacy provenance: sign/verify, wrong bridge key and auth-result token
   outside the enum MUST be rejected.

## 9. Security and privacy considerations

- The relay sees: alias id, domain, timing, sizes, `kind`, `grant_id`,
  `blob_id`s and their sizes, and recipient device ids. Subject, sender
  display, body, filenames and attachment contents are ciphertext to it.
  This metadata floor is inherent to store-and-forward; padding and batching
  are relay/transport concerns (RFC-0004), not envelope fields in v1.
- HPKE wraps are not forward-secret against a device key compromise after
  the fact: anyone who later obtains a recipient device's X25519 private key
  can open retained wraps. Device-key rotation (§RFC-0001) bounds exposure
  to messages sealed for that device.
- A malicious relay can delete, delay or reorder envelopes (availability),
  but cannot read, forge sender signatures, or redirect content keys
  (§3) — detection is via missing mail, not cryptography.
- Payload `sender` claims are display-only until verified (§4.2); clients
  MUST render identity badges from verified keys/grants/provenance.
- HTML is sanitized at send time (`html_sanitized`) and rendered sandboxed
  without scripts or remote loads; attachments open only in the isolated
  viewer (ARCHITECTURE §7.3).

## 10. Compatibility and agility

The suite is pinned by `selo/envelope/v1`; hybrid post-quantum KEMs or MLS
groups (ARCHITECTURE §4.5) arrive as `v2` contexts with new `recipients`
shapes. Unknown envelope fields MUST be rejected by v1 clients. Extension
admission (ADR-0003) changes *whether* a contact request is accepted
(RFC-0004), never this format.

## 11. Open questions

1. `signatures.request` from ARCHITECTURE §4.5: resolved here as
   transport-only (RFC-0004), not stored. Confirm before acceptance.
2. `max_attachment_bytes`: per-attachment (this draft) vs. per-message
   total — confirm in RFC-0004 relay limits.
3. Effective expiry: `min(sender expires_at, relay TTL)` (this draft) —
   confirm relay configurability.
4. `reply_window_until` granularity and caps: see MIGRATION.md reply
   windows; confirm default (e.g. 14 days) with the bridge design.
5. `nonce||content_key` wrapped by HPKE (§3.1) vs. an explicit nonce field
   in `clear_header` — this draft wraps; confirm the smaller header wins.
