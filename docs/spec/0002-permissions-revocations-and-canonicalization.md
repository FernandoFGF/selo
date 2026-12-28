# RFC-0002 — Permissions, Revocations and Canonicalization

- Status: Draft
- Date: 2026-12-28
- Related: RFC-0001 (identity, `DeviceCert`, `AliasPolicy`), RFC-0003
  (envelopes), RFC-0004 (relay API and errors), ADR-0003 (payments
  extension), ADR-0004 (migration by layers), ARCHITECTURE.md §3.3, §4.3–4.4

## Motivation

Two things must be byte-exact across implementations for SELO to interoperate
safely: (1) the canonical serialization that every signature and identifier
covers, and (2) the permission object that lets a sender deliver into an
alias space — and its revocation. This RFC defines the SELO canonicalization
profile (deterministic CBOR, "dCBOR"), the signing-context discipline, the
`Grant` object with quota and domain-attestation semantics, and the
`Revocation` object. A grant is **not** a bearer token: it is bound to the
grantee's key, which signs every delivery (RFC-0004).

## 1. SELO canonical serialization profile v1

Signed objects are CBOR maps with text keys, encoded under this profile.
The profile is RFC 8949 **Core Deterministic Encoding** (CDE, §4.2) plus the
dCBOR application restrictions (draft-mcnally-deterministic-cbor-12).
Implementations live in `selo-core`; no custom cryptography or serialization
formats are permitted.

### 1.1 Base rules (CDE)

Encoders MUST:

1. Use shortest-form encoding for integers, lengths and tags.
2. Use definite-length strings, arrays and maps only (no indefinite `0x5f`,
   `0x7f`, `0x9f`, `0xbf` forms, no `break`).
3. Sort map keys by their encoded bytes, bytewise (shorter encoded key first
   when one is a prefix of the other — RFC 8949 §4.2.1).
4. For floating point (generic values only, §1.3): preferred (shortest)
   float encoding, with the canonical NaN `f9 7e 00`.

### 1.2 dCBOR restrictions (strict mode)

Decoders in strict mode — which is mandatory for signed objects — MUST
reject:

1. **Duplicate map keys**, including duplicates that arise only after
   numeric reduction (§1.3).
2. **Simple values** other than `false` (`f4`), `true` (`f5`) and `null`
   (`f6`). In particular `undefined` (`f7`) and unassigned simple values
   (`f8 xx`) are rejected.
3. **Non-NFC text**: every text string MUST be valid UTF-8 in Unicode
   Normalization Form C.
4. **Out-of-range integers**: integer values MUST lie in
   `[-2^63, 2^64 - 1]`. (Encodings of `-2^63 - 1` and below are rejected.)
5. **Tags**: signed objects in v1 use no CBOR tags; strict decoders reject
   any tag in a signed object.

### 1.3 Numbers

The v1 signed-object schemas in RFC-0001 and this RFC define **no float
fields** — timestamps, counters, quotas and sizes are integers. A conforming
v1 signed object MUST NOT contain a float. Generic dCBOR values (extension
`params`, RFC-0001) MAY contain floats, subject to dCBOR numeric reduction:
an integral float whose value lies in `[-2^63, 2^64 - 1]` MUST be encoded as
that integer (so `1.0` → `01`, `42.0` → `18 2a`, `-0.0` → `00`), and decoders
MUST reject non-reduced forms (e.g. `12.0` as `f9 4a 00`).

### 1.4 Validation method and limits

The reference validation procedure for any signed object is:
strict-decode, re-encode canonically, and require byte equality with the
input. This single check enforces §§1.1–1.3.

Decoders MUST enforce resource limits before allocating unbounded memory
(defaults: nesting depth ≤ 64, and a per-object byte cap configured by the
caller; the relay caps are in RFC-0004). Schemas are strict: unknown map keys
in a v1 object MUST be rejected (new fields require a new version).

## 2. Signing contexts and signed messages

Every signature covers `ASCII(context) || dCBOR(object without signature)`
with no separator, using Ed25519. Contexts are versioned, single-purpose
strings; a signature made for one context MUST NOT verify for another
(verifiers check the context expected for the object type — cross-protocol
confusion is a rejection).

| Context                  | Object         | Signer        | Defined in |
| ------------------------ | -------------- | ------------- | ---------- |
| `selo/device-cert/v1`    | `DeviceCert`   | root key      | RFC-0001   |
| `selo/policy/v1`         | `AliasPolicy`  | alias key     | RFC-0001   |
| `selo/grant/v1`          | `Grant`        | alias key     | this RFC   |
| `selo/revocation/v1`     | `Revocation`   | alias key     | this RFC   |
| `selo/envelope/v1`       | `Envelope`     | sender/grantee | RFC-0003  |
| `selo/bridge-legacy/v1`  | legacy provenance | bridge key | RFC-0003 / MIGRATION.md |

Extension contexts follow `selo/ext/<id>/v1` where `<id>` is lowercase
`[a-z0-9]` plus `.` and `-`, and are defined by the extension's own RFC
(initially none in the official app; ADR-0003).

## 3. `Grant` — permission

Context `selo/grant/v1`, signed by the alias signing key. The grant is not
secret — it may be handed to the grantee over any channel — but it is bound
to the grantee's key (§4), so leaking it does not enable sending.

| Field          | Type          | Meaning                                                                 |
| -------------- | ------------- | ----------------------------------------------------------------------- |
| `v`            | text          | `"selo/grant/v1"`                                                       |
| `grant_id`     | bytes (32)    | `SHA-256(dCBOR(object without signature))`                              |
| `alias_id`     | bytes (16)    | Destination alias (RFC-0001)                                            |
| `domain`       | text          | Authoritative relay domain of the alias                                 |
| `issuer_pub`   | bytes (32)    | Alias Ed25519 public key (verifies `signature`)                         |
| `grantee`      | map           | One of the variants in §4                                               |
| `category`     | text          | `"personal"`, `"documents"` or `"commercial"`                           |
| `constraints`  | map           | Quota and delegation constraints, see below                             |
| `not_before`   | uint          | Validity start (Unix seconds)                                           |
| `not_after`    | uint          | Validity end (Unix seconds)                                             |
| `relay`        | text          | `https` URL of the authoritative relay                                  |
| `label`        | text, opt.    | Human-readable purpose ("RS · purchases"); MAY be omitted or empty     |
| `signature`    | bytes (64)    | Alias Ed25519 signature over the signed message (§2)                    |

`constraints` fields:

| Field               | Type         | Required | Meaning                                                        |
| ------------------- | ------------ | -------- | -------------------------------------------------------------- |
| `max_messages`      | uint         | yes, ≥ 1 | Maximum accepted messages per quota period                     |
| `period_days`       | uint         | yes, ≥ 1 | Quota period length in days                                    |
| `rate_per_day`      | uint         | yes, ≥ 1 | Maximum accepted messages in any rolling 24 h window           |
| `max_message_bytes` | uint         | no       | Per-message size cap for this grant                            |
| `delegation`        | map          | bridge only | `{"legacy_senders": [text, …]}` allowlist of classic addresses |

Issuers SHOULD default validity (`not_after − not_before`) to between 90 and
365 days, renewable by issuing a new grant. Purpose-specific labels SHOULD
stay generic on the wire (see §8).

### 3.1 Validation (relay and client, defense in depth)

A validator MUST reject the grant (error codes in §6) unless all hold:

1. `signature` verifies with `issuer_pub` under `selo/grant/v1`, and
   `grant_id` recomputes from the received bytes.
2. `issuer_pub`, `alias_id` and `domain` match the current signed
   `AliasPolicy` for the alias (RFC-0001), the policy is `"active"`, and
   `relay` matches the policy's relay/domain.
3. `category` is listed in the policy's `accepted_categories`.
4. `not_before < not_after`, and the current time is within
   `[not_before, not_after]`. Validators MAY tolerate up to 300 s of clock
   skew before `not_before`; skew MUST NOT extend `not_after`.
5. Constraints are sane: each required counter ≥ 1; `delegation` is present
   only when `grantee.kind = "bridge"` (§5); every `legacy_senders` entry is
   a syntactically valid lowercase email address.
6. The grant is not revoked (§7) — checked by relay **and** client, so a
   revoked grant is dropped client-side even if a relay accepted it.

### 3.2 Quota semantics

- **Period**: `period_len = period_days × 86400` seconds, anchored at
  `not_before`. The period index at time `t` (for `t ≥ not_before`) is
  `floor((t − not_before) / period_len)`. Counters are keyed by
  `(grant_id, period_index)` in the authoritative relay.
- **Rate**: `rate_per_day` counts accepted messages with relay timestamps in
  the rolling window `(t − 86400, t]`.
- **Acceptance**: a delivery is accepted iff the period counter is below
  `max_messages`, the rolling-day counter is below `rate_per_day`, and (if
  present) the message size is ≤ `max_message_bytes`. The check and the
  increments are one atomic operation in the relay (RFC-0004) — no
  check-then-count race.
- **Renewal**: issue a new grant (new `grant_id`) overlapping the old
  validity, then revoke the old one (§7).

## 4. Grantee binding and domain attestation

`grantee` is one of:

- `{"kind": "key", "pub": bytes32}` — an individual's Ed25519 key. Every
  delivery MUST be signed (RFC 9421, RFC-0004) with the matching private key.
- `{"kind": "domain", "domain": text, "key": bytes32}` — a brand/domain.
  The key MUST currently be attested for that domain (§4.1), and deliveries
  are signed with it. One domain may receive several grants (per purpose,
  category, quota) — revoking one does not affect the others.
- `{"kind": "bridge", "domain": text, "key": bytes32}` — a legacy bridge.
  Same attestation as `domain`, plus the delegation rules in §5.

### 4.1 Domain attestation (`_selo.<domain>` TXT)

The domain publishes one or more TXT records at `_selo.<domain>`:

```
v=selo; key=<base32>; relay=<https-url>
```

Grammar (v1): exactly the fields `v`, `key`, `relay` in this order, joined
by `"; "`. `key` is the 32-byte Ed25519 public key in lowercase base32
without padding (52 characters). `relay` is the authoritative relay URL and
MUST equal the grant's `relay`. During key rotation two records MAY be
published; a validator accepts the grant if *any* current record matches
(`key` and `relay`). Records are cached no longer than their DNS TTL, capped
at 3600 s. Attestation is DNS-only in v1 (no HTTP well-known file).

Note the limit of rotation: publishing a new key does not invalidate grants
already issued to the old key. If a domain key is compromised, the alias
owner must revoke each affected grant (§7).

## 5. Delegated bridge grants

A `kind = "bridge"` grant with `constraints.delegation.legacy_senders`
authorizes that bridge — and only that bridge — to admit classic email from
the listed senders. Per ADR-0004/MIGRATION.md:

- Without a matching delegation (or a reply window, MIGRATION.md), legacy
  mail always lands in Quarantine, stamped "via bridge".
- With a matching allowlist entry *and* acceptable legacy authentication
  results (SPF/DKIM/DMARC evaluated by the bridge and carried in the
  envelope provenance, RFC-0003), the bridge may deliver directly into the
  grant's `category` — still always displayed as "via bridge".
- Delegation NEVER bypasses a `"grants_only"` alias without an allowlist
  match, and revoking the grant (§7) revokes the delegation immediately.

## 6. Error codes (this RFC's surface; mapping in RFC-0004)

`grant_invalid` (signature, id, schema or policy mismatch), `grant_expired`
(outside validity window), `grant_revoked` (§7), `quota_exceeded` (period or
rolling-day counter exhausted), `category_not_allowed`,
`payload_too_large` (`max_message_bytes`), `rate_limited` (relay-level
limits independent of the grant). Errors carry no secret or internal detail
to the sender.

## 7. `Revocation`

Context `selo/revocation/v1`, signed by the alias key. Idempotent: receiving
the same revocation twice changes nothing.

| Field        | Type          | Meaning                                             |
| ------------ | ------------- | --------------------------------------------------- |
| `v`          | text          | `"selo/revocation/v1"`                              |
| `alias_id`   | bytes (16)    | Alias that issued the grant                         |
| `grant_id`   | bytes (32)    | Grant being revoked                                 |
| `revoked_at` | uint          | Revocation time (Unix seconds)                      |
| `reason`     | text, opt.    | Free text (e.g. `"compromised"`, `"user-request"`)  |
| `signature`  | bytes (64)    | Alias Ed25519 signature over the signed message      |

Semantics: effective from `revoked_at`; the owner publishes it to the
authoritative relay and to their devices. The relay MUST reject deliveries
under a revoked grant (`grant_revoked`) under the same atomic check as §3.2,
and clients MUST drop messages under a revoked grant locally even if a relay
accepted them. Already-delivered messages are not recalled (relay-side
deletion of undelivered envelopes is RFC-0004).

## 8. Security and privacy considerations

- **Canonicalization attacks**: duplicate keys, non-minimal encodings,
  non-NFC text and float equivalences are all rejected by the
  decode → re-encode → byte-compare rule (§1.4); there is no second
  accepted spelling of a signed object.
- **Context confusion**: a signature valid for one object type must never
  verify for another; verifiers always supply the expected context (§2).
- **Grant leakage**: grants may be logged by relays in the exercise of
  quota accounting; they reveal the grantee key and category. The `label`
  field therefore SHOULD be generic or omitted on the wire — specific
  purpose labels belong in the owner's local client metadata.
- **Revocation privacy**: the authoritative relay necessarily learns which
  `grant_id`s are revoked (and when); no content is exposed.
- **Clocks**: quota/expiry decisions use the relay's clock; clients display
  remaining quota from relay counters. The 300 s pre-validity skew (§3.1)
  must never be applied after `not_after`.
- **Domain attestation**: security rests on DNS control of
  `_selo.<domain>`; validators MUST use authenticated resolution as provided
  by the platform resolver and MUST NOT fall back to accepting an
  unattested key.

## 9. Test vectors

Implementation MUST NOT begin before vectors exist in
`tests/vectors/rfc0002-canonical-grants.json` (test-only keys clearly
marked). Required cases:

1. **Profile encodings**: canonical bytes for maps with unsorted insertion
   order (keys sort by encoded form); shortest-form integers at every
   width boundary.
2. **Profile rejections**: non-minimal integer (`18 05`), indefinite-length
   array (`9f … ff`), unsorted map keys, duplicate map keys, `undefined`
   (`f7`), non-NFC text (decomposed `é` = `63 65 cc 81`), integer
   `-2^63 − 1` (`3b 80 00 …`), non-reduced generic float (`12.0` as
   `f9 4a 00`), non-canonical NaN (`fb 7f f9 10 …`).
3. **Grant**: fixed test alias key → exact grant bytes and `grant_id`;
   tampered field, wrong context (`selo/policy/v1` signature presented as
   grant) and unknown extra key MUST be rejected.
4. **Validation matrix**: expired / not-yet-valid (including the 300 s skew
   boundary), category not in policy, issuer/relay mismatch, delegation on
   a non-bridge grant.
5. **Quota boundaries**: period rollover exactly at
   `not_before + period_len`; `max_messages` exhaustion; rolling
   `rate_per_day` window edge timestamps.
6. **Domain attestation**: valid TXT; two-record rotation; relay mismatch
   and malformed records rejected.
7. **Revocation**: sign/verify, `grant_id` binding, duplicate delivery
   idempotent.

## 10. Compatibility and agility

New object versions use new contexts (`…/v2`); v1 readers MUST reject
unknown versions and unknown fields. Extensions sign only under
`selo/ext/<id>/v1` contexts (§2) and define their own objects; they inherit
this canonicalization profile wholesale.

## 11. Open questions

1. `label` on the wire: keep as optional/generic (this draft) or move it to
   local-only metadata entirely? Confirm against ARCHITECTURE.md §4.3.
2. `rate_per_day` as a rolling 24 h window (this draft) vs. anchored
   calendar days aligned with the quota period.
3. Maximum grant validity: guidance only (90–365 days, §3), or a hard cap
   enforced by clients/relays?
4. Clock-skew allowance of 300 s before `not_before` (§3.1): confirm value.
5. Legacy authentication threshold for §5 (which SPF/DKIM/DMARC outcomes
   suffice): defined with the bridge in RFC-0003/MIGRATION.md.
