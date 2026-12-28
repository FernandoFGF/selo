# RFC-0001 — Identity, Devices and Aliases

- Status: Draft
- Date: 2026-12-28
- Related: ARCHITECTURE.md §3–§4, ADR-0002 (annex), RFC-0002 (dCBOR and signing
  inputs), RFC-0003 (envelopes), RFC-0004 (relay API)

## Motivation

Every SELO account has a single root identity that never leaves the user's
device, plus any number of independent aliases. Each alias has its own key
material and its own logical space, so compromise or revocation of one alias
does not affect the others. This RFC pins down the exact key derivation, the
address format, and the two signed objects that carry identity on the wire:
`DeviceCert` and `AliasPolicy`. It is the identity layer on which grants
(RFC-0002), envelopes (RFC-0003) and the relay API (RFC-0004) build.

Design invariants assumed here (AGENTS.md §Invariants 1, 2, 4, 6, 7):

1. The root seed never leaves the device and is never sent to a server.
2. Every alias has its own key material, derived with HKDF-SHA512 from the
   root seed under the context `selo/alias/v1`, and its own logical space.
3. The UI speaks of aliases, devices and spaces — never of private keys.

## Terminology

- **Root seed**: 256 bits of entropy generated with the OS CSPRNG, encoded as
  a 24-word BIP39 mnemonic.
- **Identity**: the pair (root signing key, `identity_id`) derived from the
  root seed. An identity may own many aliases and devices.
- **Alias**: one addressable inbox `<alias-id>@<relay-domain>` with its own
  signing key, owned by an identity.
- **Device**: one installation (desktop app, phone, CLI) with its own signing
  and encryption key pair, certified by the root key.

## Key hierarchy

```
Root seed (256-bit entropy, BIP39 24 words, never leaves the device)
|-- Root signing key (Ed25519) ........ certifies devices; minimal use
|-- Alias A (random 128-bit AliasId)
|   |-- Ed25519 (signing) .... signs AliasPolicy, Grant, Revocation
|   +-- X25519 (agreement) ... reference only; encryption uses device keys
|-- Alias B ...
+-- Device D: own Ed25519 + X25519, certified by the root key
```

### Root seed and mnemonic

1. Generate 32 bytes `E` with the OS CSPRNG (`getrandom` via the `rand` crate).
2. `mnemonic` = BIP39 encoding of `E` (24 words, English wordlist, no
   checksum variation). An optional passphrase `P` MAY be used; the default
   is the empty string.
3. `root_seed` = BIP39 seed (PBKDF2-HMAC-SHA512, 2048 iterations, salt
   `"mnemonic" || P`), 64 bytes. Restoring an identity requires the mnemonic
   **and the same passphrase**; the passphrase is never stored by the app.

### Root signing key

The root Ed25519 seed is the first 32 bytes of `root_seed`, used directly as
the Ed25519 secret seed (RFC 8032). The root key signs only `DeviceCert`
objects; day-to-day signing uses alias and device keys.

`identity_id = SHA-256(root_sign_pub)` (32 bytes). Clients pin
(`identity_id`, `root_sign_pub`) at pairing time; see §Device enrollment.

### Alias key derivation (normative)

For an alias with raw 16-byte `alias_id`:

```
salt       = ASCII("selo/alias/v1") || alias_id        (13 + 16 = 29 bytes)
prk        = HKDF-Extract(SHA-512, salt, root_seed)
okm        = HKDF-Expand(SHA-512, prk, info = "", L = 64)
sign_seed  = okm[0..32]      (Ed25519 secret seed of the alias)
agree_seed = okm[32..64]     (X25519 private key of the alias)
```

Restoring the root seed restores every alias key. The alias X25519 key is a
reference/agreement key only: message encryption in RFC-0003 wraps content
keys to the **device** X25519 keys published in `AliasPolicy`, never to the
alias X25519 key.

### Device keys

Each device generates its own Ed25519 and X25519 pairs with the OS CSPRNG and
stores the private keys in the platform keystore (§Local storage). Device
keys are **not** derived from the root seed: a recovered identity enrolls a
new device with fresh keys and publishes a new policy (§Recovery).

## Alias identifiers and addresses

- `alias_id`: 128 random bits from the OS CSPRNG, independent of the root
  seed (restoring the seed restores the keys for that id; ids themselves are
  generated at creation time and stored in the encrypted local metadata that
  backups carry).
- Textual form: RFC 4648 base32, lowercase, without padding — 26 characters
  for 16 bytes. Encoding is canonical: the 26th character encodes only the
  final 3 bits (zero-padded to 5), so its value MUST be a multiple of 4 —
  one of `a`, `e`, `i`, `m`, `q`, `u`, `y`, `4` (values 0, 4, 8, …, 28).
  Decoders MUST reject non-canonical encodings and uppercase.
- **Address**: `<alias-id>@<relay-domain>`, e.g.
  `kq3m…@relay.example`. The domain is the authoritative relay's DNS name
  (lowercase LDH / IDNA A-labels, no trailing dot in textual form). The
  domain identifies the relay; it carries no personal data. A user may use
  their own domain (BYOD) or a community relay — discovery is identical.
- The visible label ("Bank", "RS purchases") is local metadata only; it is
  never part of the address or of any signed object in this RFC.

## Signed objects

All signed objects are encoded in deterministic CBOR (dCBOR profile defined
in RFC-0002) as maps with text keys. The signed message is:

```
ASCII(context) || dCBOR(object without the `signature` field)
```

signatures are Ed25519 (64 bytes). Identifiers inside objects are raw byte
strings; base32 text forms are used only in addresses and URL path segments.
Timestamps are unsigned integer Unix seconds. `v` is the context string
itself, repeated as the first field for versioning.

### `DeviceCert` — context `selo/device-cert/v1`

Signed by the root signing key.

| Field         | Type        | Meaning                                             |
| ------------- | ----------- | --------------------------------------------------- |
| `v`           | text        | `"selo/device-cert/v1"`                             |
| `identity_id` | bytes (32)  | SHA-256 of the root Ed25519 public key              |
| `device_id`   | bytes (16)  | Random 128-bit device identifier                    |
| `sign_pub`    | bytes (32)  | Device Ed25519 public key                           |
| `enc_pub`     | bytes (32)  | Device X25519 public key                            |
| `label`       | text        | User-visible device name ("Home laptop")            |
| `created_at`  | uint        | Issuance time (Unix seconds)                        |
| `not_after`   | uint, opt.  | Expiry, if any                                      |
| `signature`   | bytes (64)  | Root Ed25519 signature over the signed message      |

### `AliasPolicy` — context `selo/policy/v1`

Signed by the alias signing key. Served at
`GET /v1/aliases/{alias_id}/policy` (RFC-0004) and cached by clients together
with its `policy_serial`.

| Field                | Type             | Meaning                                              |
| -------------------- | ---------------- | ---------------------------------------------------- |
| `v`                  | text             | `"selo/policy/v1"`                                   |
| `alias_id`           | bytes (16)       | The alias identifier                                 |
| `sign_pub`           | bytes (32)       | Alias Ed25519 public key (verifies `signature`)      |
| `domain`             | text             | Authoritative relay domain                           |
| `relay_url`          | text             | `https` URL of the authoritative relay               |
| `policy_serial`      | uint             | Monotonic counter; resolves races between devices    |
| `state`              | text             | `"active"` or `"disabled"`                           |
| `devices`            | array of maps    | `{device_id: bytes16, sign_pub: bytes32, enc_pub: bytes32}` for active devices |
| `accepted_categories`| array of text    | Subset of `"personal"`, `"documents"`, `"commercial"` |
| `admission`          | map              | See below                                           |
| `limits`             | map              | `{max_message_bytes, max_attachment_bytes, contact_request_max_bytes}` (uints) |
| `updated_at`         | uint             | Last update (Unix seconds)                           |
| `signature`          | bytes (64)       | Alias Ed25519 signature over the signed message      |

`admission` is exactly one of:

- `{"mode": "grants_only"}`
- `{"mode": "contact_requests", "pow_difficulty": uint}` (proof of work; the
  challenge flow itself is RFC-0004)
- `{"mode": "extension", "extension_id": text, "params": bytes}` where
  `params` is an opaque dCBOR-encoded map defined by the extension
  (ADR-0003; the official app implements no extension in v1)

`sign_pub` is normative in this RFC although the ARCHITECTURE.md §4.2 table
omits it: without it, no party holding only the document can verify the
policy signature. The relay stores the latest policy only; clients always
verify the signature against `sign_pub`.

Clients MUST accept a policy only if its `policy_serial` is strictly greater
than the cached serial for that alias (an identical document with the same
serial is idempotent), and MUST reject deliveries to a `"disabled"` alias.

## Flows

### Create identity and first alias

1. App generates the root seed (§Key hierarchy), protects it (§Local
   storage), and shows the recovery kit (24 words) to the user.
2. App derives the root key and a first device key pair; the root key signs
   the `DeviceCert`.
3. App generates a random `alias_id`, derives alias keys, builds the initial
   `AliasPolicy` (state `active`, this device listed), signs it with the
   alias key, and registers the alias with the relay:
   `POST /v1/aliases` (RFC-0004), signed with the alias key.

### Device enrollment

1. The new device generates its device key pair and shows its
   `device_id`/`sign_pub`/`enc_pub` (e.g. as a QR code).
2. An existing device (or the root key holder) confirms enrollment out of
   band and the root key signs the `DeviceCert`. The pairing bundle carries
   (`identity_id`, `root_sign_pub`, `DeviceCert`); the new device pins the
   root public key and verifies the certificate signature before use.
3. An enrolled device publishes a new `AliasPolicy` (incremented
   `policy_serial`) adding the new device's keys. Message keys are then
   wrapped to all listed devices (RFC-0003).

### Rotation and revocation

- **Disable alias**: publish a new signed policy with `state = "disabled"`.
- **Rotate compromised alias**: generate a new `alias_id` and keys, disable
  the old alias, and notify contacts (fresh grants are issued under the new
  alias; see RFC-0002).
- **Revoke device**: remove it from `AliasPolicy.devices` in a new policy and
  rotate any alias that used it. Clients must treat a device key as valid
  only while it appears in the current policy and its `DeviceCert` is
  unexpired — a cert alone confers nothing.

### Recovery

Restoring mnemonic + passphrase on a new installation re-derives the root
key and every alias key for the stored alias ids (backups carry the
encrypted alias metadata, including ids and labels). The user then enrolls
the new installation as a device (§Device enrollment) — its device keys are
fresh — and publishes a policy listing only the new device, which also
evicts any lost device.

## Local storage (client)

- The root seed at rest is protected by one of: passkey/WebAuthn PRF where
  available, the OS keystore (Keychain, StrongBox/KeyStore, DPAPI, Secret
  Service) plus a local factor, or a user passphrase. The fallback format is
  Argon2id-derived key + XChaCha20-Poly1305 encryption of the seed, with the
  Argon2id parameters stored alongside — readers MUST cap accepted
  parameters before running the KDF (a backup file is untrusted input).
- The local SQLCipher database key is a random 256-bit key held in the OS
  keystore (fallback: Argon2id-derived from the passphrase). Alias metadata,
  issued grants, contacts and drafts live in this database; attachments are
  stored encrypted on disk and decrypted only in the viewer.
- Secrets are held in `zeroize`/`secrecy` types and never logged; the
  recovery kit is displayed only at creation/restore time.

## Discovery

Given an address `<alias-id>@<domain>`, a client fetches
`https://<domain>/v1/aliases/<alias-id>/policy` over TLS, verifies the policy
signature with the enclosed `sign_pub`, checks `domain`/`relay_url`
consistency, and uses `devices[].enc_pub` as HPKE recipients (RFC-0003).
The first-fetch trust anchor is therefore the domain's TLS identity plus the
self-consistent signed policy; there is no central registry, and the same
flow works for BYOD domains and community relays.

## Test vectors

Implementation MUST NOT begin before vectors exist in
`tests/vectors/rfc0001-identity.json` (JSON, generated from the referenced
public standards, with test-only seeds clearly marked). Required cases:

1. BIP39: 256-bit zero entropy → 24-word mnemonic; seed derivation with empty
   and non-empty passphrase (official BIP39 vectors).
2. Alias derivation: fixed test `root_seed` + fixed `alias_id` → HKDF-SHA512
   PRK/OKM, alias sign/agreement seeds, and the corresponding Ed25519/X25519
   public keys (cross-checked against RFC 5869/8032/7748 semantics).
3. `DeviceCert`: deterministic sign/verify with a test root key; tampered
   field and wrong-context signatures MUST be rejected.
4. `AliasPolicy`: sign/verify; serial monotonicity (older/equal-serial
   documents rejected, identical document idempotent); `"disabled"` state.
5. Alias-id text form: canonical base32 encodings, including rejection of
   uppercase, padding, and non-canonical final characters.

## Security and privacy considerations

- Root-seed compromise is identity compromise: it exposes every alias key.
  There is no partial rotation; recovery means a new identity. This is why
  the root key signs only `DeviceCert` and is used as rarely as possible.
- Alias-id randomness (128 bits) makes addresses unguessable and carries no
  personal data; the relay still sees the alias id, the domain, timing and
  sizes — minimal-metadata limits are in RFC-0004/THREAT_MODEL.md.
- A malicious relay can withhold or roll back policies; clients mitigate by
  pinning the highest seen `policy_serial` per alias and surfacing rollbacks.
- Device revocation is only as fresh as the latest policy a client has
  fetched; sensitive operations SHOULD fetch a current policy first.
- Passphrase-protected backups are only as strong as the passphrase;
  Argon2id parameters in an untrusted backup MUST be capped before use.
- All secret material MUST be zeroized on drop and MUST NOT appear in logs,
  errors, or fixtures.

## Compatibility and agility

Objects carry `v` (their context string). Future suites (e.g. hybrid
post-quantum signatures) are added by new contexts (`…/v2`) without breaking
`v1` readers, which MUST reject unknown versions rather than guess. The
`admission.extension` point is the only sanctioned extension surface here
(ADR-0003).

## Open questions

1. Root signing seed = first 32 bytes of the BIP39 seed (this draft) vs. a
   dedicated HKDF context (`selo/root/v1`). To confirm in review.
2. `AliasPolicy.sign_pub`: added by this RFC (see §`AliasPolicy`); confirm
   against ARCHITECTURE.md §4.2 before acceptance.
3. Default seed-protection factor (passkey PRF vs. OS keystore vs.
   passphrase) and its UX — product decision, not protocol-blocking.
4. Pairing transport for enrollment (QR contents, short-code fallback) —
   UX-level, to be specified with the client, not on the wire.
