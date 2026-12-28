//! Envelopes (RFC-0003): clear header, XChaCha20-Poly1305 content
//! encryption, HPKE wraps per recipient device, sender signatures, and
//! separately encrypted attachment blobs.
//!
//! Deterministic given caller-supplied content key/nonce (entropy comes
//! from the client layer); HPKE encapsulation randomness comes from the
//! `hpke` crate's OS RNG.

use chacha20poly1305::aead::{Aead, Payload as AeadPayload};
use chacha20poly1305::{Key as XChaChaKey, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use hpke::aead::ChaCha20Poly1305 as HpkeAead;
use hpke::kdf::HkdfSha256 as HpkeKdf;
use hpke::kem::X25519HkdfSha256 as HpkeKem;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use sha2::{Digest, Sha256};

use crate::dcbor::{Value, decode_strict, encode};
use crate::error::{CoreError, Result};

/// Envelope signing context (RFC-0003 §2).
pub const ENVELOPE_CONTEXT: &[u8] = b"selo/envelope/v1";

type MapEntries = Vec<(Value, Value)>;

fn text(key: &str) -> Value {
    Value::Text(key.to_owned())
}

// ---------------------------------------------------------------------------
// Header types
// ---------------------------------------------------------------------------

/// Envelope kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageKind {
    /// Delivery under a grant.
    Message,
    /// Short introduction to Quarantine (RFC-0004 PoW admission).
    ContactRequest,
}

impl MessageKind {
    /// Canonical text form.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::ContactRequest => "contact_request",
        }
    }
    fn parse(s: &str) -> Result<Self> {
        match s {
            "message" => Ok(Self::Message),
            "contact_request" => Ok(Self::ContactRequest),
            _ => Err(CoreError::InvalidEnvelope),
        }
    }
}

/// Legacy provenance carried by bridge-converted mail (RFC-0003 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyProvenance {
    /// Bridge domain (its attested key verified the signature).
    pub bridge_domain: String,
    /// SHA-256 of the lowercase legacy From mailbox.
    pub legacy_from_hash: [u8; 32],
    /// SPF result token.
    pub spf: String,
    /// DKIM result token.
    pub dkim: String,
    /// DMARC result token.
    pub dmarc: String,
    /// Bridge signature under `selo/bridge-legacy/v1`.
    pub signature: [u8; 64],
}

/// Where a message comes from, as seen by the relay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Provenance {
    /// Native SELO sender.
    Native,
    /// Converted by a legacy bridge.
    LegacyBridge(LegacyProvenance),
}

/// Reference to a PoW challenge consumed at submission (RFC-0004).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRef {
    /// Server-issued challenge identifier.
    pub challenge_id: [u8; 32],
}

/// Relay-visible envelope header (RFC-0003 §1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearHeader {
    /// Random id, unique per `(alias_id, message_id)` on the relay.
    pub message_id: [u8; 16],
    /// Recipient alias.
    pub alias_id: [u8; 16],
    /// Authoritative relay domain.
    pub domain: String,
    /// Sender creation time (Unix seconds).
    pub created_at: u64,
    /// Optional sender-requested expiry.
    pub expires_at: Option<u64>,
    /// Message or contact request.
    pub kind: MessageKind,
    /// Ciphertext length in bytes (set by `seal`).
    pub content_size: u64,
    /// Grant under which this message is delivered.
    pub grant_id: Option<[u8; 32]>,
    /// Legacy provenance, if any.
    pub provenance: Option<Provenance>,
    /// PoW challenge reference for contact requests.
    pub admission: Option<AdmissionRef>,
    /// Attachment blob ids (must match the payload after decryption).
    pub blobs: Vec<[u8; 32]>,
}

/// One HPKE wrap of `nonce || content_key` for a recipient device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientWrap {
    /// Device the wrap is for (matches `AliasPolicy.devices`).
    pub device_id: [u8; 16],
    /// HPKE encapsulated key.
    pub kem_ct: Vec<u8>,
    /// HPKE ciphertext (wrapped nonce||content_key, with tag).
    pub ct: Vec<u8>,
}

/// A complete envelope (RFC-0003 §1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// Relay-visible header.
    pub clear_header: ClearHeader,
    /// Encrypted payload (ciphertext + 16-byte tag).
    pub ciphertext: Vec<u8>,
    /// Per-device HPKE wraps of the content key and nonce.
    pub recipients: Vec<RecipientWrap>,
    /// Optional sender Ed25519 signature (required for grant deliveries).
    pub sender_signature: Option<[u8; 64]>,
}

// ---------------------------------------------------------------------------
// Payload types
// ---------------------------------------------------------------------------

/// Claimed sender identity inside the encrypted payload (RFC-0003 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sender {
    /// Individual SELO key.
    Key {
        /// Ed25519 public key.
        pubkey: [u8; 32],
        /// Optional display name.
        display: Option<String>,
    },
    /// Brand/domain key (DNS-attested, RFC-0002 §4.1).
    Domain {
        /// Domain.
        domain: String,
        /// Ed25519 public key.
        key: [u8; 32],
        /// Optional display name.
        display: Option<String>,
    },
    /// Legacy bridge key.
    Bridge {
        /// Bridge domain.
        domain: String,
        /// Ed25519 public key.
        key: [u8; 32],
    },
    /// Unverified claim (contact requests only).
    Declared {
        /// Claimed address.
        address: String,
        /// Optional display name.
        display: Option<String>,
    },
}

/// Reference to one encrypted attachment (RFC-0003 §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentRef {
    /// Content hash of the plaintext (`SHA-256(plaintext)`).
    pub blob_id: [u8; 32],
    /// File name (untrusted).
    pub filename: String,
    /// Declared media type (untrusted).
    pub media_type: String,
    /// Plaintext size in bytes.
    pub size: u64,
    /// Blob encryption key (inside the encrypted payload only).
    pub key: [u8; 32],
    /// Blob encryption nonce.
    pub nonce: [u8; 24],
}

/// Classic-mail fields kept inside the encrypted payload (RFC-0003 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyPayload {
    /// Original legacy From address.
    pub from: String,
    /// Optional reply-window end (Unix seconds).
    pub reply_window_until: Option<u64>,
}

/// Decrypted payload (RFC-0003 §1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    /// Claimed sender (verified separately, §4.2 of RFC-0003).
    pub sender: Sender,
    /// Subject line.
    pub subject: String,
    /// Plain-text body.
    pub text: String,
    /// Optional sanitized HTML body.
    pub html_sanitized: Option<String>,
    /// Attachments.
    pub attachments: Vec<AttachmentRef>,
    /// Optional client thread identifier.
    pub thread_id: Option<[u8; 16]>,
    /// Optional `message_id` being replied to.
    pub reply_to: Option<[u8; 16]>,
    /// Creation time (Unix seconds).
    pub created_at: u64,
    /// Legacy fields for bridge deliveries.
    pub legacy: Option<LegacyPayload>,
}

// ---------------------------------------------------------------------------
// Value conversion helpers (strict schema extraction)
// ---------------------------------------------------------------------------

fn as_map(value: &Value) -> Result<&MapEntries> {
    match value {
        Value::Map(entries) => Ok(entries),
        _ => Err(CoreError::InvalidEnvelope),
    }
}

fn as_array(value: &Value) -> Result<&Vec<Value>> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(CoreError::InvalidEnvelope),
    }
}

fn as_text(value: &Value) -> Result<String> {
    match value {
        Value::Text(s) => Ok(s.clone()),
        _ => Err(CoreError::InvalidEnvelope),
    }
}

fn as_bytes(value: &Value) -> Result<Vec<u8>> {
    match value {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(CoreError::InvalidEnvelope),
    }
}

fn as_u64(value: &Value) -> Result<u64> {
    match value {
        Value::Unsigned(v) => Ok(*v),
        _ => Err(CoreError::InvalidEnvelope),
    }
}

fn as_fixed<const N: usize>(value: &Value) -> Result<[u8; N]> {
    let bytes = as_bytes(value)?;
    bytes.try_into().map_err(|_| CoreError::InvalidEnvelope)
}

fn map_get<'a>(entries: &'a MapEntries, key: &str) -> Result<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(k) if k == key))
        .map(|(_, v)| v)
        .ok_or(CoreError::InvalidEnvelope)
}

fn map_get_opt<'a>(entries: &'a MapEntries, key: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| matches!(k, Value::Text(k) if k == key))
        .map(|(_, v)| v)
}

fn check_keys(entries: &MapEntries, allowed: &[&str]) -> Result<()> {
    for (key, _) in entries {
        match key {
            Value::Text(k) if allowed.contains(&k.as_str()) => {}
            _ => return Err(CoreError::InvalidEnvelope),
        }
    }
    Ok(())
}

fn opt_text(entries: &MapEntries, key: &str) -> Result<Option<String>> {
    match map_get_opt(entries, key) {
        Some(v) => Ok(Some(as_text(v)?)),
        None => Ok(None),
    }
}

fn opt_fixed<const N: usize>(entries: &MapEntries, key: &str) -> Result<Option<[u8; N]>> {
    match map_get_opt(entries, key) {
        Some(v) => Ok(Some(as_fixed(v)?)),
        None => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Schema <-> Value
// ---------------------------------------------------------------------------

impl ClearHeader {
    fn to_value(&self) -> Value {
        let mut entries: MapEntries = vec![
            (text("v"), text("selo/envelope/v1")),
            (text("message_id"), Value::Bytes(self.message_id.to_vec())),
            (text("alias_id"), Value::Bytes(self.alias_id.to_vec())),
            (text("domain"), text(&self.domain)),
            (text("created_at"), Value::Unsigned(self.created_at)),
            (text("kind"), text(self.kind.as_str())),
            (text("content_size"), Value::Unsigned(self.content_size)),
            (
                text("blobs"),
                Value::Array(
                    self.blobs
                        .iter()
                        .map(|b| Value::Bytes(b.to_vec()))
                        .collect(),
                ),
            ),
        ];
        if let Some(expires_at) = self.expires_at {
            entries.push((text("expires_at"), Value::Unsigned(expires_at)));
        }
        if let Some(grant_id) = self.grant_id {
            entries.push((text("grant_id"), Value::Bytes(grant_id.to_vec())));
        }
        if let Some(provenance) = &self.provenance {
            entries.push((text("provenance"), provenance.to_value()));
        }
        if let Some(admission) = &self.admission {
            entries.push((
                text("admission"),
                Value::Map(vec![(
                    text("challenge_id"),
                    Value::Bytes(admission.challenge_id.to_vec()),
                )]),
            ));
        }
        Value::Map(entries)
    }

    fn from_value(value: &Value) -> Result<Self> {
        let entries = as_map(value)?;
        check_keys(
            entries,
            &[
                "v",
                "message_id",
                "alias_id",
                "domain",
                "created_at",
                "expires_at",
                "kind",
                "content_size",
                "grant_id",
                "provenance",
                "admission",
                "blobs",
            ],
        )?;
        if as_text(map_get(entries, "v")?)? != "selo/envelope/v1" {
            return Err(CoreError::InvalidEnvelope);
        }
        let blobs = as_array(map_get(entries, "blobs")?)?;
        let mut blob_ids = Vec::with_capacity(blobs.len());
        for blob in blobs {
            blob_ids.push(as_fixed(blob)?);
        }
        Ok(Self {
            message_id: as_fixed(map_get(entries, "message_id")?)?,
            alias_id: as_fixed(map_get(entries, "alias_id")?)?,
            domain: as_text(map_get(entries, "domain")?)?,
            created_at: as_u64(map_get(entries, "created_at")?)?,
            expires_at: match map_get_opt(entries, "expires_at") {
                Some(v) => Some(as_u64(v)?),
                None => None,
            },
            kind: MessageKind::parse(&as_text(map_get(entries, "kind")?)?)?,
            content_size: as_u64(map_get(entries, "content_size")?)?,
            grant_id: opt_fixed(entries, "grant_id")?,
            provenance: match map_get_opt(entries, "provenance") {
                Some(v) => Some(Provenance::from_value(v)?),
                None => None,
            },
            admission: match map_get_opt(entries, "admission") {
                Some(v) => {
                    let adm = as_map(v)?;
                    check_keys(adm, &["challenge_id"])?;
                    Some(AdmissionRef {
                        challenge_id: as_fixed(map_get(adm, "challenge_id")?)?,
                    })
                }
                None => None,
            },
            blobs: blob_ids,
        })
    }
}

impl LegacyProvenance {
    /// Canonical bytes covered by the bridge signature (the provenance map
    /// without its `signature` field).
    pub fn signing_message(&self) -> Result<Vec<u8>> {
        let value = Value::Map(vec![
            (text("kind"), text("legacy_bridge")),
            (text("bridge_domain"), text(&self.bridge_domain)),
            (
                text("legacy_from_hash"),
                Value::Bytes(self.legacy_from_hash.to_vec()),
            ),
            (
                text("auth_results"),
                Value::Map(vec![
                    (text("spf"), text(&self.spf)),
                    (text("dkim"), text(&self.dkim)),
                    (text("dmarc"), text(&self.dmarc)),
                ]),
            ),
        ]);
        encode(&value)
    }

    /// Verifies the bridge signature under `selo/bridge-legacy/v1`.
    pub fn verify_signature(&self, bridge_pub: &[u8; 32]) -> Result<()> {
        let verifying =
            VerifyingKey::from_bytes(bridge_pub).map_err(|_| CoreError::InvalidSignature)?;
        let mut message = Vec::from(b"selo/bridge-legacy/v1");
        message.extend_from_slice(&self.signing_message()?);
        let sig = ed25519_dalek::Signature::from_bytes(&self.signature);
        verifying
            .verify(&message, &sig)
            .map_err(|_| CoreError::InvalidSignature)
    }
}

impl Provenance {
    fn to_value(&self) -> Value {
        match self {
            Self::Native => Value::Map(vec![(text("kind"), text("native"))]),
            Self::LegacyBridge(p) => Value::Map(vec![
                (text("kind"), text("legacy_bridge")),
                (text("bridge_domain"), text(&p.bridge_domain)),
                (
                    text("legacy_from_hash"),
                    Value::Bytes(p.legacy_from_hash.to_vec()),
                ),
                (
                    text("auth_results"),
                    Value::Map(vec![
                        (text("spf"), text(&p.spf)),
                        (text("dkim"), text(&p.dkim)),
                        (text("dmarc"), text(&p.dmarc)),
                    ]),
                ),
                (text("signature"), Value::Bytes(p.signature.to_vec())),
            ]),
        }
    }

    fn from_value(value: &Value) -> Result<Self> {
        let entries = as_map(value)?;
        match as_text(map_get(entries, "kind")?)?.as_str() {
            "native" => {
                check_keys(entries, &["kind"])?;
                Ok(Self::Native)
            }
            "legacy_bridge" => {
                check_keys(
                    entries,
                    &[
                        "kind",
                        "bridge_domain",
                        "legacy_from_hash",
                        "auth_results",
                        "signature",
                    ],
                )?;
                let auth = as_map(map_get(entries, "auth_results")?)?;
                check_keys(auth, &["spf", "dkim", "dmarc"])?;
                Ok(Self::LegacyBridge(LegacyProvenance {
                    bridge_domain: as_text(map_get(entries, "bridge_domain")?)?,
                    legacy_from_hash: as_fixed(map_get(entries, "legacy_from_hash")?)?,
                    spf: as_text(map_get(auth, "spf")?)?,
                    dkim: as_text(map_get(auth, "dkim")?)?,
                    dmarc: as_text(map_get(auth, "dmarc")?)?,
                    signature: as_fixed(map_get(entries, "signature")?)?,
                }))
            }
            _ => Err(CoreError::InvalidEnvelope),
        }
    }
}

impl Sender {
    fn to_value(&self) -> Value {
        let mut entries: MapEntries = Vec::new();
        match self {
            Self::Key { pubkey, display } => {
                entries.push((text("kind"), text("key")));
                entries.push((text("pub"), Value::Bytes(pubkey.to_vec())));
                if let Some(d) = display {
                    entries.push((text("display"), text(d)));
                }
            }
            Self::Domain {
                domain,
                key,
                display,
            } => {
                entries.push((text("kind"), text("domain")));
                entries.push((text("domain"), text(domain)));
                entries.push((text("key"), Value::Bytes(key.to_vec())));
                if let Some(d) = display {
                    entries.push((text("display"), text(d)));
                }
            }
            Self::Bridge { domain, key } => {
                entries.push((text("kind"), text("bridge")));
                entries.push((text("domain"), text(domain)));
                entries.push((text("key"), Value::Bytes(key.to_vec())));
            }
            Self::Declared { address, display } => {
                entries.push((text("kind"), text("declared")));
                entries.push((text("address"), text(address)));
                if let Some(d) = display {
                    entries.push((text("display"), text(d)));
                }
            }
        }
        Value::Map(entries)
    }

    fn from_value(value: &Value) -> Result<Self> {
        let entries = as_map(value)?;
        match as_text(map_get(entries, "kind")?)?.as_str() {
            "key" => {
                check_keys(entries, &["kind", "pub", "display"])?;
                Ok(Self::Key {
                    pubkey: as_fixed(map_get(entries, "pub")?)?,
                    display: opt_text(entries, "display")?,
                })
            }
            "domain" => {
                check_keys(entries, &["kind", "domain", "key", "display"])?;
                Ok(Self::Domain {
                    domain: as_text(map_get(entries, "domain")?)?,
                    key: as_fixed(map_get(entries, "key")?)?,
                    display: opt_text(entries, "display")?,
                })
            }
            "bridge" => {
                check_keys(entries, &["kind", "domain", "key"])?;
                Ok(Self::Bridge {
                    domain: as_text(map_get(entries, "domain")?)?,
                    key: as_fixed(map_get(entries, "key")?)?,
                })
            }
            "declared" => {
                check_keys(entries, &["kind", "address", "display"])?;
                Ok(Self::Declared {
                    address: as_text(map_get(entries, "address")?)?,
                    display: opt_text(entries, "display")?,
                })
            }
            _ => Err(CoreError::InvalidEnvelope),
        }
    }
}

impl AttachmentRef {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (text("blob_id"), Value::Bytes(self.blob_id.to_vec())),
            (text("filename"), text(&self.filename)),
            (text("media_type"), text(&self.media_type)),
            (text("size"), Value::Unsigned(self.size)),
            (text("key"), Value::Bytes(self.key.to_vec())),
            (text("nonce"), Value::Bytes(self.nonce.to_vec())),
        ])
    }

    fn from_value(value: &Value) -> Result<Self> {
        let entries = as_map(value)?;
        check_keys(
            entries,
            &["blob_id", "filename", "media_type", "size", "key", "nonce"],
        )?;
        Ok(Self {
            blob_id: as_fixed(map_get(entries, "blob_id")?)?,
            filename: as_text(map_get(entries, "filename")?)?,
            media_type: as_text(map_get(entries, "media_type")?)?,
            size: as_u64(map_get(entries, "size")?)?,
            key: as_fixed(map_get(entries, "key")?)?,
            nonce: as_fixed(map_get(entries, "nonce")?)?,
        })
    }
}

impl Payload {
    fn to_value(&self) -> Value {
        let mut entries: MapEntries = vec![
            (text("sender"), self.sender.to_value()),
            (text("subject"), text(&self.subject)),
            (text("text"), text(&self.text)),
            (
                text("attachments"),
                Value::Array(self.attachments.iter().map(|a| a.to_value()).collect()),
            ),
            (text("created_at"), Value::Unsigned(self.created_at)),
        ];
        if let Some(html) = &self.html_sanitized {
            entries.push((text("html_sanitized"), text(html)));
        }
        if let Some(thread_id) = self.thread_id {
            entries.push((text("thread_id"), Value::Bytes(thread_id.to_vec())));
        }
        if let Some(reply_to) = self.reply_to {
            entries.push((text("reply_to"), Value::Bytes(reply_to.to_vec())));
        }
        if let Some(legacy) = &self.legacy {
            let mut legacy_entries = vec![(text("from"), text(&legacy.from))];
            if let Some(until) = legacy.reply_window_until {
                legacy_entries.push((text("reply_window_until"), Value::Unsigned(until)));
            }
            entries.push((text("legacy"), Value::Map(legacy_entries)));
        }
        Value::Map(entries)
    }

    fn from_value(value: &Value) -> Result<Self> {
        let entries = as_map(value)?;
        check_keys(
            entries,
            &[
                "sender",
                "subject",
                "text",
                "html_sanitized",
                "attachments",
                "thread_id",
                "reply_to",
                "created_at",
                "legacy",
            ],
        )?;
        let attachments = as_array(map_get(entries, "attachments")?)?;
        let mut parsed = Vec::with_capacity(attachments.len());
        for item in attachments {
            parsed.push(AttachmentRef::from_value(item)?);
        }
        let legacy = match map_get_opt(entries, "legacy") {
            Some(v) => {
                let legacy_entries = as_map(v)?;
                check_keys(legacy_entries, &["from", "reply_window_until"])?;
                Some(LegacyPayload {
                    from: as_text(map_get(legacy_entries, "from")?)?,
                    reply_window_until: match map_get_opt(legacy_entries, "reply_window_until") {
                        Some(u) => Some(as_u64(u)?),
                        None => None,
                    },
                })
            }
            None => None,
        };
        Ok(Self {
            sender: Sender::from_value(map_get(entries, "sender")?)?,
            subject: as_text(map_get(entries, "subject")?)?,
            text: as_text(map_get(entries, "text")?)?,
            html_sanitized: opt_text(entries, "html_sanitized")?,
            attachments: parsed,
            thread_id: opt_fixed(entries, "thread_id")?,
            reply_to: opt_fixed(entries, "reply_to")?,
            created_at: as_u64(map_get(entries, "created_at")?)?,
            legacy,
        })
    }
}

impl Envelope {
    /// Canonical dCBOR encoding of the whole envelope.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let recipients = self
            .recipients
            .iter()
            .map(|r| {
                Value::Map(vec![
                    (text("device_id"), Value::Bytes(r.device_id.to_vec())),
                    (text("kem_ct"), Value::Bytes(r.kem_ct.clone())),
                    (text("ct"), Value::Bytes(r.ct.clone())),
                ])
            })
            .collect();
        let mut signatures: MapEntries = Vec::new();
        if let Some(sig) = self.sender_signature {
            signatures.push((text("sender"), Value::Bytes(sig.to_vec())));
        }
        let value = Value::Map(vec![
            (text("v"), text("selo/envelope/v1")),
            (text("clear_header"), self.clear_header.to_value()),
            (text("ciphertext"), Value::Bytes(self.ciphertext.clone())),
            (text("recipients"), Value::Array(recipients)),
            (text("signatures"), Value::Map(signatures)),
        ]);
        encode(&value)
    }

    /// Parses an envelope from canonical dCBOR bytes (strict, RFC-0002).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value = decode_strict(bytes)?;
        let entries = as_map(&value)?;
        check_keys(
            entries,
            &[
                "v",
                "clear_header",
                "ciphertext",
                "recipients",
                "signatures",
            ],
        )?;
        if as_text(map_get(entries, "v")?)? != "selo/envelope/v1" {
            return Err(CoreError::InvalidEnvelope);
        }
        let recipient_values = as_array(map_get(entries, "recipients")?)?;
        let mut recipients = Vec::with_capacity(recipient_values.len());
        for item in recipient_values {
            let r = as_map(item)?;
            check_keys(r, &["device_id", "kem_ct", "ct"])?;
            recipients.push(RecipientWrap {
                device_id: as_fixed(map_get(r, "device_id")?)?,
                kem_ct: as_bytes(map_get(r, "kem_ct")?)?,
                ct: as_bytes(map_get(r, "ct")?)?,
            });
        }
        let signatures = as_map(map_get(entries, "signatures")?)?;
        check_keys(signatures, &["sender"])?;
        let sender_signature = opt_fixed(signatures, "sender")?;
        Ok(Self {
            clear_header: ClearHeader::from_value(map_get(entries, "clear_header")?)?,
            ciphertext: as_bytes(map_get(entries, "ciphertext")?)?,
            recipients,
            sender_signature,
        })
    }
}

// ---------------------------------------------------------------------------
// Crypto: HPKE wraps, content encryption, sender signatures, blobs
// ---------------------------------------------------------------------------

type Kem = HpkeKem;
type Kdf = HpkeKdf;
type HpkeAeadT = HpkeAead;

fn hpke_info(alias_id: &[u8; 16], message_id: &[u8; 16]) -> Vec<u8> {
    let mut info = Vec::with_capacity(18 + 32);
    info.extend_from_slice(b"selo/hpke-info/v1");
    info.extend_from_slice(alias_id);
    info.extend_from_slice(message_id);
    info
}

fn hpke_seal(enc_pub: &[u8; 32], info: &[u8], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(enc_pub)
        .map_err(|_| CoreError::InvalidKeyLength)?;
    let (encapped, ct) =
        hpke::single_shot_seal::<HpkeAeadT, Kdf, Kem>(&OpModeS::Base, &pk, info, plaintext, b"")
            .map_err(|_| CoreError::HpkeFailed)?;
    Ok((encapped.to_bytes().to_vec(), ct))
}

fn hpke_open(agree_seed: &[u8; 32], kem_ct: &[u8], info: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let sk = <Kem as KemTrait>::PrivateKey::from_bytes(agree_seed)
        .map_err(|_| CoreError::InvalidKeyLength)?;
    let encapped =
        <Kem as KemTrait>::EncappedKey::from_bytes(kem_ct).map_err(|_| CoreError::HpkeFailed)?;
    hpke::single_shot_open::<HpkeAeadT, Kdf, Kem>(&OpModeR::Base, &sk, &encapped, info, ct, b"")
        .map_err(|_| CoreError::DecryptionFailed)
}

pub(crate) fn xchacha_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let key_arr = XChaChaKey::try_from(key.as_slice()).map_err(|_| CoreError::InvalidKeyLength)?;
    let nonce_arr = XNonce::try_from(nonce.as_slice()).map_err(|_| CoreError::InvalidKeyLength)?;
    let cipher = <XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new(&key_arr);
    cipher
        .encrypt(
            &nonce_arr,
            AeadPayload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::EncryptionFailed)
}

pub(crate) fn xchacha_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let key_arr = XChaChaKey::try_from(key.as_slice()).map_err(|_| CoreError::InvalidKeyLength)?;
    let nonce_arr = XNonce::try_from(nonce.as_slice()).map_err(|_| CoreError::InvalidKeyLength)?;
    let cipher = <XChaCha20Poly1305 as chacha20poly1305::KeyInit>::new(&key_arr);
    cipher
        .decrypt(
            &nonce_arr,
            AeadPayload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CoreError::DecryptionFailed)
}

/// Seals `payload` into an envelope for the given recipient devices.
///
/// `header.content_size` is set from the ciphertext length. The content
/// key and nonce are caller-supplied (the client layer draws them from the
/// OS CSPRNG); HPKE encapsulation randomness comes from the OS via the
/// `hpke` crate. The returned envelope has no sender signature yet — call
/// `sign_sender` and store the result.
pub fn seal(
    header: &mut ClearHeader,
    payload: &Payload,
    recipients: &[([u8; 16], [u8; 32])],
    content_key: [u8; 32],
    nonce: [u8; 24],
) -> Result<Envelope> {
    let payload_bytes = encode(&payload.to_value())?;
    header.content_size = (payload_bytes.len() + 16) as u64;
    let aad = encode(&header.to_value())?;
    let ciphertext = xchacha_encrypt(&content_key, &nonce, &aad, &payload_bytes)?;

    let mut wrapped_plaintext = Vec::with_capacity(56);
    wrapped_plaintext.extend_from_slice(&nonce);
    wrapped_plaintext.extend_from_slice(&content_key);

    let info = hpke_info(&header.alias_id, &header.message_id);
    let mut wraps = Vec::with_capacity(recipients.len());
    for (device_id, enc_pub) in recipients {
        let (kem_ct, ct) = hpke_seal(enc_pub, &info, &wrapped_plaintext)?;
        wraps.push(RecipientWrap {
            device_id: *device_id,
            kem_ct,
            ct,
        });
    }

    Ok(Envelope {
        clear_header: header.clone(),
        ciphertext,
        recipients: wraps,
        sender_signature: None,
    })
}

/// Opens an envelope with one device's agreement seed and returns the
/// payload. Header tampering fails via the AEAD AAD.
pub fn open(envelope: &Envelope, device_id: &[u8; 16], agree_seed: &[u8; 32]) -> Result<Payload> {
    let wrap = envelope
        .recipients
        .iter()
        .find(|r| &r.device_id == device_id)
        .ok_or(CoreError::InvalidEnvelope)?;
    let info = hpke_info(
        &envelope.clear_header.alias_id,
        &envelope.clear_header.message_id,
    );
    let opened = hpke_open(agree_seed, &wrap.kem_ct, &info, &wrap.ct)?;
    if opened.len() != 56 {
        return Err(CoreError::InvalidEnvelope);
    }
    let mut nonce = [0u8; 24];
    let mut content_key = [0u8; 32];
    nonce.copy_from_slice(&opened[0..24]);
    content_key.copy_from_slice(&opened[24..56]);

    let aad = encode(&envelope.clear_header.to_value())?;
    let plaintext = xchacha_decrypt(&content_key, &nonce, &aad, &envelope.ciphertext)?;
    let value = decode_strict(&plaintext)?;
    Payload::from_value(&value)
}

/// Signs `dCBOR(clear_header) || ciphertext` with the envelope context
/// (RFC-0003 §4.2).
pub fn sign_sender(
    clear_header: &ClearHeader,
    ciphertext: &[u8],
    signing_key: &SigningKey,
) -> Result<[u8; 64]> {
    let header_bytes = encode(&clear_header.to_value())?;
    let mut message =
        Vec::with_capacity(ENVELOPE_CONTEXT.len() + header_bytes.len() + ciphertext.len());
    message.extend_from_slice(ENVELOPE_CONTEXT);
    message.extend_from_slice(&header_bytes);
    message.extend_from_slice(ciphertext);
    Ok(signing_key.sign(&message).to_bytes())
}

/// Verifies a sender signature produced by `sign_sender`.
pub fn verify_sender(
    clear_header: &ClearHeader,
    ciphertext: &[u8],
    sender_pub: &[u8; 32],
    signature: &[u8; 64],
) -> Result<()> {
    let verifying =
        VerifyingKey::from_bytes(sender_pub).map_err(|_| CoreError::InvalidSignature)?;
    let header_bytes = encode(&clear_header.to_value())?;
    let mut message =
        Vec::with_capacity(ENVELOPE_CONTEXT.len() + header_bytes.len() + ciphertext.len());
    message.extend_from_slice(ENVELOPE_CONTEXT);
    message.extend_from_slice(&header_bytes);
    message.extend_from_slice(ciphertext);
    let sig = ed25519_dalek::Signature::from_bytes(signature);
    verifying
        .verify(&message, &sig)
        .map_err(|_| CoreError::InvalidSignature)
}

/// Encrypts an attachment blob; returns `(blob_id, ciphertext)` where
/// `blob_id = SHA-256(plaintext)` and the AEAD AAD is the blob id.
pub fn encrypt_blob(
    plaintext: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<([u8; 32], Vec<u8>)> {
    let digest = Sha256::digest(plaintext);
    let mut blob_id = [0u8; 32];
    blob_id.copy_from_slice(&digest);
    let ciphertext = xchacha_encrypt(key, nonce, &blob_id, plaintext)?;
    Ok((blob_id, ciphertext))
}

/// Decrypts a blob and verifies that the plaintext hashes to `blob_id`.
pub fn decrypt_blob(
    blob_id: &[u8; 32],
    ciphertext: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 24],
) -> Result<Vec<u8>> {
    let plaintext = xchacha_decrypt(key, nonce, blob_id, ciphertext)?;
    let digest = Sha256::digest(&plaintext);
    if digest.as_slice() != blob_id {
        return Err(CoreError::BlobHashMismatch);
    }
    Ok(plaintext)
}
