//! `Grant` permission objects (RFC-0002 §3): construction, canonical
//! encoding, `grant_id` derivation, signing and verification.
//!
//! A grant is not a bearer token — verification here covers integrity and
//! provenance; binding to the grantee key is enforced per delivery
//! (RFC-0002 §4, RFC-0004).

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::dcbor::{Value, encode};
use crate::error::{CoreError, Result};

/// Signing context for grants (RFC-0002 §2).
pub const GRANT_CONTEXT: &[u8] = b"selo/grant/v1";

/// Delivery category of a grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    /// Personal space.
    Personal,
    /// Documents space.
    Documents,
    /// Commercial space.
    Commercial,
}

impl Category {
    /// Parses the canonical text form.
    pub fn from_wire_str(s: &str) -> Result<Self> {
        match s {
            "personal" => Ok(Self::Personal),
            "documents" => Ok(Self::Documents),
            "commercial" => Ok(Self::Commercial),
            _ => Err(CoreError::InvalidEnvelope),
        }
    }

    /// Canonical text form.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Documents => "documents",
            Self::Commercial => "commercial",
        }
    }
}

/// Who may send under a grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Grantee {
    /// An individual's Ed25519 key.
    Key { pubkey: [u8; 32] },
    /// A domain/brand key, attested via DNS (RFC-0002 §4.1).
    Domain { domain: String, key: [u8; 32] },
    /// A legacy bridge key, attested via DNS, with delegation (§5).
    Bridge { domain: String, key: [u8; 32] },
}

/// Legacy-sender allowlist delegated to a bridge (RFC-0002 §5).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delegation {
    /// Lowercase classic email addresses the bridge may deliver for.
    pub legacy_senders: Vec<String>,
}

/// Quota and delegation constraints of a grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantConstraints {
    /// Maximum accepted messages per quota period.
    pub max_messages: u64,
    /// Quota period length in days, anchored at `not_before`.
    pub period_days: u64,
    /// Maximum accepted messages in any rolling 24 h window.
    pub rate_per_day: u64,
    /// Optional per-message size cap.
    pub max_message_bytes: Option<u64>,
    /// Bridge delegation allowlist (bridge grantees only).
    pub delegation: Option<Delegation>,
}

/// A signed permission for one grantee to deliver into one category of one
/// alias, within quota and validity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// `SHA-256(dCBOR(object without signature))`.
    pub grant_id: [u8; 32],
    /// Destination alias.
    pub alias_id: [u8; 16],
    /// Authoritative relay domain.
    pub domain: String,
    /// Alias Ed25519 public key (verifies `signature`).
    pub issuer_pub: [u8; 32],
    /// Bound grantee.
    pub grantee: Grantee,
    /// Delivery category.
    pub category: Category,
    /// Quota constraints.
    pub constraints: GrantConstraints,
    /// Validity start (Unix seconds).
    pub not_before: u64,
    /// Validity end (Unix seconds).
    pub not_after: u64,
    /// Authoritative relay URL.
    pub relay: String,
    /// Optional human-readable purpose label.
    pub label: Option<String>,
    /// Alias Ed25519 signature over the signed message.
    pub signature: [u8; 64],
}

fn text(key: &str) -> Value {
    Value::Text(key.to_owned())
}

fn grantee_value(grantee: &Grantee) -> Value {
    match grantee {
        Grantee::Key { pubkey } => Value::Map(vec![
            (text("kind"), text("key")),
            (text("pub"), Value::Bytes(pubkey.to_vec())),
        ]),
        Grantee::Domain { domain, key } => Value::Map(vec![
            (text("kind"), text("domain")),
            (text("domain"), text(domain)),
            (text("key"), Value::Bytes(key.to_vec())),
        ]),
        Grantee::Bridge { domain, key } => Value::Map(vec![
            (text("kind"), text("bridge")),
            (text("domain"), text(domain)),
            (text("key"), Value::Bytes(key.to_vec())),
        ]),
    }
}

fn constraints_value(constraints: &GrantConstraints) -> Value {
    let mut entries = vec![
        (
            text("max_messages"),
            Value::Unsigned(constraints.max_messages),
        ),
        (
            text("period_days"),
            Value::Unsigned(constraints.period_days),
        ),
        (
            text("rate_per_day"),
            Value::Unsigned(constraints.rate_per_day),
        ),
    ];
    if let Some(max) = constraints.max_message_bytes {
        entries.push((text("max_message_bytes"), Value::Unsigned(max)));
    }
    if let Some(delegation) = &constraints.delegation {
        let senders = delegation
            .legacy_senders
            .iter()
            .map(|s| Value::Text(s.clone()))
            .collect();
        entries.push((
            text("delegation"),
            Value::Map(vec![(text("legacy_senders"), Value::Array(senders))]),
        ));
    }
    Value::Map(entries)
}

impl Grant {
    /// Builds and signs a grant. The signing key must be the alias key
    /// whose public part is recorded as `issuer_pub`.
    #[allow(clippy::too_many_arguments)]
    pub fn signed(
        alias_id: [u8; 16],
        domain: String,
        grantee: Grantee,
        category: Category,
        constraints: GrantConstraints,
        not_before: u64,
        not_after: u64,
        relay: String,
        label: Option<String>,
        signing_key: &SigningKey,
    ) -> Result<Self> {
        let mut grant = Self {
            grant_id: [0u8; 32],
            alias_id,
            domain,
            issuer_pub: signing_key.verifying_key().to_bytes(),
            grantee,
            category,
            constraints,
            not_before,
            not_after,
            relay,
            label,
            signature: [0u8; 64],
        };
        grant.grant_id = grant.compute_grant_id()?;
        let canonical = grant.canonical_without_signature()?;
        let mut message = Vec::with_capacity(GRANT_CONTEXT.len() + canonical.len());
        message.extend_from_slice(GRANT_CONTEXT);
        message.extend_from_slice(&canonical);
        grant.signature = signing_key.sign(&message).to_bytes();
        Ok(grant)
    }

    fn entries(&self, include_grant_id: bool, include_signature: bool) -> Vec<(Value, Value)> {
        let mut entries = vec![
            (text("v"), text("selo/grant/v1")),
            (text("alias_id"), Value::Bytes(self.alias_id.to_vec())),
            (text("domain"), text(&self.domain)),
            (text("issuer_pub"), Value::Bytes(self.issuer_pub.to_vec())),
            (text("grantee"), grantee_value(&self.grantee)),
            (text("category"), text(self.category.as_str())),
            (text("constraints"), constraints_value(&self.constraints)),
            (text("not_before"), Value::Unsigned(self.not_before)),
            (text("not_after"), Value::Unsigned(self.not_after)),
            (text("relay"), text(&self.relay)),
        ];
        if let Some(label) = &self.label {
            entries.push((text("label"), text(label)));
        }
        if include_grant_id {
            entries.push((text("grant_id"), Value::Bytes(self.grant_id.to_vec())));
        }
        if include_signature {
            entries.push((text("signature"), Value::Bytes(self.signature.to_vec())));
        }
        entries
    }

    fn compute_grant_id(&self) -> Result<[u8; 32]> {
        let canonical = encode(&Value::Map(self.entries(false, false)))?;
        let digest = Sha256::digest(&canonical);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Canonical dCBOR bytes of the grant without its `signature` field.
    pub fn canonical_without_signature(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.entries(true, false)))
    }

    /// Verifies integrity: recomputed `grant_id` matches, and the Ed25519
    /// signature verifies under `issuer_pub` with the grant context.
    pub fn verify(&self) -> Result<()> {
        if self.compute_grant_id()? != self.grant_id {
            return Err(CoreError::GrantIdMismatch);
        }
        let verifying =
            VerifyingKey::from_bytes(&self.issuer_pub).map_err(|_| CoreError::InvalidSignature)?;
        let canonical = self.canonical_without_signature()?;
        let mut message = Vec::with_capacity(GRANT_CONTEXT.len() + canonical.len());
        message.extend_from_slice(GRANT_CONTEXT);
        message.extend_from_slice(&canonical);
        let signature = ed25519_dalek::Signature::from_bytes(&self.signature);
        verifying
            .verify(&message, &signature)
            .map_err(|_| CoreError::InvalidSignature)
    }

    /// Full canonical dCBOR encoding including the `signature` field.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.entries(true, true)))
    }

    /// Parses a grant from canonical dCBOR bytes (strict, RFC-0002).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value = crate::dcbor::decode_strict(bytes)?;
        Self::from_value(&value)
    }

    fn from_value(value: &Value) -> Result<Self> {
        let entries = match value {
            Value::Map(entries) => entries,
            _ => return Err(CoreError::InvalidEnvelope),
        };
        let get = |key: &str| -> Result<&Value> {
            entries
                .iter()
                .find(|(k, _)| matches!(k, Value::Text(k) if k == key))
                .map(|(_, v)| v)
                .ok_or(CoreError::InvalidEnvelope)
        };
        let get_opt = |key: &str| -> Option<&Value> {
            entries
                .iter()
                .find(|(k, _)| matches!(k, Value::Text(k) if k == key))
                .map(|(_, v)| v)
        };
        for (key, _) in entries {
            match key {
                Value::Text(k)
                    if [
                        "v",
                        "grant_id",
                        "alias_id",
                        "domain",
                        "issuer_pub",
                        "grantee",
                        "category",
                        "constraints",
                        "not_before",
                        "not_after",
                        "relay",
                        "label",
                        "signature",
                    ]
                    .contains(&k.as_str()) => {}
                _ => return Err(CoreError::InvalidEnvelope),
            }
        }
        let as_text = |v: &Value| -> Result<String> {
            match v {
                Value::Text(s) => Ok(s.clone()),
                _ => Err(CoreError::InvalidEnvelope),
            }
        };
        let as_bytes = |v: &Value| -> Result<Vec<u8>> {
            match v {
                Value::Bytes(b) => Ok(b.clone()),
                _ => Err(CoreError::InvalidEnvelope),
            }
        };
        let as_u64 = |v: &Value| -> Result<u64> {
            match v {
                Value::Unsigned(n) => Ok(*n),
                _ => Err(CoreError::InvalidEnvelope),
            }
        };
        let as_fixed = |v: &Value| -> Result<Vec<u8>> { as_bytes(v) };
        if as_text(get("v")?)? != "selo/grant/v1" {
            return Err(CoreError::InvalidEnvelope);
        }
        let fixed32 = |key: &str| -> Result<[u8; 32]> {
            as_fixed(get(key)?)?
                .try_into()
                .map_err(|_| CoreError::InvalidEnvelope)
        };
        let grantee_entries = match get("grantee")? {
            Value::Map(m) => m.clone(),
            _ => return Err(CoreError::InvalidEnvelope),
        };
        let gget = |key: &str| -> Result<Value> {
            grantee_entries
                .iter()
                .find(|(k, _)| matches!(k, Value::Text(k) if k == key))
                .map(|(_, v)| v.clone())
                .ok_or(CoreError::InvalidEnvelope)
        };
        let grantee = match as_text(&gget("kind")?)?.as_str() {
            "key" => Grantee::Key {
                pubkey: as_fixed(&gget("pub")?)?
                    .try_into()
                    .map_err(|_| CoreError::InvalidEnvelope)?,
            },
            "domain" => Grantee::Domain {
                domain: as_text(&gget("domain")?)?,
                key: as_fixed(&gget("key")?)?
                    .try_into()
                    .map_err(|_| CoreError::InvalidEnvelope)?,
            },
            "bridge" => Grantee::Bridge {
                domain: as_text(&gget("domain")?)?,
                key: as_fixed(&gget("key")?)?
                    .try_into()
                    .map_err(|_| CoreError::InvalidEnvelope)?,
            },
            _ => return Err(CoreError::InvalidEnvelope),
        };
        let category = match as_text(get("category")?)?.as_str() {
            "personal" => Category::Personal,
            "documents" => Category::Documents,
            "commercial" => Category::Commercial,
            _ => return Err(CoreError::InvalidEnvelope),
        };
        let constraints_entries = match get("constraints")? {
            Value::Map(m) => m.clone(),
            _ => return Err(CoreError::InvalidEnvelope),
        };
        let cget = |key: &str| -> Result<Value> {
            constraints_entries
                .iter()
                .find(|(k, _)| matches!(k, Value::Text(k) if k == key))
                .map(|(_, v)| v.clone())
                .ok_or(CoreError::InvalidEnvelope)
        };
        let copt = |key: &str| -> Option<Value> {
            constraints_entries
                .iter()
                .find(|(k, _)| matches!(k, Value::Text(k) if k == key))
                .map(|(_, v)| v.clone())
        };
        let delegation = match copt("delegation") {
            Some(Value::Map(dentries)) => {
                let senders_value = dentries
                    .iter()
                    .find(|(k, _)| matches!(k, Value::Text(k) if k == "legacy_senders"))
                    .map(|(_, v)| v.clone())
                    .ok_or(CoreError::InvalidEnvelope)?;
                match senders_value {
                    Value::Array(items) => {
                        let mut senders = Vec::with_capacity(items.len());
                        for item in &items {
                            senders.push(as_text(item)?);
                        }
                        Some(Delegation {
                            legacy_senders: senders,
                        })
                    }
                    _ => return Err(CoreError::InvalidEnvelope),
                }
            }
            Some(_) => return Err(CoreError::InvalidEnvelope),
            None => None,
        };
        Ok(Self {
            grant_id: fixed32("grant_id")?,
            alias_id: as_fixed(get("alias_id")?)?
                .try_into()
                .map_err(|_| CoreError::InvalidEnvelope)?,
            domain: as_text(get("domain")?)?,
            issuer_pub: fixed32("issuer_pub")?,
            grantee,
            category,
            constraints: GrantConstraints {
                max_messages: as_u64(&cget("max_messages")?)?,
                period_days: as_u64(&cget("period_days")?)?,
                rate_per_day: as_u64(&cget("rate_per_day")?)?,
                max_message_bytes: match copt("max_message_bytes") {
                    Some(v) => Some(as_u64(&v)?),
                    None => None,
                },
                delegation,
            },
            not_before: as_u64(get("not_before")?)?,
            not_after: as_u64(get("not_after")?)?,
            relay: as_text(get("relay")?)?,
            label: match get_opt("label") {
                Some(v) => Some(as_text(v)?),
                None => None,
            },
            signature: as_fixed(get("signature")?)?
                .try_into()
                .map_err(|_| CoreError::InvalidEnvelope)?,
        })
    }
}
