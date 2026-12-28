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
}
