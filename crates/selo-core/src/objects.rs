//! Signed identity objects (RFC-0001 §4.1–4.2, RFC-0002 §7):
//! `DeviceCert`, `AliasPolicy` and `Revocation`.
//!
//! Each object signs `ASCII(context) || dCBOR(object without signature)`,
//! exactly like `Grant` (RFC-0002 §2).

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

use crate::dcbor::{Value, encode};
use crate::error::{CoreError, Result};
use crate::grant::Category;
use crate::identity::identity_id;

/// Signing context for device certificates.
pub const DEVICE_CERT_CONTEXT: &[u8] = b"selo/device-cert/v1";
/// Signing context for alias policies.
pub const POLICY_CONTEXT: &[u8] = b"selo/policy/v1";
/// Signing context for revocations.
pub const REVOCATION_CONTEXT: &[u8] = b"selo/revocation/v1";

fn text(key: &str) -> Value {
    Value::Text(key.to_owned())
}

fn sign_entries(context: &[u8], entries: &[(Value, Value)], key: &SigningKey) -> Result<[u8; 64]> {
    let canonical = encode(&Value::Map(entries.to_vec()))?;
    let mut message = Vec::with_capacity(context.len() + canonical.len());
    message.extend_from_slice(context);
    message.extend_from_slice(&canonical);
    Ok(key.sign(&message).to_bytes())
}

fn verify_entries(
    context: &[u8],
    entries: &[(Value, Value)],
    pubkey: &[u8; 32],
    signature: &[u8; 64],
) -> Result<()> {
    let verifying = VerifyingKey::from_bytes(pubkey).map_err(|_| CoreError::InvalidSignature)?;
    let canonical = encode(&Value::Map(entries.to_vec()))?;
    let mut message = Vec::with_capacity(context.len() + canonical.len());
    message.extend_from_slice(context);
    message.extend_from_slice(&canonical);
    let sig = ed25519_dalek::Signature::from_bytes(signature);
    verifying
        .verify(&message, &sig)
        .map_err(|_| CoreError::InvalidSignature)
}

/// A root-signed device certificate (RFC-0001).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    /// SHA-256 of the root Ed25519 public key.
    pub identity_id: [u8; 32],
    /// Random 128-bit device identifier.
    pub device_id: [u8; 16],
    /// Device Ed25519 public key.
    pub sign_pub: [u8; 32],
    /// Device X25519 public key.
    pub enc_pub: [u8; 32],
    /// User-visible device name.
    pub label: String,
    /// Issuance time (Unix seconds).
    pub created_at: u64,
    /// Optional expiry (Unix seconds).
    pub not_after: Option<u64>,
    /// Root Ed25519 signature.
    pub signature: [u8; 64],
}

impl DeviceCert {
    /// Builds and root-signs a certificate for a device key pair.
    pub fn signed(
        root_key: &SigningKey,
        device_id: [u8; 16],
        device_signing_key: &SigningKey,
        enc_pub: [u8; 32],
        label: String,
        created_at: u64,
        not_after: Option<u64>,
    ) -> Result<Self> {
        let mut cert = Self {
            identity_id: identity_id(&root_key.verifying_key().to_bytes()),
            device_id,
            sign_pub: device_signing_key.verifying_key().to_bytes(),
            enc_pub,
            label,
            created_at,
            not_after,
            signature: [0u8; 64],
        };
        cert.signature = sign_entries(DEVICE_CERT_CONTEXT, &cert.entries(false), root_key)?;
        Ok(cert)
    }

    fn entries(&self, include_signature: bool) -> Vec<(Value, Value)> {
        let mut entries = vec![
            (text("v"), text("selo/device-cert/v1")),
            (text("identity_id"), Value::Bytes(self.identity_id.to_vec())),
            (text("device_id"), Value::Bytes(self.device_id.to_vec())),
            (text("sign_pub"), Value::Bytes(self.sign_pub.to_vec())),
            (text("enc_pub"), Value::Bytes(self.enc_pub.to_vec())),
            (text("label"), text(&self.label)),
            (text("created_at"), Value::Unsigned(self.created_at)),
        ];
        if let Some(not_after) = self.not_after {
            entries.push((text("not_after"), Value::Unsigned(not_after)));
        }
        if include_signature {
            entries.push((text("signature"), Value::Bytes(self.signature.to_vec())));
        }
        entries
    }

    /// Canonical dCBOR bytes without the `signature` field.
    pub fn canonical_without_signature(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.entries(false)))
    }

    /// Verifies the certificate against the pinned root public key:
    /// `identity_id` must match the key, and the signature must verify.
    pub fn verify(&self, root_sign_pub: &[u8; 32]) -> Result<()> {
        if identity_id(root_sign_pub) != self.identity_id {
            return Err(CoreError::IdentityMismatch);
        }
        verify_entries(
            DEVICE_CERT_CONTEXT,
            &self.entries(false),
            root_sign_pub,
            &self.signature,
        )
    }
}

/// One active device entry inside an `AliasPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDevice {
    /// Device identifier.
    pub device_id: [u8; 16],
    /// Device Ed25519 public key.
    pub sign_pub: [u8; 32],
    /// Device X25519 public key (HPKE recipient).
    pub enc_pub: [u8; 32],
}

/// Alias lifecycle state in a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyState {
    /// Accepting deliveries under grants/contact requests.
    Active,
    /// Disabled: no new deliveries.
    Disabled,
}

impl PolicyState {
    /// Canonical text form.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }
}

/// How an alias admits senders without a grant (RFC-0001, ADR-0003).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Only grant holders may write.
    GrantsOnly,
    /// Unknown senders may send short contact requests (proof of work).
    ContactRequests {
        /// Required leading zero bits of the PoW hash.
        pow_difficulty: u64,
    },
    /// An external admission extension decides (e.g. postage).
    Extension {
        /// Extension identifier, e.g. `selo.ext.postage/v1`.
        extension_id: String,
        /// Opaque extension parameters (dCBOR map bytes).
        params: Vec<u8>,
    },
}

/// Per-alias size limits published in the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyLimits {
    /// Maximum `content_size` of a `"message"` envelope.
    pub max_message_bytes: u64,
    /// Maximum plaintext size of a single attachment blob.
    pub max_attachment_bytes: u64,
    /// Maximum `content_size` of a `"contact_request"` envelope.
    pub contact_request_max_bytes: u64,
}

/// A signed alias policy (RFC-0001): devices, categories, admission, limits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasPolicy {
    /// Destination alias.
    pub alias_id: [u8; 16],
    /// Alias Ed25519 public key (verifies `signature`).
    pub sign_pub: [u8; 32],
    /// Authoritative relay domain.
    pub domain: String,
    /// Authoritative relay URL.
    pub relay_url: String,
    /// Monotonic serial; resolves races between devices.
    pub policy_serial: u64,
    /// Lifecycle state.
    pub state: PolicyState,
    /// Active devices and their keys.
    pub devices: Vec<PolicyDevice>,
    /// Categories this alias accepts.
    pub accepted_categories: Vec<Category>,
    /// Admission mode.
    pub admission: Admission,
    /// Size limits.
    pub limits: PolicyLimits,
    /// Last update time (Unix seconds).
    pub updated_at: u64,
    /// Alias Ed25519 signature.
    pub signature: [u8; 64],
}

fn admission_value(admission: &Admission) -> Value {
    match admission {
        Admission::GrantsOnly => Value::Map(vec![(text("mode"), text("grants_only"))]),
        Admission::ContactRequests { pow_difficulty } => Value::Map(vec![
            (text("mode"), text("contact_requests")),
            (text("pow_difficulty"), Value::Unsigned(*pow_difficulty)),
        ]),
        Admission::Extension {
            extension_id,
            params,
        } => Value::Map(vec![
            (text("mode"), text("extension")),
            (text("extension_id"), text(extension_id)),
            (text("params"), Value::Bytes(params.clone())),
        ]),
    }
}

impl AliasPolicy {
    /// Builds and signs a policy with the alias key. The first policy of an
    /// alias uses `policy_serial = 1` (RFC-0004 §4.1).
    #[allow(clippy::too_many_arguments)]
    pub fn signed(
        signing_key: &SigningKey,
        alias_id: [u8; 16],
        domain: String,
        relay_url: String,
        policy_serial: u64,
        state: PolicyState,
        devices: Vec<PolicyDevice>,
        accepted_categories: Vec<Category>,
        admission: Admission,
        limits: PolicyLimits,
        updated_at: u64,
    ) -> Result<Self> {
        let mut policy = Self {
            alias_id,
            sign_pub: signing_key.verifying_key().to_bytes(),
            domain,
            relay_url,
            policy_serial,
            state,
            devices,
            accepted_categories,
            admission,
            limits,
            updated_at,
            signature: [0u8; 64],
        };
        policy.signature = sign_entries(POLICY_CONTEXT, &policy.entries(false), signing_key)?;
        Ok(policy)
    }

    fn entries(&self, include_signature: bool) -> Vec<(Value, Value)> {
        let devices = self
            .devices
            .iter()
            .map(|d| {
                Value::Map(vec![
                    (text("device_id"), Value::Bytes(d.device_id.to_vec())),
                    (text("sign_pub"), Value::Bytes(d.sign_pub.to_vec())),
                    (text("enc_pub"), Value::Bytes(d.enc_pub.to_vec())),
                ])
            })
            .collect();
        let categories = self
            .accepted_categories
            .iter()
            .map(|c| Value::Text(c.as_str().to_owned()))
            .collect();
        let mut entries = vec![
            (text("v"), text("selo/policy/v1")),
            (text("alias_id"), Value::Bytes(self.alias_id.to_vec())),
            (text("sign_pub"), Value::Bytes(self.sign_pub.to_vec())),
            (text("domain"), text(&self.domain)),
            (text("relay_url"), text(&self.relay_url)),
            (text("policy_serial"), Value::Unsigned(self.policy_serial)),
            (text("state"), text(self.state.as_str())),
            (text("devices"), Value::Array(devices)),
            (text("accepted_categories"), Value::Array(categories)),
            (text("admission"), admission_value(&self.admission)),
            (
                text("limits"),
                Value::Map(vec![
                    (
                        text("max_message_bytes"),
                        Value::Unsigned(self.limits.max_message_bytes),
                    ),
                    (
                        text("max_attachment_bytes"),
                        Value::Unsigned(self.limits.max_attachment_bytes),
                    ),
                    (
                        text("contact_request_max_bytes"),
                        Value::Unsigned(self.limits.contact_request_max_bytes),
                    ),
                ]),
            ),
            (text("updated_at"), Value::Unsigned(self.updated_at)),
        ];
        if include_signature {
            entries.push((text("signature"), Value::Bytes(self.signature.to_vec())));
        }
        entries
    }

    /// Canonical dCBOR bytes without the `signature` field.
    pub fn canonical_without_signature(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.entries(false)))
    }

    /// Verifies the policy signature against its own `sign_pub`.
    pub fn verify(&self) -> Result<()> {
        verify_entries(
            POLICY_CONTEXT,
            &self.entries(false),
            &self.sign_pub,
            &self.signature,
        )
    }
}

/// A grant revocation (RFC-0002 §7), signed by the alias key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    /// Alias that issued the grant.
    pub alias_id: [u8; 16],
    /// Grant being revoked.
    pub grant_id: [u8; 32],
    /// Revocation time (Unix seconds).
    pub revoked_at: u64,
    /// Optional free-text reason.
    pub reason: Option<String>,
    /// Alias Ed25519 signature.
    pub signature: [u8; 64],
}

impl Revocation {
    /// Builds and signs a revocation.
    pub fn signed(
        signing_key: &SigningKey,
        alias_id: [u8; 16],
        grant_id: [u8; 32],
        revoked_at: u64,
        reason: Option<String>,
    ) -> Result<Self> {
        let mut revocation = Self {
            alias_id,
            grant_id,
            revoked_at,
            reason,
            signature: [0u8; 64],
        };
        revocation.signature =
            sign_entries(REVOCATION_CONTEXT, &revocation.entries(false), signing_key)?;
        Ok(revocation)
    }

    fn entries(&self, include_signature: bool) -> Vec<(Value, Value)> {
        let mut entries = vec![
            (text("v"), text("selo/revocation/v1")),
            (text("alias_id"), Value::Bytes(self.alias_id.to_vec())),
            (text("grant_id"), Value::Bytes(self.grant_id.to_vec())),
            (text("revoked_at"), Value::Unsigned(self.revoked_at)),
        ];
        if let Some(reason) = &self.reason {
            entries.push((text("reason"), text(reason)));
        }
        if include_signature {
            entries.push((text("signature"), Value::Bytes(self.signature.to_vec())));
        }
        entries
    }

    /// Canonical dCBOR bytes without the `signature` field.
    pub fn canonical_without_signature(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.entries(false)))
    }

    /// Verifies the revocation signature against the alias public key.
    pub fn verify(&self, alias_sign_pub: &[u8; 32]) -> Result<()> {
        verify_entries(
            REVOCATION_CONTEXT,
            &self.entries(false),
            alias_sign_pub,
            &self.signature,
        )
    }
}

// ---------------------------------------------------------------------------
// Wire parsing (strict schemas, same style as envelope/grant parsers)
// ---------------------------------------------------------------------------

type MapEntries = Vec<(Value, Value)>;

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
    as_bytes(value)?
        .try_into()
        .map_err(|_| CoreError::InvalidEnvelope)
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

impl DeviceCert {
    /// Full canonical dCBOR encoding including the signature.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.entries(true)))
    }

    /// Parses a certificate from canonical dCBOR bytes (strict).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value = crate::dcbor::decode_strict(bytes)?;
        let entries = as_map(&value)?;
        check_keys(
            entries,
            &[
                "v",
                "identity_id",
                "device_id",
                "sign_pub",
                "enc_pub",
                "label",
                "created_at",
                "not_after",
                "signature",
            ],
        )?;
        if as_text(map_get(entries, "v")?)? != "selo/device-cert/v1" {
            return Err(CoreError::InvalidEnvelope);
        }
        Ok(Self {
            identity_id: as_fixed(map_get(entries, "identity_id")?)?,
            device_id: as_fixed(map_get(entries, "device_id")?)?,
            sign_pub: as_fixed(map_get(entries, "sign_pub")?)?,
            enc_pub: as_fixed(map_get(entries, "enc_pub")?)?,
            label: as_text(map_get(entries, "label")?)?,
            created_at: as_u64(map_get(entries, "created_at")?)?,
            not_after: match map_get_opt(entries, "not_after") {
                Some(v) => Some(as_u64(v)?),
                None => None,
            },
            signature: as_fixed(map_get(entries, "signature")?)?,
        })
    }
}

impl AliasPolicy {
    /// Full canonical dCBOR encoding including the signature.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.entries(true)))
    }

    /// Parses a policy from canonical dCBOR bytes (strict).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value = crate::dcbor::decode_strict(bytes)?;
        let entries = as_map(&value)?;
        check_keys(
            entries,
            &[
                "v",
                "alias_id",
                "sign_pub",
                "domain",
                "relay_url",
                "policy_serial",
                "state",
                "devices",
                "accepted_categories",
                "admission",
                "limits",
                "updated_at",
                "signature",
            ],
        )?;
        if as_text(map_get(entries, "v")?)? != "selo/policy/v1" {
            return Err(CoreError::InvalidEnvelope);
        }
        let mut devices = Vec::new();
        for item in as_array(map_get(entries, "devices")?)? {
            let d = as_map(item)?;
            check_keys(d, &["device_id", "sign_pub", "enc_pub"])?;
            devices.push(PolicyDevice {
                device_id: as_fixed(map_get(d, "device_id")?)?,
                sign_pub: as_fixed(map_get(d, "sign_pub")?)?,
                enc_pub: as_fixed(map_get(d, "enc_pub")?)?,
            });
        }
        let mut categories = Vec::new();
        for item in as_array(map_get(entries, "accepted_categories")?)? {
            categories.push(Category::from_wire_str(&as_text(item)?)?);
        }
        let adm = as_map(map_get(entries, "admission")?)?;
        let admission = match as_text(map_get(adm, "mode")?)?.as_str() {
            "grants_only" => {
                check_keys(adm, &["mode"])?;
                Admission::GrantsOnly
            }
            "contact_requests" => {
                check_keys(adm, &["mode", "pow_difficulty"])?;
                Admission::ContactRequests {
                    pow_difficulty: as_u64(map_get(adm, "pow_difficulty")?)?,
                }
            }
            "extension" => {
                check_keys(adm, &["mode", "extension_id", "params"])?;
                Admission::Extension {
                    extension_id: as_text(map_get(adm, "extension_id")?)?,
                    params: as_bytes(map_get(adm, "params")?)?,
                }
            }
            _ => return Err(CoreError::InvalidEnvelope),
        };
        let limits = as_map(map_get(entries, "limits")?)?;
        check_keys(
            limits,
            &[
                "max_message_bytes",
                "max_attachment_bytes",
                "contact_request_max_bytes",
            ],
        )?;
        Ok(Self {
            alias_id: as_fixed(map_get(entries, "alias_id")?)?,
            sign_pub: as_fixed(map_get(entries, "sign_pub")?)?,
            domain: as_text(map_get(entries, "domain")?)?,
            relay_url: as_text(map_get(entries, "relay_url")?)?,
            policy_serial: as_u64(map_get(entries, "policy_serial")?)?,
            state: match as_text(map_get(entries, "state")?)?.as_str() {
                "active" => PolicyState::Active,
                "disabled" => PolicyState::Disabled,
                _ => return Err(CoreError::InvalidEnvelope),
            },
            devices,
            accepted_categories: categories,
            admission,
            limits: PolicyLimits {
                max_message_bytes: as_u64(map_get(limits, "max_message_bytes")?)?,
                max_attachment_bytes: as_u64(map_get(limits, "max_attachment_bytes")?)?,
                contact_request_max_bytes: as_u64(map_get(limits, "contact_request_max_bytes")?)?,
            },
            updated_at: as_u64(map_get(entries, "updated_at")?)?,
            signature: as_fixed(map_get(entries, "signature")?)?,
        })
    }
}

impl Revocation {
    /// Full canonical dCBOR encoding including the signature.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        encode(&Value::Map(self.entries(true)))
    }

    /// Parses a revocation from canonical dCBOR bytes (strict).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let value = crate::dcbor::decode_strict(bytes)?;
        let entries = as_map(&value)?;
        check_keys(
            entries,
            &[
                "v",
                "alias_id",
                "grant_id",
                "revoked_at",
                "reason",
                "signature",
            ],
        )?;
        if as_text(map_get(entries, "v")?)? != "selo/revocation/v1" {
            return Err(CoreError::InvalidEnvelope);
        }
        Ok(Self {
            alias_id: as_fixed(map_get(entries, "alias_id")?)?,
            grant_id: as_fixed(map_get(entries, "grant_id")?)?,
            revoked_at: as_u64(map_get(entries, "revoked_at")?)?,
            reason: match map_get_opt(entries, "reason") {
                Some(v) => Some(as_text(v)?),
                None => None,
            },
            signature: as_fixed(map_get(entries, "signature")?)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant::Category;
    use ed25519_dalek::SigningKey;

    #[test]
    fn device_cert_and_policy_round_trip() {
        let root = SigningKey::from_bytes(&[7u8; 32]);
        let device = SigningKey::from_bytes(&[9u8; 32]);
        let cert = DeviceCert::signed(
            &root,
            [1u8; 16],
            &device,
            [3u8; 32],
            "Laptop".into(),
            100,
            None,
        )
        .unwrap();
        cert.verify(&root.verifying_key().to_bytes()).unwrap();
        assert!(cert.verify(&[0u8; 32]).is_err());
        assert_eq!(
            DeviceCert::from_bytes(&cert.to_bytes().unwrap()).unwrap(),
            cert
        );

        let revocation = Revocation::signed(&device, [2u8; 16], [4u8; 32], 200, None).unwrap();
        revocation
            .verify(&device.verifying_key().to_bytes())
            .unwrap();
        assert_eq!(
            Revocation::from_bytes(&revocation.to_bytes().unwrap()).unwrap(),
            revocation
        );

        let policy = AliasPolicy::signed(
            &device,
            [2u8; 16],
            "relay.example".into(),
            "https://relay.example".into(),
            1,
            PolicyState::Active,
            vec![PolicyDevice {
                device_id: [1u8; 16],
                sign_pub: device.verifying_key().to_bytes(),
                enc_pub: [3u8; 32],
            }],
            vec![Category::Documents],
            Admission::GrantsOnly,
            PolicyLimits {
                max_message_bytes: 10,
                max_attachment_bytes: 20,
                contact_request_max_bytes: 30,
            },
            100,
        )
        .unwrap();
        policy.verify().unwrap();
        assert_eq!(
            AliasPolicy::from_bytes(&policy.to_bytes().unwrap()).unwrap(),
            policy
        );
    }
}
