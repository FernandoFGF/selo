//! `selo-core`: SELO cryptography, canonicalization, objects and test
//! vectors. Pure and I/O-free; entropy, storage and networking live in the
//! client/relay layers.
//!
//! Implemented so far (Phase 2):
//! - RFC-0001: alias-id base32, root identity, HKDF-SHA512 alias derivation
//!   with Ed25519/X25519 key pairs (`identity`, `base32`).
//! - RFC-0002: SELO dCBOR v1 profile codec (`dcbor`) and signed `Grant`
//!   objects with `grant_id` derivation and verification (`grant`).
//! - RFC-0001/0002 objects: `DeviceCert`, `AliasPolicy`, `Revocation`
//!   (`objects`).
//! - RFC-0003: envelopes with HPKE wraps per device, XChaCha20-Poly1305
//!   content encryption, sender signatures and encrypted blobs (`envelope`).
//!
//! Dependencies (each justified; see AGENTS.md): `ed25519-dalek` and
//! `x25519-dalek` for RFC 8032/7748 primitives, `hkdf` + `sha2` for
//! HKDF-SHA512/SHA-256, `hpke` (RFC 9180, X25519/HKDF-SHA256/
//! ChaCha20-Poly1305 suite only) and `chacha20poly1305` for envelope and
//! blob encryption, `thiserror` for typed errors with stable codes,
//! `unicode-normalization` for the RFC-0002 NFC check. No custom crypto.

pub mod admission;
pub mod attestation;
pub mod backup;
pub mod base32;
pub mod bip39;
pub mod dcbor;
pub mod envelope;
pub mod error;
pub mod grant;
pub mod identity;
pub mod objects;

pub use admission::{
    SignatureBaseInput, find_pow_solution, leading_zero_bits, pow_digest, pow_valid,
    sign_signature_base, signature_base, verify_signature_base,
};
pub use attestation::{DomainAttestation, is_attested, parse_attestation};
pub use backup::{BackupParams, decrypt_backup, encrypt_backup};
pub use bip39::{mnemonic_from_entropy, mnemonic_to_entropy, root_seed_from_mnemonic};

pub use dcbor::{Value, decode_strict, encode};
pub use envelope::{
    AdmissionRef, AttachmentRef, ClearHeader, Envelope, LegacyPayload, LegacyProvenance,
    MessageKind, Payload, Provenance, RecipientWrap, Sender, decrypt_blob, encrypt_blob,
    open as open_envelope, seal as seal_envelope, sign_sender, verify_sender,
};
pub use error::{CoreError, Result};
pub use grant::{Category, Delegation, Grant, GrantConstraints, Grantee};
pub use identity::{
    DerivedAlias, agreement_public, alias_signing_key, derive_alias, identity_id, root_public_key,
    root_signing_key, verifying_key,
};
pub use objects::{
    Admission, AliasPolicy, DeviceCert, PolicyDevice, PolicyLimits, PolicyState, Revocation,
};
