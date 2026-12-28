//! `selo-core`: SELO cryptography, canonicalization, objects and test
//! vectors. Pure and I/O-free; entropy, storage and networking live in the
//! client/relay layers.
//!
//! Implemented so far (Phase 2, first slice):
//! - RFC-0001: alias-id base32, root identity, HKDF-SHA512 alias derivation
//!   with Ed25519/X25519 key pairs (`identity`, `base32`).
//! - RFC-0002: SELO dCBOR v1 profile codec (`dcbor`) and signed `Grant`
//!   objects with `grant_id` derivation and verification (`grant`).
//!
//! Dependencies (each justified; see AGENTS.md): `ed25519-dalek` and
//! `x25519-dalek` for RFC 8032/7748 primitives, `hkdf` + `sha2` for
//! HKDF-SHA512/SHA-256, `thiserror` for typed errors with stable codes,
//! `unicode-normalization` for the RFC-0002 NFC check. No custom crypto.

pub mod base32;
pub mod dcbor;
pub mod error;
pub mod grant;
pub mod identity;

pub use dcbor::{Value, decode_strict, encode};
pub use error::{CoreError, Result};
pub use grant::{Category, Delegation, Grant, GrantConstraints, Grantee};
pub use identity::{
    DerivedAlias, alias_signing_key, derive_alias, identity_id, root_public_key, root_signing_key,
    verifying_key,
};
