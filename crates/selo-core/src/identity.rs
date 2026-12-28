//! Root identity and per-alias key derivation (RFC-0001).
//!
//! Deterministic and I/O-free: entropy generation happens in the client
//! layer. Nothing here logs or persists secrets; generated seeds are
//! returned as plain arrays for the keystore layer to protect.

use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

/// HKDF salt prefix for alias derivation (RFC-0001 §Key hierarchy).
const ALIAS_SALT_PREFIX: &[u8] = b"selo/alias/v1";

/// Derived key material for one alias.
#[derive(Clone, Debug)]
pub struct DerivedAlias {
    /// Ed25519 secret seed of the alias.
    pub sign_seed: [u8; 32],
    /// X25519 private key of the alias (reference key; encryption uses
    /// device keys, RFC-0003).
    pub agree_seed: [u8; 32],
    /// Ed25519 public key of the alias.
    pub sign_pub: [u8; 32],
    /// X25519 public key of the alias.
    pub agree_pub: [u8; 32],
}

/// The root Ed25519 signing key: first 32 bytes of the BIP39 seed (RFC-0001).
pub fn root_signing_key(root_seed: &[u8; 64]) -> SigningKey {
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&root_seed[0..32]);
    SigningKey::from_bytes(&seed)
}

/// The root Ed25519 public key.
pub fn root_public_key(root_seed: &[u8; 64]) -> [u8; 32] {
    root_signing_key(root_seed).verifying_key().to_bytes()
}

/// `identity_id = SHA-256(root_sign_pub)` (RFC-0001).
pub fn identity_id(root_sign_pub: &[u8; 32]) -> [u8; 32] {
    let digest = Sha256::digest(root_sign_pub);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Derives alias sign/agreement seeds and public keys from the root seed:
///
/// `salt = "selo/alias/v1" || alias_id`, `HKDF-SHA512(root_seed)`, 64 bytes
/// split into signing seed (first 32) and agreement seed (last 32).
pub fn derive_alias(root_seed: &[u8; 64], alias_id: &[u8; 16]) -> DerivedAlias {
    let mut salt = Vec::with_capacity(ALIAS_SALT_PREFIX.len() + 16);
    salt.extend_from_slice(ALIAS_SALT_PREFIX);
    salt.extend_from_slice(alias_id);

    let hkdf = Hkdf::<Sha512>::new(Some(&salt), root_seed);
    let mut okm = [0u8; 64];
    hkdf.expand(&[], &mut okm)
        .expect("HKDF-SHA512 expand of 64 bytes cannot fail");

    let mut sign_seed = [0u8; 32];
    let mut agree_seed = [0u8; 32];
    sign_seed.copy_from_slice(&okm[0..32]);
    agree_seed.copy_from_slice(&okm[32..64]);

    let signing = SigningKey::from_bytes(&sign_seed);
    let sign_pub = signing.verifying_key().to_bytes();
    let agree_secret = StaticSecret::from(agree_seed);
    let agree_pub = X25519PublicKey::from(&agree_secret).to_bytes();

    DerivedAlias {
        sign_seed,
        agree_seed,
        sign_pub,
        agree_pub,
    }
}

/// X25519 public key for an agreement seed (device keys in RFC-0001).
pub fn agreement_public(agree_seed: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*agree_seed);
    X25519PublicKey::from(&secret).to_bytes()
}

/// Builds an alias signing key from derived seed material.
pub fn alias_signing_key(derived: &DerivedAlias) -> SigningKey {
    SigningKey::from_bytes(&derived.sign_seed)
}

/// Builds the verifying key for an alias public key.
pub fn verifying_key(sign_pub: &[u8; 32]) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(sign_pub).ok()
}
