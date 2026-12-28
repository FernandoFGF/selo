//! Admission helpers (RFC-0004): proof-of-work digest/solution search and
//! the RFC 9421 signature-base construction for the SELO v1 profile.

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

/// Leading zero bits of a 32-byte digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// PoW digest: `SHA-256(challenge_id || alias_id || nonce_be64)` (RFC-0004 §4.2).
pub fn pow_digest(challenge_id: &[u8; 32], alias_id: &[u8; 16], nonce: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(challenge_id);
    hasher.update(alias_id);
    hasher.update(nonce.to_be_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Whether `nonce` solves the challenge at `difficulty` leading zero bits.
pub fn pow_valid(
    challenge_id: &[u8; 32],
    alias_id: &[u8; 16],
    nonce: u64,
    difficulty: u32,
) -> bool {
    leading_zero_bits(&pow_digest(challenge_id, alias_id, nonce)) >= difficulty
}

/// Searches `0..max_nonce` for a solution (client-side helper; relays only
/// verify). Returns the first solution found.
pub fn find_pow_solution(
    challenge_id: &[u8; 32],
    alias_id: &[u8; 16],
    difficulty: u32,
    max_nonce: u64,
) -> Option<u64> {
    (0..max_nonce).find(|&nonce| pow_valid(challenge_id, alias_id, nonce, difficulty))
}

/// Inputs for the RFC 9421 signature base under the SELO v1 profile
/// (RFC-0004 §3).
pub struct SignatureBaseInput<'a> {
    /// HTTP method token as sent (uppercase, e.g. `"POST"`).
    pub method: &'a str,
    /// Absolute target URI without query.
    pub target_uri: &'a str,
    /// Raw query including the leading `?`, if any.
    pub query: Option<&'a str>,
    /// `Date` header value.
    pub date: &'a str,
    /// `Content-Digest` header value, if a body is present.
    pub content_digest: Option<&'a str>,
    /// Signature creation time (Unix seconds).
    pub created: u64,
    /// Signature expiry (Unix seconds).
    pub expires: u64,
    /// Base64url nonce string.
    pub nonce: &'a str,
    /// Base32 public key identifying the signer.
    pub keyid: &'a str,
}

/// Builds the RFC 9421 signature base string for the covered components
/// `("@method" "@target-uri" ["@query"] "date" ["content-digest"])` plus
/// the signature parameters, in exactly this order.
pub fn signature_base(input: &SignatureBaseInput<'_>) -> String {
    let mut components: Vec<&str> = vec!["\"@method\"", "\"@target-uri\""];
    if input.query.is_some() {
        components.push("\"@query\"");
    }
    components.push("\"date\"");
    if input.content_digest.is_some() {
        components.push("\"content-digest\"");
    }
    let params = format!(
        "({});created={};expires={};nonce=\"{}\";keyid=\"{}\"",
        components.join(" "),
        input.created,
        input.expires,
        input.nonce,
        input.keyid,
    );

    let mut lines = vec![
        format!("\"@method\": {}", input.method),
        format!("\"@target-uri\": {}", input.target_uri),
    ];
    if let Some(query) = input.query {
        lines.push(format!("\"@query\": {query}"));
    }
    lines.push(format!("\"date\": {}", input.date));
    if let Some(digest) = input.content_digest {
        lines.push(format!("\"content-digest\": {digest}"));
    }
    lines.push(format!("\"@signature-params\": {params}"));
    lines.join("\n")
}

/// Signs a signature base string with an Ed25519 key.
pub fn sign_signature_base(base: &str, signing_key: &SigningKey) -> [u8; 64] {
    signing_key.sign(base.as_bytes()).to_bytes()
}

/// Verifies a signature over a signature base string.
pub fn verify_signature_base(
    base: &str,
    signer_pub: &[u8; 32],
    signature: &[u8; 64],
) -> Result<()> {
    let verifying =
        VerifyingKey::from_bytes(signer_pub).map_err(|_| CoreError::InvalidSignature)?;
    let sig = ed25519_dalek::Signature::from_bytes(signature);
    verifying
        .verify(base.as_bytes(), &sig)
        .map_err(|_| CoreError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_search_and_verify() {
        let challenge = [3u8; 32];
        let alias = [5u8; 16];
        let solution = find_pow_solution(&challenge, &alias, 10, 1_000_000).unwrap();
        assert!(pow_valid(&challenge, &alias, solution, 10));
        assert!(!pow_valid(&challenge, &alias, solution, 250));
    }
}
