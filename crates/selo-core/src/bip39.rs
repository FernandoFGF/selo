//! BIP39 mnemonic handling for the root seed (RFC-0001).
//!
//! The `bip39` crate owns the wordlist and checksum logic; this module pins
//! the SELO shape: 32-byte (256-bit) entropy ⇔ 24 English words, and the
//! PBKDF2 seed derivation with an optional passphrase.

use bip39::Mnemonic;

use crate::error::{CoreError, Result};

/// Encodes 32 bytes of entropy as a 24-word English mnemonic.
pub fn mnemonic_from_entropy(entropy: &[u8; 32]) -> Result<String> {
    let mnemonic = Mnemonic::from_entropy(entropy).map_err(|_| CoreError::InvalidMnemonic)?;
    Ok(mnemonic.to_string())
}

/// Derives the 64-byte root seed from a mnemonic and passphrase
/// (BIP39 PBKDF2-HMAC-SHA512, 2048 rounds, NFKD-normalized).
pub fn root_seed_from_mnemonic(mnemonic: &str, passphrase: &str) -> Result<[u8; 64]> {
    let parsed: Mnemonic = mnemonic.parse().map_err(|_| CoreError::InvalidMnemonic)?;
    Ok(parsed.to_seed(passphrase))
}

/// Recovers the 32-byte entropy from a validated 24-word mnemonic.
pub fn mnemonic_to_entropy(mnemonic: &str) -> Result<[u8; 32]> {
    let parsed: Mnemonic = mnemonic.parse().map_err(|_| CoreError::InvalidMnemonic)?;
    let entropy = parsed.to_entropy();
    entropy.try_into().map_err(|_| CoreError::InvalidMnemonic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_entropy_known_vector() {
        // Official BIP39 vector: 256 bits of zeros.
        let phrase = mnemonic_from_entropy(&[0u8; 32]).unwrap();
        let expected = format!("{}art", "abandon ".repeat(23));
        assert_eq!(phrase, expected);
        assert_eq!(mnemonic_to_entropy(&phrase).unwrap(), [0u8; 32]);
        // Wrong checksum must be rejected.
        let bad = format!("{}zoo", "abandon ".repeat(23));
        assert!(mnemonic_to_entropy(&bad).is_err());
    }
}
