//! Passphrase-encrypted backups (RFC-0001 §Local storage, RFC-0003
//! primitives): Argon2id key derivation + XChaCha20-Poly1305.
//!
//! Wire format (all integers big-endian):
//!
//! ```text
//! "SELOBAK1" (8) || salt (16) || mem_kib u32 || iterations u32
//!              || parallelism u32 || nonce (24) || ciphertext
//! ```
//!
//! The AEAD AAD is every header byte before the ciphertext, so tampering
//! with salt or parameters breaks decryption. Parameters read from an
//! untrusted backup are capped **before** any derivation runs.

use argon2::{Algorithm, Argon2, ParamsBuilder, Version};

use crate::envelope::xchacha_decrypt;
use crate::envelope::xchacha_encrypt;
use crate::error::{CoreError, Result};

const MAGIC: &[u8; 8] = b"SELOBAK1";
const HEADER_LEN: usize = 8 + 16 + 12 + 24;
const KEY_LEN: usize = 32;

/// Upper bound accepted for `mem_kib` from untrusted backups (1 GiB).
const MAX_MEM_KIB: u32 = 1_048_576;
/// Upper bound accepted for iterations.
const MAX_ITERATIONS: u32 = 100;
/// Upper bound accepted for parallelism (lanes/threads).
const MAX_PARALLELISM: u32 = 16;

/// Argon2id cost parameters for backup encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupParams {
    /// Memory size in KiB.
    pub mem_kib: u32,
    /// Number of passes.
    pub iterations: u32,
    /// Degree of parallelism.
    pub parallelism: u32,
}

impl Default for BackupParams {
    /// RFC 9106 first-recommended parameters (64 MiB, t=3, p=4).
    fn default() -> Self {
        Self {
            mem_kib: 65_536,
            iterations: 3,
            parallelism: 4,
        }
    }
}

impl BackupParams {
    fn validate(&self) -> Result<()> {
        let ok = self.mem_kib >= 8 * self.parallelism
            && self.mem_kib <= MAX_MEM_KIB
            && (1..=MAX_ITERATIONS).contains(&self.iterations)
            && (1..=MAX_PARALLELISM).contains(&self.parallelism);
        if ok {
            Ok(())
        } else {
            Err(CoreError::InvalidBackupParameters)
        }
    }
}

fn derive_key(passphrase: &str, salt: &[u8; 16], params: BackupParams) -> Result<[u8; 32]> {
    params.validate()?;
    let params = ParamsBuilder::new()
        .m_cost(params.mem_kib)
        .t_cost(params.iterations)
        .p_cost(params.parallelism)
        .output_len(KEY_LEN)
        .build()
        .map_err(|_| CoreError::InvalidBackupParameters)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| CoreError::InvalidBackupParameters)?;
    Ok(key)
}

/// Encrypts `plaintext` into a backup blob under `passphrase`.
/// Salt and nonce are caller-supplied (OS CSPRNG in the client layer).
pub fn encrypt_backup(
    plaintext: &[u8],
    passphrase: &str,
    salt: [u8; 16],
    nonce: [u8; 24],
    params: BackupParams,
) -> Result<Vec<u8>> {
    let key = derive_key(passphrase, &salt, params)?;
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + 16);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&params.mem_kib.to_be_bytes());
    out.extend_from_slice(&params.iterations.to_be_bytes());
    out.extend_from_slice(&params.parallelism.to_be_bytes());
    out.extend_from_slice(&nonce);
    let ciphertext = xchacha_encrypt(&key, &nonce, &out, plaintext)?;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypts a backup blob. Stored parameters are validated against the
/// caps before derivation; any tampering fails AEAD verification.
pub fn decrypt_backup(bytes: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    if bytes.len() < HEADER_LEN + 16 || &bytes[0..8] != MAGIC {
        return Err(CoreError::InvalidBackup);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&bytes[8..24]);
    let read_u32 =
        |at: usize| u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let params = BackupParams {
        mem_kib: read_u32(24),
        iterations: read_u32(28),
        parallelism: read_u32(32),
    };
    // Caps first: never derive with attacker-chosen costs.
    params.validate()?;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&bytes[36..60]);
    let key = derive_key(passphrase, &salt, params)?;
    xchacha_decrypt(&key, &nonce, &bytes[..HEADER_LEN], &bytes[HEADER_LEN..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_params() -> BackupParams {
        BackupParams {
            mem_kib: 64,
            iterations: 3,
            parallelism: 1,
        }
    }

    #[test]
    fn round_trip_and_wrong_passphrase() {
        let blob = encrypt_backup(
            b"seed-bytes",
            "correct horse",
            [1u8; 16],
            [2u8; 24],
            test_params(),
        )
        .unwrap();
        assert_eq!(
            decrypt_backup(&blob, "correct horse").unwrap(),
            b"seed-bytes"
        );
        assert!(decrypt_backup(&blob, "wrong").is_err());
    }

    #[test]
    fn rejects_absurd_stored_params_without_deriving() {
        let mut blob = encrypt_backup(b"x", "pw", [1u8; 16], [2u8; 24], test_params()).unwrap();
        // mem_kib := u32::MAX in the header.
        blob[24..28].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decrypt_backup(&blob, "pw"),
            Err(CoreError::InvalidBackupParameters)
        ));
    }
}
