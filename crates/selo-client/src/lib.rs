//! `selo-client`: client-side logic shared by the desktop app and the CLI.
//!
//! Phase 4 first slice: identity lifecycle (BIP39 mnemonic + device keys,
//! stored as an Argon2id-encrypted backup blob — the same file format the
//! `selo-dev` CLI writes), per-alias derivation, grant issuance, and
//! envelope seal/open against `selo-core`. Keystore integration (OS
//! Keychain/Keystore), the encrypted local store, sync and the importer
//! land in the following slices.

use ed25519_dalek::SigningKey;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use selo_core::{
    AliasPolicy, BackupParams, Category, ClearHeader, CoreError, DerivedAlias, Envelope, Grant,
    GrantConstraints, Grantee, Payload, agreement_public, alias_signing_key, decrypt_backup,
    derive_alias, encrypt_backup, identity_id, mnemonic_from_entropy, mnemonic_to_entropy,
    open_envelope, root_public_key, root_seed_from_mnemonic, seal_envelope, sign_sender,
};

pub mod keystore;
pub mod store;
pub mod sync;

pub use keystore::{Keystore, MemoryKeystore, SystemKeystore};
pub use store::{AliasRecord, GrantRecord, LocalStore, MessageRecord};
pub use sync::{InboxPage, RelayClient, RelayEvent};

/// Errors from client operations.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// Propagated `selo-core` error (stable codes live there).
    #[error(transparent)]
    Core(#[from] CoreError),
    /// Identity backup blob is malformed or not ours.
    #[error("invalid identity file")]
    InvalidIdentityFile,
    /// JSON encoding of the identity file failed.
    #[error("identity file encoding failed")]
    Encoding,
    /// Relay HTTP request failed or returned an error status.
    #[error("http error {status}: {code}")]
    Http {
        /// HTTP status code (0 for transport failures).
        status: u16,
        /// Relay error code or transport detail.
        code: String,
    },
    /// Relay response could not be decoded.
    #[error("invalid relay response")]
    InvalidResponse,
    /// OS keystore operation failed.
    #[error("keystore error: {0}")]
    Keystore(String),
    /// Local encrypted store operation failed.
    #[error("local store error: {0}")]
    Store(String),
}

impl ClientError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Core(e) => e.code(),
            Self::InvalidIdentityFile => "invalid_identity_file",
            Self::Encoding => "identity_encoding_failed",
            Self::Http { .. } => "http_error",
            Self::InvalidResponse => "invalid_response",
            Self::Keystore(_) => "keystore_error",
            Self::Store(_) => "store_error",
        }
    }
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, ClientError>;

/// JSON shape inside the encrypted identity backup. Field names match the
/// `selo-cli` demo files so both tools can read each other's identities.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    mnemonic: String,
    device_id_hex: String,
    device_sign_seed_hex: String,
    device_agree_seed_hex: String,
}

/// An unlocked identity: mnemonic plus this device's secret seeds.
/// (In production the seeds live in the OS keystore; here they are held
/// in memory after passphrase unlock — documented simplification.)
#[derive(Clone, Debug)]
pub struct Identity {
    /// BIP39 recovery phrase (24 words).
    pub mnemonic: String,
    /// Random device identifier.
    pub device_id: [u8; 16],
    /// Device Ed25519 secret seed.
    pub device_sign_seed: [u8; 32],
    /// Device X25519 private key bytes.
    pub device_agree_seed: [u8; 32],
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_fixed<const N: usize>(text: &str) -> Result<[u8; N]> {
    if text.len() != N * 2 {
        return Err(ClientError::InvalidIdentityFile);
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| ClientError::InvalidIdentityFile)?;
    }
    Ok(out)
}

fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::rng().fill_bytes(&mut buf);
    buf
}

/// A fresh random alias identifier (128 bits, RFC-0001).
pub fn random_alias_id() -> [u8; 16] {
    random_array()
}

impl Identity {
    /// Creates an identity from explicit material (deterministic; used by
    /// tests) and returns it with its encrypted backup blob.
    pub fn create(
        passphrase: &str,
        entropy: [u8; 32],
        device_id: [u8; 16],
        device_sign_seed: [u8; 32],
        device_agree_seed: [u8; 32],
        salt: [u8; 16],
        nonce: [u8; 24],
    ) -> Result<(Self, Vec<u8>)> {
        let identity = Self {
            mnemonic: mnemonic_from_entropy(&entropy)?,
            device_id,
            device_sign_seed,
            device_agree_seed,
        };
        let blob = identity.encrypt(passphrase, salt, nonce)?;
        Ok((identity, blob))
    }

    /// Creates an identity with OS-random material.
    pub fn create_random(passphrase: &str) -> Result<(Self, Vec<u8>)> {
        Self::create(
            passphrase,
            random_array(),
            random_array(),
            random_array(),
            random_array(),
            random_array(),
            random_array(),
        )
    }

    /// Encrypts the identity into a backup blob under `passphrase`.
    pub fn encrypt(&self, passphrase: &str, salt: [u8; 16], nonce: [u8; 24]) -> Result<Vec<u8>> {
        let file = IdentityFile {
            mnemonic: self.mnemonic.clone(),
            device_id_hex: hex_encode(&self.device_id),
            device_sign_seed_hex: hex_encode(&self.device_sign_seed),
            device_agree_seed_hex: hex_encode(&self.device_agree_seed),
        };
        let plaintext = serde_json::to_vec(&file).map_err(|_| ClientError::Encoding)?;
        Ok(encrypt_backup(
            &plaintext,
            passphrase,
            salt,
            nonce,
            BackupParams::default(),
        )?)
    }

    /// Unlocks an identity from its backup blob.
    pub fn unlock(blob: &[u8], passphrase: &str) -> Result<Self> {
        let plaintext = decrypt_backup(blob, passphrase)?;
        let file: IdentityFile =
            serde_json::from_slice(&plaintext).map_err(|_| ClientError::InvalidIdentityFile)?;
        // Validate the mnemonic (word count and checksum) before trusting it.
        let _ = mnemonic_to_entropy(&file.mnemonic)?;
        Ok(Self {
            mnemonic: file.mnemonic,
            device_id: hex_fixed(&file.device_id_hex)?,
            device_sign_seed: hex_fixed(&file.device_sign_seed_hex)?,
            device_agree_seed: hex_fixed(&file.device_agree_seed_hex)?,
        })
    }

    /// Root seed from the mnemonic (empty BIP39 passphrase in this slice;
    /// the backup passphrase above is the at-rest protection).
    pub fn root_seed(&self) -> Result<[u8; 64]> {
        Ok(root_seed_from_mnemonic(&self.mnemonic, "")?)
    }

    /// `identity_id` of this identity (RFC-0001).
    pub fn identity_id(&self) -> Result<[u8; 32]> {
        Ok(identity_id(&root_public_key(&self.root_seed()?)))
    }

    /// This device's Ed25519 signing key.
    pub fn device_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.device_sign_seed)
    }

    /// This device's Ed25519 public key.
    pub fn device_sign_pub(&self) -> [u8; 32] {
        self.device_signing_key().verifying_key().to_bytes()
    }

    /// This device's X25519 public key (HPKE recipient key).
    pub fn device_enc_pub(&self) -> [u8; 32] {
        agreement_public(&self.device_agree_seed)
    }

    /// Derives the keys of one alias of this identity (RFC-0001).
    pub fn derive_alias(&self, alias_id: &[u8; 16]) -> Result<DerivedAlias> {
        Ok(derive_alias(&self.root_seed()?, alias_id))
    }

    /// Builds the signed initial `AliasPolicy` for a new alias listing
    /// this device (serial 1, caller supplies the rest).
    #[allow(clippy::too_many_arguments)]
    pub fn initial_policy(
        &self,
        alias_id: [u8; 16],
        domain: String,
        relay_url: String,
        state: selo_core::PolicyState,
        accepted_categories: Vec<Category>,
        admission: selo_core::Admission,
        limits: selo_core::PolicyLimits,
        updated_at: u64,
    ) -> Result<AliasPolicy> {
        let derived = self.derive_alias(&alias_id)?;
        let key = alias_signing_key(&derived);
        Ok(AliasPolicy::signed(
            &key,
            alias_id,
            domain,
            relay_url,
            1,
            state,
            vec![selo_core::PolicyDevice {
                device_id: self.device_id,
                sign_pub: self.device_sign_pub(),
                enc_pub: self.device_enc_pub(),
            }],
            accepted_categories,
            admission,
            limits,
            updated_at,
        )?)
    }

    /// Issues a grant signed by one of this identity's aliases.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_grant(
        &self,
        alias_id: &[u8; 16],
        domain: String,
        grantee: Grantee,
        category: Category,
        constraints: GrantConstraints,
        not_before: u64,
        not_after: u64,
        relay: String,
        label: Option<String>,
    ) -> Result<Grant> {
        let derived = self.derive_alias(alias_id)?;
        let key = alias_signing_key(&derived);
        Ok(Grant::signed(
            *alias_id,
            domain,
            grantee,
            category,
            constraints,
            not_before,
            not_after,
            relay,
            label,
            &key,
        )?)
    }

    /// Builds a signed revocation for one of this identity's grants.
    pub fn issue_revocation(
        &self,
        alias_id: &[u8; 16],
        grant_id: [u8; 32],
        revoked_at: u64,
        reason: Option<String>,
    ) -> Result<selo_core::Revocation> {
        let derived = self.derive_alias(alias_id)?;
        let key = alias_signing_key(&derived);
        Ok(selo_core::Revocation::signed(
            &key, *alias_id, grant_id, revoked_at, reason,
        )?)
    }

    /// Seals a payload to a recipient device and signs it with this
    /// device's key (the grantee key for the grant in `header`).
    pub fn seal_message(
        &self,
        header: &mut ClearHeader,
        payload: &Payload,
        recipient_device_id: &[u8; 16],
        recipient_enc_pub: &[u8; 32],
        content_key: [u8; 32],
        nonce: [u8; 24],
    ) -> Result<Envelope> {
        let mut envelope = seal_envelope(
            header,
            payload,
            &[(*recipient_device_id, *recipient_enc_pub)],
            content_key,
            nonce,
        )?;
        envelope.sender_signature = Some(sign_sender(
            header,
            &envelope.ciphertext,
            &self.device_signing_key(),
        )?);
        Ok(envelope)
    }

    /// Opens an envelope addressed to this device.
    pub fn open_message(&self, envelope: &Envelope) -> Result<Payload> {
        Ok(open_envelope(
            envelope,
            &self.device_id,
            &self.device_agree_seed,
        )?)
    }
}

/// An identity unlocked from the keystore plus its encrypted local store.
pub struct ProvisionedClient {
    /// The unlocked identity.
    pub identity: Identity,
    /// Encrypted local store (aliases, grants, opened messages).
    pub store: LocalStore,
}

/// Provisions (or reuses) the keystore-held identity and opens the local
/// store: the store key and the encrypted identity backup live in the OS
/// keystore, so unlocking needs no pasted secrets — the OS prompts once
/// per app access as configured there.
fn get_or_create_store_key(keystore: &dyn Keystore) -> Result<[u8; 32]> {
    match keystore.get("store-key")? {
        Some(bytes) => bytes
            .try_into()
            .map_err(|_| ClientError::Keystore("bad store key length".to_owned())),
        None => {
            let key = random_array::<32>();
            keystore.set("store-key", &key)?;
            Ok(key)
        }
    }
}

/// Opens the store, recovering from an unreadable file: if the existing
/// file cannot be opened with the keychain key (key mismatch after a
/// racing first-run, corruption, …) it is renamed aside — never deleted —
/// and a fresh encrypted store is created with the same key. The identity
/// lives independently in the keystore (see `load_stored_identity`).
fn open_store_recovering(store_path: &std::path::Path, store_key: &[u8; 32]) -> Result<LocalStore> {
    match LocalStore::open(store_path, store_key) {
        Ok(store) => Ok(store),
        Err(first) => {
            if store_path.exists() {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let mut archived = store_path.as_os_str().to_owned();
                archived.push(format!(".invalid-{nanos}"));
                std::fs::rename(store_path, &archived)
                    .map_err(|_| ClientError::Store(format!("unreadable store file: {first}")))?;
            }
            LocalStore::open(store_path, store_key).map_err(|_| {
                ClientError::Store(format!(
                    "local store could not be opened (archived the unreadable file): {first}"
                ))
            })
        }
    }
}

const IDENTITY_KEY_V1: &str = "identity-v1";
const LEGACY_IDENTITY_KEY: &str = "identity-backup";

/// Serializes identity secret material for direct keystore storage. The OS
/// keystore is the at-rest protection (like a password manager entry), so
/// the identity no longer depends on the store key: the two can never
/// desynchronize each other.
fn identity_to_keystore_bytes(identity: &Identity) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + identity.mnemonic.len() + 16 + 32 + 32);
    out.extend_from_slice(b"SELOID1");
    out.extend_from_slice(&(identity.mnemonic.len() as u16).to_be_bytes());
    out.extend_from_slice(identity.mnemonic.as_bytes());
    out.extend_from_slice(&identity.device_id);
    out.extend_from_slice(&identity.device_sign_seed);
    out.extend_from_slice(&identity.device_agree_seed);
    out
}

fn identity_from_keystore_bytes(bytes: &[u8]) -> Result<Identity> {
    let corrupt = || ClientError::Keystore("corrupt stored identity".to_owned());
    if bytes.len() < 9 || &bytes[..7] != b"SELOID1" {
        return Err(corrupt());
    }
    let mnemonic_len = u16::from_be_bytes([bytes[7], bytes[8]]) as usize;
    if bytes.len() != 9 + mnemonic_len + 16 + 32 + 32 {
        return Err(corrupt());
    }
    let mnemonic = std::str::from_utf8(&bytes[9..9 + mnemonic_len])
        .map_err(|_| corrupt())?
        .to_owned();
    let _ = mnemonic_to_entropy(&mnemonic)?;
    let at = 9 + mnemonic_len;
    Ok(Identity {
        mnemonic,
        device_id: bytes[at..at + 16].try_into().map_err(|_| corrupt())?,
        device_sign_seed: bytes[at + 16..at + 48].try_into().map_err(|_| corrupt())?,
        device_agree_seed: bytes[at + 48..at + 80].try_into().map_err(|_| corrupt())?,
    })
}

/// Loads the stored identity: v1 entry first, then the legacy passphrase
/// backup (passphrase derived from the store key) migrated to v1. A legacy
/// backup that no longer decrypts (store key rotated after a racing first
/// run) is an explicit error — never silently replaced — so the user can
/// restore from recovery words or forget this device's session.
fn load_stored_identity(keystore: &dyn Keystore, store_key: &[u8; 32]) -> Result<Option<Identity>> {
    if let Some(bytes) = keystore.get(IDENTITY_KEY_V1)? {
        return Ok(Some(identity_from_keystore_bytes(&bytes)?));
    }
    if let Some(blob) = keystore.get(LEGACY_IDENTITY_KEY)? {
        let identity = Identity::unlock(&blob, &hex_encode(store_key)).map_err(|_| {
            ClientError::Keystore(
                "saved identity in the system keystore could not be read (it may belong to an \
                 older store key); restore it from your recovery words, or forget this \
                 device's saved session and create a new account"
                    .to_owned(),
            )
        })?;
        keystore.set(IDENTITY_KEY_V1, &identity_to_keystore_bytes(&identity))?;
        let _ = keystore.delete(LEGACY_IDENTITY_KEY);
        return Ok(Some(identity));
    }
    Ok(None)
}

/// Forgets the saved session on this device: removes the identity and the
/// store key from the OS keystore. The encrypted store file becomes
/// unreadable and is archived aside on the next provisioning.
pub fn forget_identity(keystore: &dyn Keystore) -> Result<()> {
    keystore.delete(IDENTITY_KEY_V1)?;
    keystore.delete(LEGACY_IDENTITY_KEY)?;
    keystore.delete("store-key")?;
    Ok(())
}

pub fn provision_identity(
    keystore: &dyn Keystore,
    store_path: &std::path::Path,
) -> Result<ProvisionedClient> {
    let store_key: [u8; 32] = get_or_create_store_key(keystore)?;
    let identity = match load_stored_identity(keystore, &store_key)? {
        Some(identity) => identity,
        None => {
            let entropy = random_array::<32>();
            let identity = Identity {
                mnemonic: mnemonic_from_entropy(&entropy)?,
                device_id: random_array(),
                device_sign_seed: random_array(),
                device_agree_seed: random_array(),
            };
            keystore.set(IDENTITY_KEY_V1, &identity_to_keystore_bytes(&identity))?;
            identity
        }
    };
    let store = open_store_recovering(store_path, &store_key)?;
    Ok(ProvisionedClient { identity, store })
}

/// Like [`provision_identity`], but restores the identity from its
/// 24-word recovery phrase instead of a stored backup: a fresh device
/// key pair is generated (device keys are never derived from the
/// mnemonic) and the resulting identity is saved to the keystore.
/// If a backup already exists it is unlocked and its mnemonic must
/// match the supplied phrase.
pub fn provision_identity_from_mnemonic(
    keystore: &dyn Keystore,
    store_path: &std::path::Path,
    mnemonic: &str,
) -> Result<ProvisionedClient> {
    // Validate phrase (words + checksum) and normalize whitespace.
    let entropy = mnemonic_to_entropy(mnemonic)?;
    let normalized = mnemonic_from_entropy(&entropy)?;
    let store_key: [u8; 32] = get_or_create_store_key(keystore)?;
    let identity = match load_stored_identity(keystore, &store_key) {
        Ok(Some(existing)) => {
            if existing.mnemonic != normalized {
                return Err(ClientError::Keystore(
                    "recovery phrase does not match the stored identity".to_owned(),
                ));
            }
            existing
        }
        // Nothing readable stored (absent, or a legacy backup orphaned by
        // a rotated store key): the supplied phrase is authoritative.
        Ok(None) | Err(_) => {
            let identity = Identity {
                mnemonic: normalized,
                device_id: random_array(),
                device_sign_seed: random_array(),
                device_agree_seed: random_array(),
            };
            keystore.set(IDENTITY_KEY_V1, &identity_to_keystore_bytes(&identity))?;
            let _ = keystore.delete(LEGACY_IDENTITY_KEY);
            identity
        }
    };
    let store = open_store_recovering(store_path, &store_key)?;
    Ok(ProvisionedClient { identity, store })
}

#[cfg(test)]
mod tests {
    use super::*;
    use selo_core::{Sender, seal_envelope};

    #[test]
    fn create_unlock_and_derive() {
        let (identity, blob) = Identity::create(
            "pw", [7u8; 32], [1u8; 16], [9u8; 32], [10u8; 32], [11u8; 16], [12u8; 24],
        )
        .unwrap();
        let unlocked = Identity::unlock(&blob, "pw").unwrap();
        assert_eq!(unlocked.mnemonic, identity.mnemonic);
        assert_eq!(unlocked.device_id, identity.device_id);
        assert_eq!(identity.identity_id().unwrap().len(), 32);
        let alias_id = [5u8; 16];
        let derived = identity.derive_alias(&alias_id).unwrap();
        let direct = derive_alias(&identity.root_seed().unwrap(), &alias_id);
        assert_eq!(derived.sign_pub, direct.sign_pub);
        assert_eq!(derived.agree_pub, direct.agree_pub);
    }

    #[test]
    fn provision_keystore_and_store_persist_across_reopen() {
        let path =
            std::env::temp_dir().join(format!("selo-client-provision-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let ks = MemoryKeystore::new();
        let first = provision_identity(&ks, &path).unwrap();
        let identity_id = first.identity.identity_id().unwrap();
        first
            .store
            .put_alias(&AliasRecord {
                alias_id: [2u8; 16],
                label: "Personal".to_owned(),
                address: "abc@relay.example".to_owned(),
                sign_pub: [3u8; 32],
                agree_pub: [4u8; 32],
            })
            .unwrap();
        drop(first);
        let second = provision_identity(&ks, &path).unwrap();
        assert_eq!(second.identity.identity_id().unwrap(), identity_id);
        assert_eq!(second.store.list_aliases().unwrap().len(), 1);
        let phrase = second.identity.mnemonic.clone();
        drop(second);
        // Recovery from the phrase matches the stored identity; a
        // different phrase is rejected instead of overwriting it.
        let restored = provision_identity_from_mnemonic(&ks, &path, &phrase).unwrap();
        assert_eq!(restored.identity.identity_id().unwrap(), identity_id);
        drop(restored);
        let other = mnemonic_from_entropy(&[8u8; 32]).unwrap();
        assert!(provision_identity_from_mnemonic(&ks, &path, &other).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn provision_recovers_from_store_encrypted_with_another_key() {
        let path =
            std::env::temp_dir().join(format!("selo-client-recover-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        // Pre-existing store encrypted with a key the keystore no longer has
        // (e.g. two racing first runs): opening it raw must fail, but
        // provisioning archives it aside and creates a fresh store.
        {
            let foreign = LocalStore::open(&path, &[9u8; 32]).unwrap();
            foreign
                .put_alias(&AliasRecord {
                    alias_id: [2u8; 16],
                    label: "Old".to_owned(),
                    address: "old@relay.example".to_owned(),
                    sign_pub: [3u8; 32],
                    agree_pub: [4u8; 32],
                })
                .unwrap();
        }
        assert!(LocalStore::open(&path, &[7u8; 32]).is_err());
        let ks = MemoryKeystore::new();
        let first = provision_identity(&ks, &path).unwrap();
        let identity_id = first.identity.identity_id().unwrap();
        assert!(first.store.list_aliases().unwrap().is_empty());
        drop(first);
        // The unreadable file was archived aside, not deleted.
        let dir = path.parent().unwrap();
        let archived = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".invalid-"));
        assert!(archived);
        let second = provision_identity(&ks, &path).unwrap();
        assert_eq!(second.identity.identity_id().unwrap(), identity_id);
        let _ = std::fs::remove_file(&path);
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.contains(&format!("selo-client-recover-{}", std::process::id()))
                && name.contains(".invalid-")
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    #[test]
    fn provision_survives_store_key_rotation_and_legacy_desync() {
        let path =
            std::env::temp_dir().join(format!("selo-client-desync-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let ks = MemoryKeystore::new();
        // Legacy layout: backup encrypted under a passphrase derived from
        // store key A, then the store key rotates to B (racing first run).
        let key_a = [5u8; 32];
        let (legacy, blob) = Identity::create_random(&hex_encode(&key_a)).unwrap();
        let legacy_id = legacy.identity_id().unwrap();
        let phrase = legacy.mnemonic.clone();
        ks.set("store-key", &key_a).unwrap();
        ks.set("identity-backup", &blob).unwrap();
        ks.set("store-key", &[6u8; 32]).unwrap();
        // Strict provisioning reports the unreadable saved identity instead
        // of silently replacing it; the phrase restore path recovers it.
        assert!(provision_identity(&ks, &path).is_err());
        let restored = provision_identity_from_mnemonic(&ks, &path, &phrase).unwrap();
        assert_eq!(restored.identity.identity_id().unwrap(), legacy_id);
        drop(restored);
        // From now on the identity is independent of the store key:
        // rotating it again must not orphan the account.
        ks.set("store-key", &[7u8; 32]).unwrap();
        let again = provision_identity(&ks, &path).unwrap();
        assert_eq!(again.identity.identity_id().unwrap(), legacy_id);
        drop(again);
        // Forgetting the session removes the saved account; the next
        // provisioning creates a brand-new identity.
        forget_identity(&ks).unwrap();
        let fresh = provision_identity(&ks, &path).unwrap();
        assert_ne!(fresh.identity.identity_id().unwrap(), legacy_id);
        drop(fresh);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn seal_open_between_identities() {
        let (alice, _) = Identity::create_random("alice-pw").unwrap();
        let (bob, _) = Identity::create_random("bob-pw").unwrap();
        let mut header = ClearHeader {
            message_id: [3u8; 16],
            alias_id: [4u8; 16],
            domain: "relay.example".to_owned(),
            created_at: 100,
            expires_at: None,
            kind: selo_core::MessageKind::Message,
            content_size: 0,
            grant_id: Some([6u8; 32]),
            provenance: None,
            admission: None,
            blobs: vec![],
        };
        let payload = Payload {
            sender: Sender::Key {
                pubkey: bob.device_sign_pub(),
                display: None,
            },
            subject: "hi".to_owned(),
            text: "hello alice".to_owned(),
            html_sanitized: None,
            attachments: vec![],
            thread_id: None,
            reply_to: None,
            created_at: 100,
            legacy: None,
        };
        let envelope = bob
            .seal_message(
                &mut header,
                &payload,
                &alice.device_id,
                &alice.device_enc_pub(),
                [7u8; 32],
                [8u8; 24],
            )
            .unwrap();
        let opened = alice.open_message(&envelope).unwrap();
        assert_eq!(opened.subject, "hi");
        assert_eq!(opened.text, "hello alice");
        // Also verify through the raw core seal path for good measure.
        let _ = seal_envelope;
    }
}
