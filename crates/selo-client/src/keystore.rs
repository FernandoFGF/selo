//! Secret storage abstraction: OS keychain (+ private-file fallback),
//! memory in tests.
//!
//! Values are byte strings; the system implementation base64-encodes them
//! into keyring password entries (macOS Keychain, Windows Credential
//! Manager, Linux Secret Service via the `keyring` crate).

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine;

use crate::{ClientError, Result};

/// Byte-oriented secret store.
pub trait Keystore: Send + Sync {
    /// Reads a value, `Ok(None)` when absent.
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    /// Writes (replaces) a value.
    fn set(&self, key: &str, value: &[u8]) -> Result<()>;
    /// Deletes a value (absent is success).
    fn delete(&self, key: &str) -> Result<()>;
}

/// In-memory keystore for tests and ephemeral sessions.
#[derive(Default)]
pub struct MemoryKeystore {
    map: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemoryKeystore {
    /// Creates an empty in-memory keystore.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Keystore for MemoryKeystore {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.map.lock().unwrap().get(key).cloned())
    }

    fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        self.map
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_vec());
        Ok(())
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.map.lock().unwrap().remove(key);
        Ok(())
    }
}

/// OS-keychain-backed keystore (`keyring` crate), optionally with a
/// private-file fallback in the app-data folder.
///
/// The fallback exists because ad-hoc/dev builds change their macOS
/// code identity on every rebuild, which makes Keychain items written
/// by a previous binary invisible (reads return "no entry") — the saved
/// session silently vanished on each dev relaunch. With a fallback dir:
/// the file (mode 0600 on Unix) is authoritative when present, the OS
/// keychain is a best-effort mirror and migration source.
pub struct SystemKeystore {
    service: String,
    fallback_dir: Option<std::path::PathBuf>,
}

impl SystemKeystore {
    /// Creates a keystore scoped to `service` (e.g. `"app.selo.desktop"`),
    /// keychain-only.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            fallback_dir: None,
        }
    }

    /// Creates a keystore with a private-file fallback directory.
    pub fn with_fallback_dir(
        service: impl Into<String>,
        fallback_dir: impl Into<std::path::PathBuf>,
    ) -> Self {
        Self {
            service: service.into(),
            fallback_dir: Some(fallback_dir.into()),
        }
    }

    fn entry(&self, key: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(&self.service, key).map_err(|e| ClientError::Keystore(e.to_string()))
    }

    fn fallback_path(&self, key: &str) -> Option<std::path::PathBuf> {
        // Keys used by selo-client are plain [a-z0-9-]; reject anything
        // that could escape the fallback directory.
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        self.fallback_dir.as_ref().map(|dir| dir.join(key))
    }

    fn fallback_get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let Some(path) = self.fallback_path(key) else {
            return Ok(None);
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Some(
                base64::engine::general_purpose::STANDARD
                    .decode(text.trim().as_bytes())
                    .map_err(|_| ClientError::Keystore("corrupt keystore fallback file".into()))?,
            )),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ClientError::Keystore(e.to_string())),
        }
    }

    fn fallback_set(&self, key: &str, encoded: &str) -> Result<()> {
        let Some(path) = self.fallback_path(key) else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ClientError::Keystore(e.to_string()))?;
        }
        std::fs::write(&path, encoded).map_err(|e| ClientError::Keystore(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn fallback_delete(&self, key: &str) {
        if let Some(path) = self.fallback_path(key) {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Default for SystemKeystore {
    fn default() -> Self {
        Self::new("app.selo.desktop")
    }
}

impl Keystore for SystemKeystore {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        if self.fallback_dir.is_some()
            && let Some(value) = self.fallback_get(key)?
        {
            return Ok(Some(value));
        }
        match self.entry(key)?.get_password() {
            Ok(text) => {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(text.as_bytes())
                    .map_err(|_| ClientError::Keystore("corrupt keychain value".into()))?;
                // Backfill the fallback so later launches find it even if
                // this binary's keychain identity changes.
                let _ = self.fallback_set(key, &text);
                Ok(Some(decoded))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => {
                if self.fallback_dir.is_some() {
                    // Keychain unreadable from this binary and no fallback
                    // file yet: treat as absent (a fresh value will be
                    // persisted to the fallback by `set`).
                    Ok(None)
                } else {
                    Err(ClientError::Keystore(e.to_string()))
                }
            }
        }
    }

    fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(value);
        if self.fallback_dir.is_some() {
            self.fallback_set(key, &encoded)?;
            // Best-effort mirror; failure must not lose the fallback copy.
            let _ = self.entry(key).and_then(|entry| {
                entry
                    .set_password(&encoded)
                    .map_err(|e| ClientError::Keystore(e.to_string()))
            });
            Ok(())
        } else {
            self.entry(key)?
                .set_password(&encoded)
                .map_err(|e| ClientError::Keystore(e.to_string()))
        }
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.fallback_delete(key);
        match self.entry(key)?.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => {
                if self.fallback_dir.is_some() {
                    Ok(())
                } else {
                    Err(ClientError::Keystore(e.to_string()))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_file_roundtrip_without_keychain() {
        let dir =
            std::env::temp_dir().join(format!("selo-keystore-fallback-{}", std::process::id()));
        let ks = SystemKeystore::with_fallback_dir("selo.test.fallback", &dir);
        ks.set("store-key", &[3u8; 32]).unwrap();
        assert_eq!(ks.get("store-key").unwrap(), Some(vec![3u8; 32]));
        ks.delete("store-key").unwrap();
        assert_eq!(ks.get("store-key").unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
