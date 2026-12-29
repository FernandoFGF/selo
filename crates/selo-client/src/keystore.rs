//! Secret storage abstraction: OS keychain in production, memory in tests.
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

/// OS-keychain-backed keystore (`keyring` crate).
pub struct SystemKeystore {
    service: String,
}

impl SystemKeystore {
    /// Creates a keystore scoped to `service` (e.g. `"app.selo.desktop"`).
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, key: &str) -> Result<keyring::Entry> {
        keyring::Entry::new(&self.service, key).map_err(|e| ClientError::Keystore(e.to_string()))
    }
}

impl Default for SystemKeystore {
    fn default() -> Self {
        Self::new("app.selo.desktop")
    }
}

impl Keystore for SystemKeystore {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        match self.entry(key)?.get_password() {
            Ok(text) => Ok(Some(
                base64::engine::general_purpose::STANDARD
                    .decode(text.as_bytes())
                    .map_err(|_| ClientError::Keystore("corrupt keychain value".into()))?,
            )),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(ClientError::Keystore(e.to_string())),
        }
    }

    fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        let encoded = base64::engine::general_purpose::STANDARD.encode(value);
        self.entry(key)?
            .set_password(&encoded)
            .map_err(|e| ClientError::Keystore(e.to_string()))
    }

    fn delete(&self, key: &str) -> Result<()> {
        match self.entry(key)?.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(ClientError::Keystore(e.to_string())),
        }
    }
}
