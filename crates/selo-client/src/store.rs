//! Encrypted local store (SQLCipher via rusqlite `bundled-sqlcipher`).
//!
//! The 32-byte store key lives in the OS keystore (see `keystore`); the
//! database file at rest is fully encrypted. Records mirror what the UI
//! shows: aliases, issued grants (full signed docs) and opened messages
//! (with decrypted attachment bytes, protected by the DB encryption).

use std::collections::HashSet;
use std::path::Path;

use rusqlite::{Connection, params};

use crate::{ClientError, Result};

/// One locally-known alias.
#[derive(Clone, Debug, PartialEq)]
pub struct AliasRecord {
    /// Alias identifier.
    pub alias_id: [u8; 16],
    /// Local label.
    pub label: String,
    /// Full address text.
    pub address: String,
    /// Alias signing public key.
    pub sign_pub: [u8; 32],
    /// Alias agreement public key.
    pub agree_pub: [u8; 32],
}

/// One issued grant kept locally (full signed document included).
#[derive(Clone, Debug, PartialEq)]
pub struct GrantRecord {
    /// Grant identifier.
    pub grant_id: [u8; 32],
    /// Owning alias.
    pub alias_id: [u8; 16],
    /// Display summary of the grantee.
    pub grantee: String,
    /// Category text.
    pub category: String,
    /// Full canonical grant bytes (with signature).
    pub doc: Vec<u8>,
}

/// One opened message kept locally.
#[derive(Clone, Debug, PartialEq)]
pub struct MessageRecord {
    /// Envelope message id.
    pub message_id: [u8; 16],
    /// Alias it arrived under.
    pub alias_id: [u8; 16],
    /// Sender summary for display.
    pub sender: String,
    /// Subject line.
    pub subject: String,
    /// Plain-text body.
    pub text: String,
    /// Decrypted attachment file name, if any.
    pub attachment_name: Option<String>,
    /// Decrypted attachment bytes, if any.
    pub attachment_data: Option<Vec<u8>>,
    /// Local classification space (Personal/Documents/Commercial/Quarantine).
    pub space: String,
    /// Envelope kind (`message` / `contact_request`).
    pub kind: String,
    /// Whether the sender signature verified when opened.
    pub signature_verified: bool,
}

fn store_err(e: rusqlite::Error) -> ClientError {
    ClientError::Store(e.to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Encrypted local SQLite store.
pub struct LocalStore {
    conn: Connection,
}

impl LocalStore {
    /// Opens (creating if needed) the encrypted DB at `path` with the
    /// 32-byte store `key`. A wrong key fails on first schema access.
    pub fn open(path: &Path, key: &[u8; 32]) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ClientError::Store(e.to_string()))?;
        }
        let conn = Connection::open(path).map_err(store_err)?;
        conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex_encode(key)))
            .map_err(store_err)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS aliases (
                 alias_id BLOB PRIMARY KEY,
                 label TEXT NOT NULL,
                 address TEXT NOT NULL,
                 sign_pub BLOB NOT NULL,
                 agree_pub BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS grants (
                 grant_id BLOB PRIMARY KEY,
                 alias_id BLOB NOT NULL,
                 grantee TEXT NOT NULL,
                 category TEXT NOT NULL,
                 doc BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS messages (
                 message_id BLOB PRIMARY KEY,
                 alias_id BLOB NOT NULL,
                 sender TEXT NOT NULL,
                 subject TEXT NOT NULL,
                 text TEXT NOT NULL,
                 attachment_name TEXT,
                 attachment_data BLOB,
                 space TEXT NOT NULL DEFAULT '',
                 kind TEXT NOT NULL DEFAULT '',
                 signature_verified INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS revocations (
                 grant_id BLOB PRIMARY KEY,
                 alias_id BLOB NOT NULL,
                 revoked_at INTEGER NOT NULL
             );",
        )
        .map_err(store_err)?;
        // Migrate pre-existing stores: add classification columns if absent.
        let existing_columns: HashSet<String> = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(messages)")
                .map_err(store_err)?;
            let names = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(store_err)?;
            let mut set = HashSet::new();
            for name in names {
                set.insert(name.map_err(store_err)?);
            }
            set
        };
        for (column, definition) in [
            ("space", "TEXT NOT NULL DEFAULT ''"),
            ("kind", "TEXT NOT NULL DEFAULT ''"),
            ("signature_verified", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            if !existing_columns.contains(column) {
                conn.execute(
                    &format!("ALTER TABLE messages ADD COLUMN {column} {definition}"),
                    [],
                )
                .map_err(store_err)?;
            }
        }
        Ok(Self { conn })
    }

    /// Inserts or replaces one alias record.
    pub fn put_alias(&self, record: &AliasRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO aliases (alias_id, label, address, sign_pub, agree_pub) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    record.alias_id.as_slice(),
                    record.label,
                    record.address,
                    record.sign_pub.as_slice(),
                    record.agree_pub.as_slice(),
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Deletes an alias and its local grants, revocation markers and
    /// opened messages.
    pub fn delete_alias(&self, alias_id: &[u8; 16]) -> Result<()> {
        for table in ["grants", "revocations", "messages"] {
            self.conn
                .execute(
                    &format!("DELETE FROM {table} WHERE alias_id = ?1"),
                    params![alias_id.as_slice()],
                )
                .map_err(store_err)?;
        }
        self.conn
            .execute(
                "DELETE FROM aliases WHERE alias_id = ?1",
                params![alias_id.as_slice()],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Lists alias records in insertion order.
    pub fn list_aliases(&self) -> Result<Vec<AliasRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT alias_id, label, address, sign_pub, agree_pub FROM aliases ORDER BY rowid",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            })
            .map_err(store_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (alias_id, label, address, sign_pub, agree_pub) = row.map_err(store_err)?;
            out.push(AliasRecord {
                alias_id: alias_id
                    .try_into()
                    .map_err(|_| ClientError::Store("bad alias_id".into()))?,
                label,
                address,
                sign_pub: sign_pub
                    .try_into()
                    .map_err(|_| ClientError::Store("bad sign_pub".into()))?,
                agree_pub: agree_pub
                    .try_into()
                    .map_err(|_| ClientError::Store("bad agree_pub".into()))?,
            });
        }
        Ok(out)
    }

    /// Inserts or replaces one grant record.
    pub fn put_grant(&self, record: &GrantRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO grants (grant_id, alias_id, grantee, category, doc) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    record.grant_id.as_slice(),
                    record.alias_id.as_slice(),
                    record.grantee,
                    record.category,
                    record.doc,
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Lists grant records in insertion order.
    pub fn list_grants(&self) -> Result<Vec<GrantRecord>> {
        let mut stmt = self
            .conn
            .prepare("SELECT grant_id, alias_id, grantee, category, doc FROM grants ORDER BY rowid")
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                ))
            })
            .map_err(store_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (grant_id, alias_id, grantee, category, doc) = row.map_err(store_err)?;
            out.push(GrantRecord {
                grant_id: grant_id
                    .try_into()
                    .map_err(|_| ClientError::Store("bad grant_id".into()))?,
                alias_id: alias_id
                    .try_into()
                    .map_err(|_| ClientError::Store("bad alias_id".into()))?,
                grantee,
                category,
                doc,
            });
        }
        Ok(out)
    }

    /// Inserts or replaces one opened-message record.
    pub fn put_message(&self, record: &MessageRecord) -> Result<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO messages \
                 (message_id, alias_id, sender, subject, text, attachment_name, attachment_data, \
                  space, kind, signature_verified) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    record.message_id.as_slice(),
                    record.alias_id.as_slice(),
                    record.sender,
                    record.subject,
                    record.text,
                    record.attachment_name,
                    record.attachment_data,
                    record.space,
                    record.kind,
                    record.signature_verified as i64,
                ],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Records a local revocation marker for a grant.
    pub fn put_revocation(
        &self,
        grant_id: &[u8; 32],
        alias_id: &[u8; 16],
        revoked_at: u64,
    ) -> Result<()> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO revocations (grant_id, alias_id, revoked_at) \
                 VALUES (?1, ?2, ?3)",
                params![grant_id.as_slice(), alias_id.as_slice(), revoked_at as i64],
            )
            .map_err(store_err)?;
        Ok(())
    }

    /// Grant ids revoked locally (for display state).
    pub fn list_revoked_grant_ids(&self) -> Result<HashSet<[u8; 32]>> {
        let mut stmt = self
            .conn
            .prepare("SELECT grant_id FROM revocations")
            .map_err(store_err)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(store_err)?;
        let mut out = HashSet::new();
        for row in rows {
            let bytes = row.map_err(store_err)?;
            if let Ok(id) = <[u8; 32]>::try_from(bytes.as_slice()) {
                out.insert(id);
            }
        }
        Ok(out)
    }

    /// Lists message records for one alias in insertion order.
    pub fn list_messages(&self, alias_id: &[u8; 16]) -> Result<Vec<MessageRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT message_id, sender, subject, text, attachment_name, attachment_data, \
                        space, kind, signature_verified \
                 FROM messages WHERE alias_id = ?1 ORDER BY rowid",
            )
            .map_err(store_err)?;
        let rows = stmt
            .query_map(params![alias_id.as_slice()], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            })
            .map_err(store_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (
                message_id,
                sender,
                subject,
                text,
                attachment_name,
                attachment_data,
                space,
                kind,
                verified,
            ) = row.map_err(store_err)?;
            out.push(MessageRecord {
                message_id: message_id
                    .try_into()
                    .map_err(|_| ClientError::Store("bad message_id".into()))?,
                alias_id: *alias_id,
                sender,
                subject,
                text,
                attachment_name,
                attachment_data,
                space,
                kind,
                signature_verified: verified != 0,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("selo-store-test-{tag}-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn encrypted_store_roundtrip_and_wrong_key() {
        let path = temp_path("a");
        let key = [7u8; 32];
        let record = AliasRecord {
            alias_id: [1u8; 16],
            label: "Personal".to_owned(),
            address: "abc@relay.example".to_owned(),
            sign_pub: [2u8; 32],
            agree_pub: [3u8; 32],
        };
        {
            let store = LocalStore::open(&path, &key).unwrap();
            store.put_alias(&record).unwrap();
            store
                .put_message(&MessageRecord {
                    message_id: [9u8; 16],
                    alias_id: [1u8; 16],
                    sender: "bob".to_owned(),
                    subject: "hi".to_owned(),
                    text: "body".to_owned(),
                    attachment_name: Some("n.txt".to_owned()),
                    attachment_data: Some(b"data".to_vec()),
                    space: "Documents".to_owned(),
                    kind: "message".to_owned(),
                    signature_verified: true,
                })
                .unwrap();
            assert_eq!(store.list_aliases().unwrap(), vec![record.clone()]);
        }
        // Reopen with the same key: data persists.
        let store = LocalStore::open(&path, &key).unwrap();
        assert_eq!(store.list_aliases().unwrap(), vec![record]);
        assert_eq!(store.list_messages(&[1u8; 16]).unwrap().len(), 1);
        store.delete_alias(&[1u8; 16]).unwrap();
        assert!(store.list_aliases().unwrap().is_empty());
        assert!(store.list_messages(&[1u8; 16]).unwrap().is_empty());
        drop(store);
        // Wrong key cannot read the schema.
        assert!(LocalStore::open(&path, &[8u8; 32]).is_err());
        let _ = std::fs::remove_file(&path);
    }
}
