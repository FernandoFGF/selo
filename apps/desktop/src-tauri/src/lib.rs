use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use selo_client::{Identity, Keystore, ProvisionedClient, SystemKeystore};
use selo_core::base32::{decode_alias_id, encode_alias_id};
use selo_core::{Category, GrantConstraints, Grantee};
use serde::{Deserialize, Serialize};
use tauri::{Manager, State};

#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}

#[derive(Default)]
struct Session {
    identity: Option<Identity>,
    provisioned: Option<ProvisionedClient>,
    aliases: Vec<AliasInfo>,
    grants: Vec<GrantInfo>,
}

fn active_identity(session: &Session) -> Option<&Identity> {
    session
        .provisioned
        .as_ref()
        .map(|p| &p.identity)
        .or(session.identity.as_ref())
}

fn cloned_active_identity(session: &Session) -> Option<Identity> {
    active_identity(session).cloned()
}

/// Serializes first-time provisioning so parallel calls (startup
/// auto-unlock + a click, two app windows) cannot generate different
/// store keys and orphan the encrypted store.
static PROVISION_LOCK: Mutex<()> = Mutex::new(());

/// Keystore with private-file fallback under the app-data folder: dev
/// (ad-hoc signed) rebuilds change macOS code identity, which orphans
/// Keychain items; the fallback file is what makes the saved session
/// actually survive relaunches.
fn system_keystore(app: &tauri::AppHandle) -> Result<SystemKeystore, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?
        .join("keystore");
    Ok(SystemKeystore::with_fallback_dir("app.selo.desktop", dir))
}

fn provision_with_keystore(app: &tauri::AppHandle) -> Result<ProvisionedClient, String> {
    let _guard = PROVISION_LOCK.lock().unwrap();
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    selo_client::provision_identity(&system_keystore(app)?, &dir.join("store.db"))
        .map_err(|e| e.to_string())
}

struct SessionState(Mutex<Session>);

#[derive(Clone, Serialize)]
struct IdentityInfo {
    identity_id: String,
    device_id: String,
    device_sign_pub: String,
    device_enc_pub: String,
    mnemonic: Option<String>,
    backup: Vec<u8>,
}

#[derive(Clone, Serialize)]
struct AliasInfo {
    label: String,
    address: String,
    alias_id: String,
    sign_pub: String,
}

#[derive(Clone, Serialize)]
struct GrantInfo {
    grant_id: String,
    alias_id: String,
    grantee: String,
    category: String,
    revoked: bool,
}

#[derive(Clone, Serialize)]
struct SessionSnapshot {
    has_identity: bool,
    aliases: Vec<AliasInfo>,
    grants: Vec<GrantInfo>,
    messages: Vec<OpenedMessageInfo>,
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn info_of(
    identity: &Identity,
    mnemonic: Option<String>,
    backup: Vec<u8>,
) -> Result<IdentityInfo, String> {
    Ok(IdentityInfo {
        identity_id: hex_encode(
            &identity
                .identity_id()
                .map_err(|e| e.to_string())?,
        ),
        device_id: hex_encode(&identity.device_id),
        device_sign_pub: hex_encode(&identity.device_sign_pub()),
        device_enc_pub: hex_encode(&identity.device_enc_pub()),
        mnemonic,
        backup,
    })
}

#[tauri::command]
async fn identity_create(
    passphrase: String,
    state: State<'_, SessionState>,
) -> Result<IdentityInfo, String> {
    let (identity, blob) =
        Identity::create_random(&passphrase).map_err(|e| e.to_string())?;
    let info = info_of(&identity, Some(identity.mnemonic.clone()), blob.clone())?;
    {
        let mut session = state.0.lock().unwrap();
        session.provisioned = None;
        session.identity = Some(identity);
    }
    Ok(info)
}

fn stored_identity_exists(app: &tauri::AppHandle) -> Result<bool, String> {
    let keystore = system_keystore(app)?;
    Ok(keystore
        .get("identity-v1")
        .map_err(|e| e.to_string())?
        .is_some()
        || keystore
            .get("identity-backup")
            .map_err(|e| e.to_string())?
            .is_some())
}

#[tauri::command]
async fn identity_create_keystore(
    app: tauri::AppHandle,
    state: State<'_, SessionState>,
) -> Result<IdentityInfo, String> {
    let existed = stored_identity_exists(&app)?;
    let provisioned = provision_with_keystore(&app)?;
    let info = info_of(
        &provisioned.identity,
        if existed {
            None
        } else {
            Some(provisioned.identity.mnemonic.clone())
        },
        Vec::new(),
    )?;
    {
        let mut session = state.0.lock().unwrap();
        session.identity = None;
        session.provisioned = Some(provisioned);
    }
    Ok(info)
}

#[tauri::command]
async fn identity_unlock_keystore(
    app: tauri::AppHandle,
    state: State<'_, SessionState>,
) -> Result<IdentityInfo, String> {
    if !stored_identity_exists(&app)? {
        return Err("no identity stored in the system keystore yet".to_owned());
    }
    let provisioned = provision_with_keystore(&app)?;
    let info = info_of(&provisioned.identity, None, Vec::new())?;
    {
        let mut session = state.0.lock().unwrap();
        session.identity = None;
        session.provisioned = Some(provisioned);
    }
    Ok(info)
}

#[tauri::command]
fn identity_forget(app: tauri::AppHandle, state: State<'_, SessionState>) -> Result<(), String> {
    let _guard = PROVISION_LOCK.lock().unwrap();
    selo_client::forget_identity(&system_keystore(&app)?).map_err(|e| e.to_string())?;
    let mut session = state.0.lock().unwrap();
    session.identity = None;
    session.provisioned = None;
    session.aliases.clear();
    session.grants.clear();
    Ok(())
}

#[tauri::command]
async fn identity_restore_mnemonic(
    app: tauri::AppHandle,
    words: String,
    state: State<'_, SessionState>,
) -> Result<IdentityInfo, String> {
    let _guard = PROVISION_LOCK.lock().unwrap();
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let provisioned = selo_client::provision_identity_from_mnemonic(
        &system_keystore(&app)?,
        &dir.join("store.db"),
        &words,
    )
    .map_err(|e| e.to_string())?;
    let info = info_of(&provisioned.identity, None, Vec::new())?;
    {
        let mut session = state.0.lock().unwrap();
        session.identity = None;
        session.provisioned = Some(provisioned);
    }
    Ok(info)
}

#[tauri::command]
async fn identity_unlock(
    passphrase: String,
    backup: Vec<u8>,
    state: State<'_, SessionState>,
) -> Result<IdentityInfo, String> {
    let identity = Identity::unlock(&backup, &passphrase).map_err(|e| e.to_string())?;
    let info = info_of(&identity, None, Vec::new())?;
    {
        let mut session = state.0.lock().unwrap();
        session.provisioned = None;
        session.identity = Some(identity);
    }
    Ok(info)
}

#[tauri::command]
fn alias_create(
    label: String,
    domain: Option<String>,
    state: State<'_, SessionState>,
) -> Result<AliasInfo, String> {
    let domain = domain.unwrap_or_else(|| "relay.example".to_owned());
    let mut session = state.0.lock().unwrap();
    let identity = active_identity(&session)
        .ok_or_else(|| "create or unlock your account first (access screen)".to_owned())?;
    let alias_id = selo_client::random_alias_id();
    let derived = identity
        .derive_alias(&alias_id)
        .map_err(|e| e.to_string())?;
    let alias_id_text = encode_alias_id(&alias_id);
    let info = AliasInfo {
        label,
        address: format!("{alias_id_text}@{domain}"),
        alias_id: alias_id_text,
        sign_pub: hex_encode(&derived.sign_pub),
    };
    if let Some(prov) = &session.provisioned {
        prov.store
            .put_alias(&selo_client::AliasRecord {
                alias_id,
                label: info.label.clone(),
                address: info.address.clone(),
                sign_pub: derived.sign_pub,
                agree_pub: derived.agree_pub,
            })
            .map_err(|e| e.to_string())?;
    }
    session.aliases.push(info.clone());
    Ok(info)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn grant_issue(
    alias_id: String,
    grantee_kind: String,
    grantee_domain: String,
    grantee_pub: String,
    category: String,
    max_messages: u64,
    period_days: u64,
    rate_per_day: u64,
    label: Option<String>,
    state: State<'_, SessionState>,
) -> Result<GrantInfo, String> {
    let session = state.0.lock().unwrap();
    let identity = active_identity(&session)
        .ok_or_else(|| "create or unlock your account first (access screen)".to_owned())?;
    let alias_bytes = decode_alias_id(&alias_id).map_err(|e| e.to_string())?;
    let category = Category::from_wire_str(&category).map_err(|e| e.to_string())?;
    let pubkey: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&grantee_pub[i * 2..i * 2 + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| "grantee_pub must be 64 hex chars".to_owned())?
        .try_into()
        .map_err(|_| "grantee_pub must be 32 bytes".to_owned())?;
    let grantee = match grantee_kind.as_str() {
        "key" => Grantee::Key { pubkey },
        "domain" => Grantee::Domain {
            domain: grantee_domain.clone(),
            key: pubkey,
        },
        other => return Err(format!("unknown grantee_kind {other}")),
    };
    let now = now_unix();
    let grant = identity.issue_grant(
        &alias_bytes,
        "relay.example".to_owned(),
        grantee,
        category,
        GrantConstraints {
            max_messages,
            period_days,
            rate_per_day,
            max_message_bytes: None,
            delegation: None,
        },
        now,
        now + 365 * 86_400,
        "https://relay.example".to_owned(),
        label,
    )
    .map_err(|e| e.to_string())?;
    let info = GrantInfo {
        grant_id: hex_encode(&grant.grant_id),
        alias_id: alias_id.clone(),
        revoked: false,
        grantee: if grantee_kind == "domain" {
            grantee_domain
        } else {
            hex_encode(&pubkey)
        },
        category: category.as_str().to_owned(),
    };
    if let Some(prov) = &session.provisioned {
        prov.store
            .put_grant(&selo_client::GrantRecord {
                grant_id: grant.grant_id,
                alias_id: alias_bytes,
                grantee: info.grantee.clone(),
                category: info.category.clone(),
                doc: grant.to_bytes().map_err(|e| e.to_string())?,
            })
            .map_err(|e| e.to_string())?;
    }
    drop(session);
    state.0.lock().unwrap().grants.push(info.clone());
    Ok(info)
}

#[derive(Clone, serde::Serialize)]
struct OpenedMessageInfo {
    subject: String,
    text: String,
    sender: String,
    signature_verified: bool,
    space: String,
    kind: String,
    alias_id: String,
}

fn hex_fixed32(text: &str) -> Result<[u8; 32], String> {
    (0..32)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| "expected 64 hex chars".to_owned())?
        .try_into()
        .map_err(|_| "expected 32 bytes".to_owned())
}

fn hex_fixed16(text: &str) -> Result<[u8; 16], String> {
    (0..16)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| "expected 32 hex chars".to_owned())?
        .try_into()
        .map_err(|_| "expected 16 bytes".to_owned())
}

#[tauri::command]
async fn relay_register_alias(
    alias_id: String,
    relay_url: String,
    state: State<'_, SessionState>,
) -> Result<AliasInfo, String> {
    let identity = {
        let session = state.0.lock().unwrap();
        cloned_active_identity(&session)
            .ok_or_else(|| "create or unlock your account first (access screen)".to_owned())?
    };
    let alias_bytes = decode_alias_id(&alias_id).map_err(|e| e.to_string())?;
    let derived = identity
        .derive_alias(&alias_bytes)
        .map_err(|e| e.to_string())?;
    let policy = identity.initial_policy(
        alias_bytes,
        "relay.example".to_owned(),
        "https://relay.example".to_owned(),
        selo_core::PolicyState::Active,
        vec![Category::Documents, Category::Personal],
        selo_core::Admission::GrantsOnly,
        selo_core::PolicyLimits {
            max_message_bytes: 1_048_576,
            max_attachment_bytes: 10_485_760,
            contact_request_max_bytes: 16_384,
        },
        now_unix(),
    )
    .map_err(|e| e.to_string())?;
    let client = selo_client::RelayClient::new(relay_url).map_err(|e| e.to_string())?;
    client
        .register_alias(&identity, &policy)
        .await
        .map_err(|e| e.to_string())?;
    Ok(AliasInfo {
        label: "Alias".to_owned(),
        address: format!("{alias_id}@relay.example"),
        alias_id,
        sign_pub: hex_encode(&derived.sign_pub),
    })
}

#[tauri::command]
async fn alias_delete(
    alias_id: String,
    relay_url: String,
    state: State<'_, SessionState>,
) -> Result<String, String> {
    let alias_bytes = decode_alias_id(&alias_id).map_err(|e| e.to_string())?;
    // Deleting an alias always removes it on this device. The relay copy
    // is deleted too when we can prove ownership; if the relay refuses
    // (e.g. it was registered under an older account) or is unreachable,
    // the local deletion stands and the caller is told why.
    let identity = {
        let session = state.0.lock().unwrap();
        cloned_active_identity(&session)
    };
    let mut warning = String::new();
    if let Some(identity) = identity {
        match selo_client::RelayClient::new(relay_url) {
            Ok(client) => {
                if let Err(e) = client.delete_alias(&identity, &alias_bytes).await {
                    warning = format!(
                        "Removed on this device, but the relay copy could not be deleted ({e})."
                    );
                }
            }
            Err(e) => {
                warning = format!("Removed on this device, but the relay could not be reached ({e}).");
            }
        }
    }
    let mut session = state.0.lock().unwrap();
    if let Some(prov) = &session.provisioned {
        prov.store
            .delete_alias(&alias_bytes)
            .map_err(|e| e.to_string())?;
    }
    session.aliases.retain(|a| a.alias_id != alias_id);
    session.grants.retain(|g| g.alias_id != alias_id);
    Ok(warning)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn relay_send(
    alias_id: String,
    grant_id: String,
    relay_url: String,
    to_device_id: String,
    to_enc_pub: String,
    subject: String,
    text: String,
    state: State<'_, SessionState>,
) -> Result<String, String> {
    let identity = {
        let session = state.0.lock().unwrap();
        cloned_active_identity(&session)
            .ok_or_else(|| "create or unlock your account first (access screen)".to_owned())?
    };
    let mut header = selo_core::ClearHeader {
        message_id: {
            use rand::RngCore as _;
            let mut id = [0u8; 16];
            rand::rng().fill_bytes(&mut id);
            id
        },
        alias_id: decode_alias_id(&alias_id).map_err(|e| e.to_string())?,
        domain: "relay.example".to_owned(),
        created_at: now_unix(),
        expires_at: None,
        kind: selo_core::MessageKind::Message,
        content_size: 0,
        grant_id: Some(hex_fixed32(&grant_id)?),
        provenance: None,
        admission: None,
        blobs: vec![],
    };
    let payload = selo_core::Payload {
        sender: selo_core::Sender::Key {
            pubkey: identity.device_sign_pub(),
            display: None,
        },
        subject,
        text,
        html_sanitized: None,
        attachments: vec![],
        thread_id: None,
        reply_to: None,
        created_at: now_unix(),
        legacy: None,
    };
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    {
        use rand::RngCore as _;
        rand::rng().fill_bytes(&mut key);
        rand::rng().fill_bytes(&mut nonce);
    }
    let envelope = identity
        .seal_message(
            &mut header,
            &payload,
            &hex_fixed16(&to_device_id)?,
            &hex_fixed32(&to_enc_pub)?,
            key,
            nonce,
        )
        .map_err(|e| e.to_string())?;
    let client = selo_client::RelayClient::new(relay_url).map_err(|e| e.to_string())?;
    client
        .submit_message(&identity.device_signing_key(), &envelope)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn relay_fetch_inbox(
    alias_id: String,
    relay_url: String,
    state: State<'_, SessionState>,
) -> Result<Vec<OpenedMessageInfo>, String> {
    let identity = {
        let session = state.0.lock().unwrap();
        cloned_active_identity(&session)
            .ok_or_else(|| "create or unlock your account first (access screen)".to_owned())?
    };
    let alias_bytes = decode_alias_id(&alias_id).map_err(|e| e.to_string())?;
    let derived = identity
        .derive_alias(&alias_bytes)
        .map_err(|e| e.to_string())?;
    let alias_key = selo_core::alias_signing_key(&derived);
    let client = selo_client::RelayClient::new(relay_url).map_err(|e| e.to_string())?;
    let page = client
        .fetch_inbox(&alias_key, &alias_bytes, 0, 100)
        .await
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for envelope in &page.envelopes {
        let payload = identity
            .open_message(envelope)
            .map_err(|e| e.to_string())?;
        let (sender, sender_pub) = match &payload.sender {
            selo_core::Sender::Key { pubkey, .. } => (format!("key {}", hex_encode(pubkey)), Some(*pubkey)),
            selo_core::Sender::Domain { domain, key, .. } => {
                (format!("domain {domain}"), Some(*key))
            }
            selo_core::Sender::Bridge { domain, key } => (format!("bridge {domain}"), Some(*key)),
            selo_core::Sender::Declared { address, .. } => (format!("declared {address}"), None),
        };
        let verified = match (envelope.sender_signature, sender_pub) {
            (Some(sig), Some(pubkey)) => selo_core::verify_sender(
                &envelope.clear_header,
                &envelope.ciphertext,
                &pubkey,
                &sig,
            )
            .is_ok(),
            _ => false,
        };
        // Persist opened messages (and decrypted attachments) locally
        // when a keystore-provisioned store is active.
        let (attachment_name, attachment_data) = match payload.attachments.first() {
            Some(att) => {
                let data = match client.download_blob(&alias_key, &att.blob_id).await {
                    Ok(ct) => selo_core::decrypt_blob(&att.blob_id, &ct, &att.key, &att.nonce).ok(),
                    Err(_) => None,
                };
                (Some(att.filename.clone()), data)
            }
            None => (None, None),
        };
        let space = match envelope.clear_header.kind {
            selo_core::MessageKind::ContactRequest => "Quarantine".to_string(),
            selo_core::MessageKind::Message => {
                if matches!(
                    envelope.clear_header.provenance,
                    Some(selo_core::Provenance::LegacyBridge(_))
                ) {
                    "Quarantine".to_string()
                } else if let Some(gid) = envelope.clear_header.grant_id {
                    let category: Option<String> = {
                        let session = state.0.lock().unwrap();
                        match session
                            .grants
                            .iter()
                            .find(|g| g.grant_id == hex_encode(&gid))
                        {
                            Some(g) => Some(g.category.clone()),
                            None => match &session.provisioned {
                                Some(prov) => match prov.store.list_grants() {
                                    Ok(records) => records
                                        .iter()
                                        .find(|r| r.grant_id == gid)
                                        .and_then(|r| selo_core::Grant::from_bytes(&r.doc).ok())
                                        .map(|g| g.category.as_str().to_owned()),
                                    Err(_) => None,
                                },
                                None => None,
                            },
                        }
                    };
                    match category.as_deref() {
                        Some("personal") => "Personal".to_string(),
                        Some("documents") => "Documents".to_string(),
                        Some("commercial") => "Commercial".to_string(),
                        _ => "Quarantine".to_string(),
                    }
                } else {
                    "Quarantine".to_string()
                }
            }
        };
        let kind = envelope.clear_header.kind.as_str().to_owned();
        {
            let session = state.0.lock().unwrap();
            if let Some(prov) = &session.provisioned {
                let _ = prov.store.put_message(&selo_client::MessageRecord {
                    message_id: envelope.clear_header.message_id,
                    alias_id: alias_bytes,
                    sender: sender.clone(),
                    subject: payload.subject.clone(),
                    text: payload.text.clone(),
                    attachment_name,
                    attachment_data,
                    space: space.clone(),
                    kind: kind.clone(),
                    signature_verified: verified,
                });
            }
        }
        out.push(OpenedMessageInfo {
            subject: payload.subject,
            text: payload.text,
            sender,
            signature_verified: verified,
            space,
            kind,
            alias_id: encode_alias_id(&alias_bytes),
        });
    }
    Ok(out)
}

#[tauri::command]
async fn relay_revoke_grant(
    alias_id: String,
    grant_id: String,
    relay_url: String,
    state: State<'_, SessionState>,
) -> Result<(), String> {
    let identity = {
        let session = state.0.lock().unwrap();
        cloned_active_identity(&session)
            .ok_or_else(|| "create or unlock your account first (access screen)".to_owned())?
    };
    let alias_bytes = decode_alias_id(&alias_id).map_err(|e| e.to_string())?;
    let grant_bytes = hex_fixed32(&grant_id)?;
    let revocation = identity
        .issue_revocation(&alias_bytes, grant_bytes, now_unix(), Some("revoked in app".to_owned()))
        .map_err(|e| e.to_string())?;
    let client = selo_client::RelayClient::new(relay_url).map_err(|e| e.to_string())?;
    client
        .revoke_grant(&identity, &alias_bytes, &revocation)
        .await
        .map_err(|e| e.to_string())?;
    let mut session = state.0.lock().unwrap();
    if let Some(prov) = &session.provisioned {
        let _ = prov
            .store
            .put_revocation(&grant_bytes, &alias_bytes, revocation.revoked_at);
    }
    for grant in session.grants.iter_mut() {
        if grant.grant_id == grant_id {
            grant.revoked = true;
        }
    }
    Ok(())
}

/// UI settings persisted in the app-data folder (`settings.json`), so the
/// relay URL, language and theme survive every launch — independent of
/// webview storage and available before any account is unlocked.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppSettings {
    relay_url: String,
    language: String,
    dark: bool,
}

fn settings_path(app: &tauri::AppHandle) -> Result<std::path::PathBuf, String> {
    Ok(app.path().app_data_dir().map_err(|e| e.to_string())?.join("settings.json"))
}

#[tauri::command]
fn app_settings_load(app: tauri::AppHandle) -> Result<Option<AppSettings>, String> {
    let path = settings_path(&app)?;
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    Ok(Some(
        serde_json::from_str(&text).map_err(|e| e.to_string())?,
    ))
}

#[tauri::command]
fn app_settings_save(app: tauri::AppHandle, settings: AppSettings) -> Result<(), String> {
    let path = settings_path(&app)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?;
    std::fs::write(&path, text).map_err(|e| e.to_string())
}

#[tauri::command]
fn session_snapshot(state: State<'_, SessionState>) -> Result<SessionSnapshot, String> {
    let session = state.0.lock().unwrap();
    if let Some(prov) = &session.provisioned {
        let aliases = prov
            .store
            .list_aliases()
            .map_err(|e| e.to_string())?
            .iter()
            .map(|r| AliasInfo {
                label: r.label.clone(),
                address: r.address.clone(),
                alias_id: encode_alias_id(&r.alias_id),
                sign_pub: hex_encode(&r.sign_pub),
            })
            .collect();
        let revoked_ids = prov
            .store
            .list_revoked_grant_ids()
            .map_err(|e| e.to_string())?;
        let grants = prov
            .store
            .list_grants()
            .map_err(|e| e.to_string())?
            .iter()
            .map(|r| GrantInfo {
                grant_id: hex_encode(&r.grant_id),
                alias_id: encode_alias_id(&r.alias_id),
                grantee: r.grantee.clone(),
                category: r.category.clone(),
                revoked: revoked_ids.contains(&r.grant_id),
            })
            .collect();
        let mut messages = Vec::new();
        for alias in prov.store.list_aliases().map_err(|e| e.to_string())? {
            for record in prov
                .store
                .list_messages(&alias.alias_id)
                .map_err(|e| e.to_string())?
            {
                messages.push(OpenedMessageInfo {
                    subject: record.subject,
                    text: record.text,
                    sender: record.sender,
                    signature_verified: record.signature_verified,
                    space: record.space,
                    kind: record.kind,
                    alias_id: encode_alias_id(&record.alias_id),
                });
            }
        }
        return Ok(SessionSnapshot {
            has_identity: true,
            aliases,
            grants,
            messages,
        });
    }
    Ok(SessionSnapshot {
        has_identity: session.identity.is_some(),
        aliases: session.aliases.clone(),
        grants: session.grants.clone(),
        messages: Vec::new(),
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(SessionState(Mutex::new(Session::default())))
        .invoke_handler(tauri::generate_handler![
            greet,
            identity_create,
            identity_unlock,
            identity_create_keystore,
            identity_unlock_keystore,
            identity_forget,
            identity_restore_mnemonic,
            alias_create,
            grant_issue,
            relay_register_alias,
            alias_delete,
            relay_send,
            relay_fetch_inbox,
            relay_revoke_grant,
            app_settings_load,
            app_settings_save,
            session_snapshot
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
