use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use selo_client::Identity;
use selo_core::base32::{decode_alias_id, encode_alias_id};
use selo_core::{Category, GrantConstraints, Grantee};
use serde::Serialize;
use tauri::State;

#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! You've been greeted from Rust!", name)
}

#[derive(Default)]
struct Session {
    identity: Option<Identity>,
    aliases: Vec<AliasInfo>,
    grants: Vec<GrantInfo>,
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
    grantee: String,
    category: String,
}

#[derive(Clone, Serialize)]
struct SessionSnapshot {
    has_identity: bool,
    aliases: Vec<AliasInfo>,
    grants: Vec<GrantInfo>,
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
    state.0.lock().unwrap().identity = Some(identity);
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
    state.0.lock().unwrap().identity = Some(identity);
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
    let identity = session
        .identity
        .as_ref()
        .ok_or_else(|| "create or unlock an identity first (Onboarding)".to_owned())?;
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
    let identity = session
        .identity
        .as_ref()
        .ok_or_else(|| "create or unlock an identity first (Onboarding)".to_owned())?;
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
        grantee: if grantee_kind == "domain" {
            grantee_domain
        } else {
            hex_encode(&pubkey)
        },
        category: category.as_str().to_owned(),
    };
    drop(session);
    state.0.lock().unwrap().grants.push(info.clone());
    Ok(info)
}

#[tauri::command]
fn session_snapshot(state: State<'_, SessionState>) -> Result<SessionSnapshot, String> {
    let session = state.0.lock().unwrap();
    Ok(SessionSnapshot {
        has_identity: session.identity.is_some(),
        aliases: session.aliases.clone(),
        grants: session.grants.clone(),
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
            alias_create,
            grant_issue,
            session_snapshot
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
