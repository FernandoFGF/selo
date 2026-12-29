//! `selo-dev`: offline developer CLI proving the Phase 2 exit criterion
//! (two local identities: A issues a grant, B seals an envelope, A opens
//! and verifies it). No network, no relay — identities are single
//! passphrase-encrypted backup files (`SELO_PASSPHRASE` env var, empty
//! BIP39 passphrase for this demo tool only).

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use rand::RngCore;
use selo_core::base32::decode_alias_id;
use selo_core::grant::{Category as CoreCategory, Grant, GrantConstraints, Grantee};
use selo_core::{
    BackupParams, ClearHeader, Envelope, MessageKind, Payload, Sender, agreement_public,
    decrypt_backup, derive_alias, encrypt_backup, identity_id, mnemonic_from_entropy,
    mnemonic_to_entropy, root_seed_from_mnemonic, root_signing_key,
};
use serde_json::{Value as JsonValue, json};

type CliResult<T> = Result<T, Box<dyn Error>>;

#[derive(Parser)]
#[command(
    name = "selo-dev",
    version,
    about = "SELO offline developer CLI (no network, no relay)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create/restore a local identity (backup file + device keys).
    Identity {
        #[command(subcommand)]
        cmd: IdentityCmd,
    },
    /// Create a new alias for an identity.
    Alias {
        #[command(subcommand)]
        cmd: AliasCmd,
    },
    /// Issue or verify grants.
    Grant {
        #[command(subcommand)]
        cmd: GrantCmd,
    },
    /// Seal or open envelopes.
    Envelope {
        #[command(subcommand)]
        cmd: EnvelopeCmd,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    /// Generate a new identity and write its encrypted backup file.
    New {
        /// Output backup file path.
        #[arg(long)]
        out: PathBuf,
    },
    /// Decrypt an identity file and print its public identifiers.
    Restore {
        /// Input backup file path.
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// Print the device seeds from an identity file (local demo/dev use only:
    /// whoever holds the passphrase already owns these keys).
    ShowDevices {
        /// Input backup file path.
        #[arg(long = "in")]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
enum AliasCmd {
    /// Create a new alias for an identity.
    New {
        /// Identity backup file.
        #[arg(long)]
        identity: PathBuf,
        /// Local label for the alias.
        #[arg(long)]
        label: String,
        /// Relay domain of the new alias.
        #[arg(long, default_value = "relay.example")]
        domain: String,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum GranteeKindArg {
    Key,
    Domain,
}

#[derive(Clone, Copy, ValueEnum)]
enum CategoryArg {
    Personal,
    Documents,
    Commercial,
}

impl From<CategoryArg> for CoreCategory {
    fn from(value: CategoryArg) -> Self {
        match value {
            CategoryArg::Personal => Self::Personal,
            CategoryArg::Documents => Self::Documents,
            CategoryArg::Commercial => Self::Commercial,
        }
    }
}

#[derive(Subcommand)]
enum GrantCmd {
    /// Issue a domain grant signed by an alias key.
    Issue {
        /// Issuer (alias owner) identity file.
        #[arg(long)]
        identity: PathBuf,
        /// Alias id (base32, 26 chars).
        #[arg(long)]
        alias_id: String,
        /// Relay domain.
        #[arg(long, default_value = "relay.example")]
        domain: String,
        /// Grantee kind: `key` (individual) or `domain` (DNS-attested brand).
        #[arg(long, value_enum, default_value_t = GranteeKindArg::Domain)]
        grantee_kind: GranteeKindArg,
        /// Grantee domain (for `domain` kind; attested via `_selo.<domain>`).
        #[arg(long)]
        grantee_domain: String,
        /// Grantee Ed25519 public key (hex, 32 bytes).
        #[arg(long)]
        grantee_key: String,
        /// Delivery category.
        #[arg(long, value_enum)]
        category: CategoryArg,
        /// Messages per quota period.
        #[arg(long, default_value_t = 100)]
        max_messages: u64,
        /// Quota period length in days.
        #[arg(long, default_value_t = 30)]
        period_days: u64,
        /// Rolling 24 h rate limit.
        #[arg(long, default_value_t = 10)]
        rate_per_day: u64,
        /// Optional purpose label.
        #[arg(long)]
        label: Option<String>,
        /// Write grant dCBOR bytes to this file instead of stdout JSON only.
        #[arg(long)]
        out_file: Option<PathBuf>,
    },
    /// Verify a grant from hex or from a file.
    Verify {
        /// Grant hex string, or path to a grant file.
        #[arg(long)]
        input: String,
    },
}

/// Arguments for `envelope seal` (boxed: the variant is much larger than
/// the others, which clippy rightly flags).
#[derive(clap::Args)]
struct SealArgs {
    /// Sender identity file (signs as its device key).
    #[arg(long)]
    from: PathBuf,
    /// Recipient device id (hex, 16 bytes).
    #[arg(long)]
    to_device_id: String,
    /// Recipient device X25519 public key (hex, 32 bytes).
    #[arg(long)]
    to_enc_pub: String,
    /// Recipient alias id (base32).
    #[arg(long)]
    alias_id: String,
    /// Grant id the envelope is delivered under (hex, 32 bytes).
    #[arg(long)]
    grant_id: String,
    /// Sender kind: `key` (individual) or `domain` (brand claim).
    #[arg(long, value_enum, default_value_t = GranteeKindArg::Domain)]
    sender_kind: GranteeKindArg,
    /// Sender domain claim (for `domain` senders).
    #[arg(long, default_value = "shop.example")]
    sender_domain: String,
    /// Relay domain.
    #[arg(long, default_value = "relay.example")]
    domain: String,
    /// Subject line.
    #[arg(long)]
    subject: String,
    /// Plain-text body.
    #[arg(long)]
    text: String,
    /// Optional attachment file to encrypt as a blob.
    #[arg(long)]
    attachment: Option<PathBuf>,
    /// Where to write the encrypted blob (required with --attachment).
    #[arg(long)]
    blob_out: Option<PathBuf>,
    /// Output envelope file path.
    #[arg(long)]
    out: PathBuf,
}

#[derive(Subcommand)]
enum EnvelopeCmd {
    /// Seal an envelope to a recipient device public key.
    Seal(Box<SealArgs>),
    /// Open an envelope with a recipient identity file.
    Open {
        /// Recipient identity file.
        #[arg(long)]
        identity: PathBuf,
        /// Envelope file to open.
        #[arg(long)]
        envelope_file: PathBuf,
        /// Encrypted blob file for the first attachment, if any.
        #[arg(long)]
        blob_file: Option<PathBuf>,
    },
}

struct LoadedIdentity {
    mnemonic: String,
    device_id: [u8; 16],
    device_sign_seed: [u8; 32],
    device_agree_seed: [u8; 32],
}

fn passphrase() -> CliResult<String> {
    std::env::var("SELO_PASSPHRASE")
        .map_err(|_| "SELO_PASSPHRASE env var must be set (demo backup passphrase)".into())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_array<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::rng().fill_bytes(&mut buf);
    buf
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> CliResult<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err("hex string must have even length".into());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for i in (0..text.len()).step_by(2) {
        out.push(u8::from_str_radix(&text[i..i + 2], 16)?);
    }
    Ok(out)
}

fn hex_fixed<const N: usize>(text: &str, what: &str) -> CliResult<[u8; N]> {
    let bytes = hex_decode(text)?;
    bytes
        .try_into()
        .map_err(|_| format!("{what} must be {N} bytes ({} hex chars)", N * 2).into())
}

fn load_identity(path: &PathBuf) -> CliResult<LoadedIdentity> {
    let blob = std::fs::read(path)?;
    let plaintext = decrypt_backup(&blob, &passphrase()?)?;
    let value: JsonValue = serde_json::from_slice(&plaintext)?;
    let get = |key: &str| -> CliResult<String> {
        value[key]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("identity file missing field {key}").into())
    };
    Ok(LoadedIdentity {
        mnemonic: get("mnemonic")?,
        device_id: hex_fixed(&get("device_id_hex")?, "device_id")?,
        device_sign_seed: hex_fixed(&get("device_sign_seed_hex")?, "device_sign_seed")?,
        device_agree_seed: hex_fixed(&get("device_agree_seed_hex")?, "device_agree_seed")?,
    })
}

fn save_identity(path: &PathBuf, identity: &LoadedIdentity) -> CliResult<()> {
    let plaintext = json!({
        "mnemonic": identity.mnemonic,
        "device_id_hex": hex_encode(&identity.device_id),
        "device_sign_seed_hex": hex_encode(&identity.device_sign_seed),
        "device_agree_seed_hex": hex_encode(&identity.device_agree_seed),
    })
    .to_string();
    let blob = encrypt_backup(
        plaintext.as_bytes(),
        &passphrase()?,
        random_array(),
        random_array(),
        BackupParams::default(),
    )?;
    std::fs::write(path, blob)?;
    Ok(())
}

fn root_seed(identity: &LoadedIdentity) -> CliResult<[u8; 64]> {
    // Demo tool only: empty BIP39 passphrase (backup encryption above is
    // the passphrase layer). Production clients choose their own policy.
    Ok(root_seed_from_mnemonic(&identity.mnemonic, "")?)
}

fn device_sign_pub(identity: &LoadedIdentity) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&identity.device_sign_seed)
        .verifying_key()
        .to_bytes()
}

fn run() -> CliResult<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Identity { cmd } => match cmd {
            IdentityCmd::New { out } => {
                let entropy: [u8; 32] = random_array();
                let identity = LoadedIdentity {
                    mnemonic: mnemonic_from_entropy(&entropy)?,
                    device_id: random_array(),
                    device_sign_seed: random_array(),
                    device_agree_seed: random_array(),
                };
                save_identity(&out, &identity)?;
                let seed = root_seed(&identity)?;
                println!(
                    "{}",
                    json!({
                        "identity_id": hex_encode(&identity_id(&root_signing_key(&seed).verifying_key().to_bytes())),
                        "mnemonic": identity.mnemonic,
                        "device_id": hex_encode(&identity.device_id),
                        "device_sign_pub": hex_encode(&device_sign_pub(&identity)),
                        "device_enc_pub": hex_encode(&agreement_public(&identity.device_agree_seed)),
                        "backup_file": out.display().to_string(),
                    })
                );
            }
            IdentityCmd::Restore { input } => {
                let identity = load_identity(&input)?;
                let seed = root_seed(&identity)?;
                // Validate the stored mnemonic round-trips to entropy.
                let _ = mnemonic_to_entropy(&identity.mnemonic)?;
                println!(
                    "{}",
                    json!({
                        "identity_id": hex_encode(&identity_id(&root_signing_key(&seed).verifying_key().to_bytes())),
                        "device_id": hex_encode(&identity.device_id),
                        "device_sign_pub": hex_encode(&device_sign_pub(&identity)),
                        "device_enc_pub": hex_encode(&agreement_public(&identity.device_agree_seed)),
                    })
                );
            }
            IdentityCmd::ShowDevices { input } => {
                let identity = load_identity(&input)?;
                println!(
                    "{}",
                    json!({
                        "device_id": hex_encode(&identity.device_id),
                        "device_sign_seed": hex_encode(&identity.device_sign_seed),
                        "device_agree_seed": hex_encode(&identity.device_agree_seed),
                        "device_sign_pub": hex_encode(&device_sign_pub(&identity)),
                        "device_enc_pub": hex_encode(&agreement_public(&identity.device_agree_seed)),
                    })
                );
            }
        },
        Cmd::Alias { cmd } => match cmd {
            AliasCmd::New {
                identity,
                label,
                domain,
            } => {
                let loaded = load_identity(&identity)?;
                let seed = root_seed(&loaded)?;
                let alias_id: [u8; 16] = random_array();
                let derived = derive_alias(&seed, &alias_id);
                let address = format!(
                    "{}@{}",
                    selo_core::base32::encode_alias_id(&alias_id),
                    domain
                );
                println!(
                    "{}",
                    json!({
                        "label": label,
                        "address": address,
                        "alias_id": selo_core::base32::encode_alias_id(&alias_id),
                        "sign_pub": hex_encode(&derived.sign_pub),
                        "agree_pub": hex_encode(&derived.agree_pub),
                    })
                );
            }
        },
        Cmd::Grant { cmd } => match cmd {
            GrantCmd::Issue {
                identity,
                alias_id,
                domain,
                grantee_kind,
                grantee_domain,
                grantee_key,
                category,
                max_messages,
                period_days,
                rate_per_day,
                label,
                out_file,
            } => {
                let loaded = load_identity(&identity)?;
                let seed = root_seed(&loaded)?;
                let alias_bytes = decode_alias_id(&alias_id)?;
                let derived = derive_alias(&seed, &alias_bytes);
                let signing_key = selo_core::alias_signing_key(&derived);
                let now = now_unix();
                let grant = Grant::signed(
                    alias_bytes,
                    domain,
                    match grantee_kind {
                        GranteeKindArg::Key => Grantee::Key {
                            pubkey: hex_fixed(&grantee_key, "grantee_key")?,
                        },
                        GranteeKindArg::Domain => Grantee::Domain {
                            domain: grantee_domain,
                            key: hex_fixed(&grantee_key, "grantee_key")?,
                        },
                    },
                    category.into(),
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
                    &signing_key,
                )?;
                let bytes = grant.to_bytes()?;
                if let Some(path) = &out_file {
                    std::fs::write(path, &bytes)?;
                }
                println!(
                    "{}",
                    json!({
                        "grant_id": hex_encode(&grant.grant_id),
                        "grant_hex": hex_encode(&bytes),
                        "signature": hex_encode(&grant.signature),
                        "file": out_file.map(|p| p.display().to_string()),
                    })
                );
            }
            GrantCmd::Verify { input } => {
                let path = PathBuf::from(&input);
                let bytes = if path.exists() {
                    std::fs::read(&path)?
                } else {
                    hex_decode(&input)?
                };
                match Grant::from_bytes(&bytes).and_then(|g| g.verify()) {
                    Ok(()) => println!("{{\"valid\": true}}"),
                    Err(e) => {
                        eprintln!("GRANT INVALID: {e} ({})", e.code());
                        return Err(e.into());
                    }
                }
            }
        },
        Cmd::Envelope { cmd } => match cmd {
            EnvelopeCmd::Seal(args) => {
                let SealArgs {
                    from,
                    to_device_id,
                    to_enc_pub,
                    alias_id,
                    grant_id,
                    sender_kind,
                    sender_domain,
                    domain,
                    subject,
                    text,
                    attachment,
                    blob_out,
                    out,
                } = *args;
                let sender = load_identity(&from)?;
                let mut payload = Payload {
                    sender: match sender_kind {
                        GranteeKindArg::Key => Sender::Key {
                            pubkey: device_sign_pub(&sender),
                            display: None,
                        },
                        GranteeKindArg::Domain => Sender::Domain {
                            domain: sender_domain,
                            key: device_sign_pub(&sender),
                            display: None,
                        },
                    },
                    subject,
                    text,
                    html_sanitized: None,
                    attachments: Vec::new(),
                    thread_id: None,
                    reply_to: None,
                    created_at: now_unix(),
                    legacy: None,
                };
                let mut blob_ids = Vec::new();
                if let Some(path) = &attachment {
                    let plaintext = std::fs::read(path)?;
                    let key: [u8; 32] = random_array();
                    let nonce: [u8; 24] = random_array();
                    let (blob_id, ciphertext) = selo_core::encrypt_blob(&plaintext, &key, &nonce)?;
                    let blob_path = blob_out
                        .as_ref()
                        .ok_or("--blob-out is required with --attachment")?;
                    std::fs::write(blob_path, &ciphertext)?;
                    let filename = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "attachment".to_owned());
                    payload.attachments.push(selo_core::AttachmentRef {
                        blob_id,
                        filename,
                        media_type: "application/octet-stream".to_owned(),
                        size: plaintext.len() as u64,
                        key,
                        nonce,
                    });
                    blob_ids.push(blob_id);
                }
                let mut header = ClearHeader {
                    message_id: random_array(),
                    alias_id: decode_alias_id(&alias_id)?,
                    domain,
                    created_at: now_unix(),
                    expires_at: None,
                    kind: MessageKind::Message,
                    content_size: 0,
                    grant_id: Some(hex_fixed(&grant_id, "grant_id")?),
                    provenance: None,
                    admission: None,
                    blobs: blob_ids,
                };
                let mut envelope = selo_core::seal_envelope(
                    &mut header,
                    &payload,
                    &[(
                        hex_fixed(&to_device_id, "to_device_id")?,
                        hex_fixed(&to_enc_pub, "to_enc_pub")?,
                    )],
                    random_array(),
                    random_array(),
                )?;
                let device_key = ed25519_dalek::SigningKey::from_bytes(&sender.device_sign_seed);
                envelope.sender_signature = Some(selo_core::sign_sender(
                    &header,
                    &envelope.ciphertext,
                    &device_key,
                )?);
                std::fs::write(&out, envelope.to_bytes()?)?;
                println!(
                    "{}",
                    json!({
                        "message_id": hex_encode(&header.message_id),
                        "envelope_file": out.display().to_string(),
                        "attachments": payload.attachments.len(),
                    })
                );
            }
            EnvelopeCmd::Open {
                identity,
                envelope_file,
                blob_file,
            } => {
                let loaded = load_identity(&identity)?;
                let envelope = Envelope::from_bytes(&std::fs::read(&envelope_file)?)?;
                let payload = selo_core::open_envelope(
                    &envelope,
                    &loaded.device_id,
                    &loaded.device_agree_seed,
                )?;
                let mut verified = false;
                if let Some(sig) = envelope.sender_signature {
                    let sender_pub = match &payload.sender {
                        Sender::Key { pubkey, .. } => Some(pubkey),
                        Sender::Domain { key, .. } => Some(key),
                        Sender::Bridge { key, .. } => Some(key),
                        Sender::Declared { .. } => None,
                    };
                    if let Some(pubkey) = sender_pub {
                        selo_core::verify_sender(
                            &envelope.clear_header,
                            &envelope.ciphertext,
                            pubkey,
                            &sig,
                        )?;
                        verified = true;
                    }
                }
                let mut attachment_info = JsonValue::Null;
                if let Some(att) = payload.attachments.first() {
                    attachment_info = json!({
                        "filename": att.filename,
                        "size": att.size,
                        "blob_id": hex_encode(&att.blob_id),
                    });
                    if let Some(blob_path) = &blob_file {
                        let plaintext = selo_core::decrypt_blob(
                            &att.blob_id,
                            &std::fs::read(blob_path)?,
                            &att.key,
                            &att.nonce,
                        )?;
                        if let Ok(text) = String::from_utf8(plaintext.clone()) {
                            attachment_info["text"] = JsonValue::String(text);
                        }
                        attachment_info["sha256_ok"] = JsonValue::Bool(true);
                    }
                }
                println!(
                    "{}",
                    json!({
                        "subject": payload.subject,
                        "text": payload.text,
                        "signature_verified": verified,
                        "attachment": attachment_info,
                    })
                );
            }
        },
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
