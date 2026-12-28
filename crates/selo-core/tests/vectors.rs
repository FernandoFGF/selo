//! Vector-driven tests for RFC-0001 and RFC-0002.
//!
//! Vectors live in `<repo>/tests/vectors/` and are generated independently
//! of this implementation (see the generation notes in `docs/spec/`).
//! The root seed in the vectors is test-only material, clearly marked in
//! the JSON files themselves.

use std::path::PathBuf;

use selo_core::base32::{decode_alias_id, encode_alias_id};
use selo_core::dcbor::{Value, decode_strict, encode};
use selo_core::grant::{Category, Grant, GrantConstraints, Grantee};
use selo_core::{derive_alias, identity_id, root_public_key};

fn load(name: &str) -> serde_json::Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors")
        .join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("vector file is valid JSON")
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "hex string must be even length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digits"))
        .collect()
}

fn hex_array<const N: usize>(s: &str) -> [u8; N] {
    let bytes = hex_decode(s);
    bytes.try_into().expect("fixed-size hex vector")
}

fn tagged_to_value(v: &serde_json::Value) -> Value {
    match v["t"].as_str().expect("tagged value kind") {
        "uint" => Value::Unsigned(v["v"].as_u64().expect("uint value")),
        "neg" => Value::Negative(v["v"].as_i64().expect("negative value")),
        "bytes" => Value::Bytes(hex_decode(v["hex"].as_str().expect("bytes hex"))),
        "text" => Value::Text(v["v"].as_str().expect("text value").to_owned()),
        "bool" => Value::Bool(v["v"].as_bool().expect("bool value")),
        "null" => Value::Null,
        "array" => Value::Array(
            v["v"]
                .as_array()
                .expect("array value")
                .iter()
                .map(tagged_to_value)
                .collect(),
        ),
        "map" => Value::Map(
            v["v"]
                .as_array()
                .expect("map entries")
                .iter()
                .map(|pair| (tagged_to_value(&pair[0]), tagged_to_value(&pair[1])))
                .collect(),
        ),
        other => panic!("unknown tagged value kind {other}"),
    }
}

#[test]
fn rfc0001_root_and_alias_derivation() {
    let vectors = load("rfc0001-identity.json");

    let root = &vectors["root_key"];
    let root_seed: [u8; 64] = hex_array(root["root_seed_hex"].as_str().unwrap());
    let root_pub = root_public_key(&root_seed);
    assert_eq!(
        hex_array::<32>(root["root_sign_pub_hex"].as_str().unwrap()),
        root_pub
    );
    assert_eq!(
        hex_array::<32>(root["identity_id_hex"].as_str().unwrap()),
        identity_id(&root_pub)
    );

    let alias = &vectors["alias_derivation"];
    let alias_id: [u8; 16] = hex_array(alias["alias_id_hex"].as_str().unwrap());
    let derived = derive_alias(&root_seed, &alias_id);
    assert_eq!(
        hex_array::<32>(alias["sign_seed_hex"].as_str().unwrap()),
        derived.sign_seed
    );
    assert_eq!(
        hex_array::<32>(alias["agree_seed_hex"].as_str().unwrap()),
        derived.agree_seed
    );
    assert_eq!(
        hex_array::<32>(alias["sign_pub_hex"].as_str().unwrap()),
        derived.sign_pub
    );
    assert_eq!(
        hex_array::<32>(alias["agree_pub_hex"].as_str().unwrap()),
        derived.agree_pub
    );
    assert_eq!(
        alias["alias_id_base32"].as_str().unwrap(),
        encode_alias_id(&alias_id)
    );
}

#[test]
fn rfc0001_alias_id_encoding() {
    let vectors = load("rfc0001-identity.json");
    for case in vectors["alias_id_encoding"].as_array().unwrap() {
        let bytes: [u8; 16] = hex_array(case["bytes_hex"].as_str().unwrap());
        let text = case["base32"].as_str().unwrap();
        assert_eq!(encode_alias_id(&bytes), text);
        assert_eq!(decode_alias_id(text).unwrap(), bytes);
    }
    for bad in vectors["invalid_alias_id_text"].as_array().unwrap() {
        let text = bad.as_str().unwrap();
        assert!(decode_alias_id(text).is_err(), "accepted {text:?}");
    }
}

#[test]
fn rfc0002_dcbor_encode_cases() {
    let vectors = load("rfc0002-canonical-grants.json");
    for case in vectors["dcbor_encode"].as_array().unwrap() {
        let value = tagged_to_value(&case["value"]);
        let encoded =
            encode(&value).unwrap_or_else(|e| panic!("encode {} failed: {e}", case["name"]));
        assert_eq!(
            hex_decode(case["hex"].as_str().unwrap()),
            encoded,
            "case {}",
            case["name"]
        );
        // Strict round-trip: decode(encode(v)) == v, byte-identical re-encode.
        let decoded = decode_strict(&encoded).unwrap();
        assert_eq!(encode(&decoded).unwrap(), encoded);
    }
}

#[test]
fn rfc0002_dcbor_reject_cases() {
    let vectors = load("rfc0002-canonical-grants.json");
    for case in vectors["dcbor_reject"].as_array().unwrap() {
        let raw = hex_decode(case["hex"].as_str().unwrap());
        assert!(
            decode_strict(&raw).is_err(),
            "accepted reject-case {}",
            case["name"]
        );
    }
}

#[test]
fn rfc0002_grant_sign_verify_and_vectors() {
    let vectors = load("rfc0002-canonical-grants.json");
    let grant_v = &vectors["grant"];
    let fields = &grant_v["fields"];

    let sign_seed: [u8; 32] = hex_array(grant_v["alias_sign_seed_hex"].as_str().unwrap());
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&sign_seed);

    let grant = Grant::signed(
        hex_array(fields["alias_id_hex"].as_str().unwrap()),
        fields["domain"].as_str().unwrap().to_owned(),
        Grantee::Domain {
            domain: fields["grantee_domain"].as_str().unwrap().to_owned(),
            key: hex_array(grant_v["grantee_key_hex"].as_str().unwrap()),
        },
        Category::Documents,
        GrantConstraints {
            max_messages: fields["max_messages"].as_u64().unwrap(),
            period_days: fields["period_days"].as_u64().unwrap(),
            rate_per_day: fields["rate_per_day"].as_u64().unwrap(),
            max_message_bytes: Some(fields["max_message_bytes"].as_u64().unwrap()),
            delegation: None,
        },
        fields["not_before"].as_u64().unwrap(),
        fields["not_after"].as_u64().unwrap(),
        fields["relay"].as_str().unwrap().to_owned(),
        Some(fields["label"].as_str().unwrap().to_owned()),
        &signing_key,
    )
    .unwrap();

    assert_eq!(
        hex_array::<32>(grant_v["grant_id_hex"].as_str().unwrap()),
        grant.grant_id
    );
    assert_eq!(
        hex_decode(grant_v["canonical_without_signature_hex"].as_str().unwrap()),
        grant.canonical_without_signature().unwrap()
    );
    assert_eq!(
        hex_array::<64>(grant_v["signature_hex"].as_str().unwrap()),
        grant.signature
    );
    grant.verify().unwrap();
    assert_eq!(
        Grant::from_bytes(&grant.to_bytes().unwrap()).unwrap(),
        grant
    );

    // Tampering with any field after signing must fail verification
    // (via grant_id mismatch first, which is sufficient).
    let mut tampered = grant.clone();
    tampered.label = Some("Other".to_owned());
    assert!(tampered.verify().is_err());
}

#[test]
fn rfc0001_device_cert_and_alias_policy_vectors() {
    use selo_core::objects::{
        Admission, AliasPolicy, DeviceCert, PolicyDevice, PolicyLimits, PolicyState,
    };

    let vectors = load("rfc0001-identity.json");
    let root_seed: [u8; 64] = hex_array(vectors["root_key"]["root_seed_hex"].as_str().unwrap());
    let root_key = selo_core::root_signing_key(&root_seed);
    let root_pub = root_key.verifying_key().to_bytes();

    let dev = &vectors["device_cert"];
    let device_sign_seed: [u8; 32] = hex_array(dev["device_sign_seed_hex"].as_str().unwrap());
    let device_key = ed25519_dalek::SigningKey::from_bytes(&device_sign_seed);
    let cert = DeviceCert::signed(
        &root_key,
        hex_array(dev["device_id_hex"].as_str().unwrap()),
        &device_key,
        hex_array(dev["device_enc_pub_hex"].as_str().unwrap()),
        dev["fields"]["label"].as_str().unwrap().to_owned(),
        dev["fields"]["created_at"].as_u64().unwrap(),
        Some(dev["fields"]["not_after"].as_u64().unwrap()),
    )
    .unwrap();
    assert_eq!(
        hex_decode(dev["canonical_without_signature_hex"].as_str().unwrap()),
        cert.canonical_without_signature().unwrap()
    );
    assert_eq!(
        hex_array::<64>(dev["signature_hex"].as_str().unwrap()),
        cert.signature
    );
    cert.verify(&root_pub).unwrap();
    assert!(cert.verify(&[0u8; 32]).is_err());

    let pol = &vectors["alias_policy"];
    let alias_seed: [u8; 32] = hex_array(pol["alias_sign_seed_hex"].as_str().unwrap());
    let alias_key = ed25519_dalek::SigningKey::from_bytes(&alias_seed);
    let policy = AliasPolicy::signed(
        &alias_key,
        hex_array(
            vectors["alias_derivation"]["alias_id_hex"]
                .as_str()
                .unwrap(),
        ),
        pol["fields"]["domain"].as_str().unwrap().to_owned(),
        pol["fields"]["relay_url"].as_str().unwrap().to_owned(),
        pol["fields"]["policy_serial"].as_u64().unwrap(),
        PolicyState::Active,
        vec![PolicyDevice {
            device_id: hex_array(dev["device_id_hex"].as_str().unwrap()),
            sign_pub: hex_array(dev["device_sign_pub_hex"].as_str().unwrap()),
            enc_pub: hex_array(dev["device_enc_pub_hex"].as_str().unwrap()),
        }],
        vec![Category::Documents, Category::Personal],
        Admission::ContactRequests {
            pow_difficulty: pol["fields"]["pow_difficulty"].as_u64().unwrap(),
        },
        PolicyLimits {
            max_message_bytes: pol["fields"]["max_message_bytes"].as_u64().unwrap(),
            max_attachment_bytes: pol["fields"]["max_attachment_bytes"].as_u64().unwrap(),
            contact_request_max_bytes: pol["fields"]["contact_request_max_bytes"].as_u64().unwrap(),
        },
        pol["fields"]["updated_at"].as_u64().unwrap(),
    )
    .unwrap();
    assert_eq!(
        hex_decode(pol["canonical_without_signature_hex"].as_str().unwrap()),
        policy.canonical_without_signature().unwrap()
    );
    assert_eq!(
        hex_array::<64>(pol["signature_hex"].as_str().unwrap()),
        policy.signature
    );
    policy.verify().unwrap();
}

#[test]
fn rfc0002_revocation_vector() {
    use selo_core::Revocation;

    let vectors = load("rfc0002-canonical-grants.json");
    let rev = &vectors["revocation"];
    let fields = &rev["fields"];
    let alias_seed: [u8; 32] = hex_array(rev["alias_sign_seed_hex"].as_str().unwrap());
    let alias_key = ed25519_dalek::SigningKey::from_bytes(&alias_seed);
    let revocation = Revocation::signed(
        &alias_key,
        hex_array(fields["alias_id_hex"].as_str().unwrap()),
        hex_array(fields["grant_id_hex"].as_str().unwrap()),
        fields["revoked_at"].as_u64().unwrap(),
        Some(fields["reason"].as_str().unwrap().to_owned()),
    )
    .unwrap();
    assert_eq!(
        hex_decode(rev["canonical_without_signature_hex"].as_str().unwrap()),
        revocation.canonical_without_signature().unwrap()
    );
    assert_eq!(
        hex_array::<64>(rev["signature_hex"].as_str().unwrap()),
        revocation.signature
    );
    revocation
        .verify(&hex_array(rev["issuer_pub_hex"].as_str().unwrap()))
        .unwrap();
}

#[test]
fn rfc0003_envelope_open_python_vector_and_roundtrip() {
    use selo_core::envelope::{
        AttachmentRef, ClearHeader, Envelope, MessageKind, RecipientWrap, Sender,
    };

    let vectors = load("rfc0003-envelope.json");
    let env_v = &vectors["envelope"];
    let blob_v = &vectors["blob"];

    let device_id: [u8; 16] = hex_array(env_v["device_id_hex"].as_str().unwrap());
    let agree_seed: [u8; 32] = hex_array(env_v["device_agree_seed_hex"].as_str().unwrap());
    let blob_id: [u8; 32] = hex_array(blob_v["blob_id_hex"].as_str().unwrap());

    let header = ClearHeader {
        message_id: hex_array(env_v["message_id_hex"].as_str().unwrap()),
        alias_id: hex_array(env_v["alias_id_hex"].as_str().unwrap()),
        domain: env_v["header"]["domain"].as_str().unwrap().to_owned(),
        created_at: env_v["header"]["created_at"].as_u64().unwrap(),
        expires_at: None,
        kind: MessageKind::Message,
        content_size: env_v["header"]["content_size"].as_u64().unwrap(),
        grant_id: Some(hex_array(env_v["header"]["grant_id_hex"].as_str().unwrap())),
        provenance: None,
        admission: None,
        blobs: vec![blob_id],
    };
    let envelope = Envelope {
        clear_header: header.clone(),
        ciphertext: hex_decode(env_v["ciphertext_hex"].as_str().unwrap()),
        recipients: env_v["recipients"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| RecipientWrap {
                device_id: hex_array(r["device_id_hex"].as_str().unwrap()),
                kem_ct: hex_decode(r["kem_ct_hex"].as_str().unwrap()),
                ct: hex_decode(r["ct_hex"].as_str().unwrap()),
            })
            .collect(),
        sender_signature: Some(hex_array(env_v["sender_signature_hex"].as_str().unwrap())),
    };

    // The Rust HPKE implementation must open the Python-generated envelope.
    let payload = selo_core::open_envelope(&envelope, &device_id, &agree_seed).unwrap();
    assert_eq!(
        payload.subject,
        env_v["payload"]["subject"].as_str().unwrap()
    );
    assert_eq!(payload.text, env_v["payload"]["text"].as_str().unwrap());
    match &payload.sender {
        Sender::Domain { domain, key, .. } => {
            assert_eq!(domain, env_v["payload"]["sender_domain"].as_str().unwrap());
            assert_eq!(
                key,
                &hex_array::<32>(env_v["sender_pub_hex"].as_str().unwrap())
            );
        }
        other => panic!("unexpected sender {other:?}"),
    }
    selo_core::verify_sender(
        &header,
        &envelope.ciphertext,
        &hex_array(env_v["sender_pub_hex"].as_str().unwrap()),
        &envelope.sender_signature.unwrap(),
    )
    .unwrap();

    // Wire round-trip through canonical dCBOR.
    let wire = envelope.to_bytes().unwrap();
    let parsed = Envelope::from_bytes(&wire).unwrap();
    assert_eq!(parsed, envelope);

    // Seal/open round-trip with the Rust implementation.
    let mut header2 = header.clone();
    let mut sealed = selo_core::seal_envelope(
        &mut header2,
        &payload,
        &[(
            device_id,
            hex_array(env_v["device_enc_pub_hex"].as_str().unwrap()),
        )],
        [7u8; 32],
        [9u8; 24],
    )
    .unwrap();
    let sender_seed: [u8; 32] = hex_array(env_v["sender_sign_seed_hex"].as_str().unwrap());
    let sender_key = ed25519_dalek::SigningKey::from_bytes(&sender_seed);
    sealed.sender_signature =
        Some(selo_core::sign_sender(&header2, &sealed.ciphertext, &sender_key).unwrap());
    let reopened = selo_core::open_envelope(&sealed, &device_id, &agree_seed).unwrap();
    assert_eq!(reopened, payload);
    let _ = AttachmentRef {
        blob_id,
        filename: blob_v["filename"].as_str().unwrap().to_owned(),
        media_type: blob_v["media_type"].as_str().unwrap().to_owned(),
        size: blob_v["size"].as_u64().unwrap(),
        key: hex_array(blob_v["key_hex"].as_str().unwrap()),
        nonce: hex_array(blob_v["nonce_hex"].as_str().unwrap()),
    };
}

#[test]
fn rfc0003_blob_vector() {
    let vectors = load("rfc0003-envelope.json");
    let blob = &vectors["blob"];
    let plaintext = hex_decode(blob["plaintext_hex"].as_str().unwrap());
    let key: [u8; 32] = hex_array(blob["key_hex"].as_str().unwrap());
    let nonce: [u8; 24] = hex_array(blob["nonce_hex"].as_str().unwrap());
    let (blob_id, ciphertext) = selo_core::encrypt_blob(&plaintext, &key, &nonce).unwrap();
    assert_eq!(
        hex_array::<32>(blob["blob_id_hex"].as_str().unwrap()),
        blob_id
    );
    assert_eq!(
        hex_decode(blob["ciphertext_hex"].as_str().unwrap()),
        ciphertext
    );
    assert_eq!(
        selo_core::decrypt_blob(&blob_id, &ciphertext, &key, &nonce).unwrap(),
        plaintext
    );
}

#[test]
fn rfc0001_bip39_cases() {
    let vectors = load("rfc0001-identity.json");
    for case in vectors["bip39"].as_array().unwrap() {
        let entropy: [u8; 32] = hex_array(case["entropy_hex"].as_str().unwrap());
        let phrase = case["mnemonic"].as_str().unwrap();
        let passphrase = case["passphrase"].as_str().unwrap();
        assert_eq!(
            selo_core::mnemonic_from_entropy(&entropy).unwrap(),
            phrase,
            "case {}",
            case["name"]
        );
        assert_eq!(
            hex_array::<64>(case["seed_hex"].as_str().unwrap()),
            selo_core::root_seed_from_mnemonic(phrase, passphrase).unwrap()
        );
        assert_eq!(selo_core::mnemonic_to_entropy(phrase).unwrap(), entropy);
    }
    // Corrupted checksum phrase must be rejected.
    assert!(selo_core::root_seed_from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zoo",
        ""
    )
    .is_err());
}

#[test]
fn rfc0004_attestation_cases() {
    let vectors = load("rfc0004-relay-api.json");
    let att = &vectors["attestation"];
    let records: Vec<&str> = att["valid_records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap())
        .collect();
    let key: [u8; 32] = hex_array(att["valid_key_hex"].as_str().unwrap());
    let relay = att["valid_relay"].as_str().unwrap();
    let parsed = selo_core::parse_attestation(records[0]).unwrap();
    assert_eq!(parsed.pubkey, key);
    assert_eq!(parsed.relay, relay);
    assert!(selo_core::is_attested(&records, &key, relay));
    assert!(!selo_core::is_attested(
        &records,
        &key,
        "https://other.example"
    ));
    for bad in att["invalid_records"].as_array().unwrap() {
        let record = bad.as_str().unwrap();
        assert!(
            selo_core::parse_attestation(record).is_err(),
            "accepted invalid record {record:?}"
        );
    }
}

#[test]
fn rfc0004_http_signature_and_pow_vectors() {
    let vectors = load("rfc0004-relay-api.json");

    let http = &vectors["http_signature"];
    let input = selo_core::SignatureBaseInput {
        method: http["method"].as_str().unwrap(),
        target_uri: http["target_uri"].as_str().unwrap(),
        query: None,
        date: http["date"].as_str().unwrap(),
        content_digest: Some(http["content_digest"].as_str().unwrap()),
        created: http["created"].as_u64().unwrap(),
        expires: http["expires"].as_u64().unwrap(),
        nonce: http["nonce"].as_str().unwrap(),
        keyid: http["keyid"].as_str().unwrap(),
    };
    let base = selo_core::signature_base(&input);
    assert_eq!(base, http["signature_base"].as_str().unwrap());
    let seed: [u8; 32] = hex_array(http["signer_sign_seed_hex"].as_str().unwrap());
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let signature = selo_core::sign_signature_base(&base, &signing_key);
    assert_eq!(
        hex_array::<64>(http["signature_hex"].as_str().unwrap()),
        signature
    );
    let pubkey: [u8; 32] = hex_array(http["signer_pub_hex"].as_str().unwrap());
    selo_core::verify_signature_base(&base, &pubkey, &signature).unwrap();

    let pow = &vectors["pow"];
    let challenge: [u8; 32] = hex_array(pow["challenge_id_hex"].as_str().unwrap());
    let alias_id: [u8; 16] = hex_array(pow["alias_id_hex"].as_str().unwrap());
    let difficulty = pow["difficulty"].as_u64().unwrap() as u32;
    let solution = pow["solution_nonce"].as_u64().unwrap();
    let digest = selo_core::pow_digest(&challenge, &alias_id, solution);
    assert_eq!(hex_array::<32>(pow["digest_hex"].as_str().unwrap()), digest);
    assert!(selo_core::leading_zero_bits(&digest) >= difficulty);
    assert!(selo_core::pow_valid(
        &challenge, &alias_id, solution, difficulty
    ));
    assert_eq!(
        selo_core::find_pow_solution(&challenge, &alias_id, difficulty, 1_000_000),
        Some(solution)
    );
}

#[test]
fn rfc0004_backup_golden_vector() {
    let vectors = load("rfc0004-relay-api.json");
    let bak = &vectors["backup"];
    let plaintext = hex_decode(bak["plaintext_hex"].as_str().unwrap());
    let blob = hex_decode(bak["ciphertext_hex"].as_str().unwrap());
    let passphrase = bak["passphrase"].as_str().unwrap();
    assert_eq!(
        selo_core::decrypt_backup(&blob, passphrase).unwrap(),
        plaintext
    );
    // Deterministic re-encryption with the same inputs reproduces the blob.
    let params = selo_core::BackupParams {
        mem_kib: bak["mem_kib"].as_u64().unwrap() as u32,
        iterations: bak["iterations"].as_u64().unwrap() as u32,
        parallelism: bak["parallelism"].as_u64().unwrap() as u32,
    };
    let salt: [u8; 16] = hex_array(bak["salt_hex"].as_str().unwrap());
    let nonce: [u8; 24] = hex_array(bak["nonce_hex"].as_str().unwrap());
    assert_eq!(
        selo_core::encrypt_backup(&plaintext, passphrase, salt, nonce, params).unwrap(),
        blob
    );
    assert!(selo_core::decrypt_backup(&blob, "wrong passphrase").is_err());
}
