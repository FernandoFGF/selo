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

    // Tampering with any field after signing must fail verification
    // (via grant_id mismatch first, which is sufficient).
    let mut tampered = grant.clone();
    tampered.label = Some("Other".to_owned());
    assert!(tampered.verify().is_err());
}
