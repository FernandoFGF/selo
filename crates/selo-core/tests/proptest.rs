//! Property tests for parsers and codecs (Phase 2): arbitrary inputs must
//! never panic, and anything accepted must re-encode byte-identically.

use proptest::prelude::*;
use selo_core::base32::{decode_alias_id, encode_alias_id};
use selo_core::dcbor::{Value, decode_strict, encode};

proptest! {
    /// Arbitrary bytes: decoding never panics, and every accepted input is
    /// already in canonical form (decode → encode == input).
    #[test]
    fn arbitrary_bytes_decode_canonically(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        if let Ok(value) = decode_strict(&bytes) {
            prop_assert_eq!(encode(&value).unwrap(), bytes);
        }
    }

    /// Arbitrary bytes with a valid header byte are more likely to reach
    /// deeper decoder paths; the same invariant must hold.
    #[test]
    fn structured_bytes_decode_canonically(
        first in 0x80u8..=0xbf,
        rest in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let mut bytes = vec![first];
        bytes.extend_from_slice(&rest);
        if let Ok(value) = decode_strict(&bytes) {
            prop_assert_eq!(encode(&value).unwrap(), bytes);
        }
    }

    /// Alias id base32 round-trips for every 16-byte value.
    #[test]
    fn alias_id_base32_roundtrip(id in any::<[u8; 16]>()) {
        let text = encode_alias_id(&id);
        prop_assert_eq!(text.len(), 26);
        prop_assert_eq!(decode_alias_id(&text).unwrap(), id);
    }

    /// Random text either decodes to an id that re-encodes identically
    /// (canonicality) or is rejected — never a panic, never a second
    /// spelling.
    #[test]
    fn alias_id_text_is_canonical_or_rejected(text in "[a-z2-7]{20,30}") {
        if let Ok(id) = decode_alias_id(&text) {
            prop_assert_eq!(encode_alias_id(&id), text);
        }
    }

    /// One-level structured values round-trip through encode/decode.
    #[test]
    fn leaf_values_roundtrip(
        n in any::<u64>(),
        neg in -9_223_372_036_854_775_807i64..=-1,
        raw in proptest::collection::vec(any::<u8>(), 0..32),
        word in "[a-z ]{0,12}",
    ) {
        let value = Value::Array(vec![
            Value::Unsigned(n),
            Value::Negative(neg),
            Value::Bytes(raw),
            Value::Text(word),
            Value::Bool(true),
            Value::Null,
        ]);
        let encoded = encode(&value).unwrap();
        prop_assert_eq!(decode_strict(&encoded).unwrap(), value);
    }
}
