//! SELO canonical CBOR profile v1 (RFC-0002 §1): RFC 8949 Core
//! Deterministic Encoding plus dCBOR restrictions.
//!
//! v1 signed objects define no float or tag fields, so this codec supports
//! unsigned/negative integers in `[-2^63, 2^64-1]`, byte/text strings,
//! arrays, text-keyed maps, booleans and null — and strictly rejects
//! everything else (non-shortest forms, indefinite lengths, unsorted or
//! duplicate keys, non-NFC text, floats, tags, trailing bytes).

use unicode_normalization::UnicodeNormalization;

use crate::error::{CoreError, Result};

/// Maximum nesting depth accepted by the strict decoder.
const MAX_DEPTH: usize = 64;

/// A CBOR data item in the SELO v1 profile.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// Major type 0.
    Unsigned(u64),
    /// Major type 1, value in `[-2^63, -1]`.
    Negative(i64),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3 (UTF-8, NFC).
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5; keys may be any `Value` in generic contexts, but signed
    /// objects in v1 use text keys only.
    Map(Vec<(Value, Value)>),
    /// Major type 7, additional info 20/21.
    Bool(bool),
    /// Major type 7, additional info 22.
    Null,
}

fn is_nfc(text: &str) -> bool {
    text.chars().nfc().collect::<String>() == text
}

fn encode_head(out: &mut Vec<u8>, major: u8, arg: u64) {
    let mt = major << 5;
    if arg < 24 {
        out.push(mt | arg as u8);
    } else if arg < 256 {
        out.push(mt | 24);
        out.push(arg as u8);
    } else if arg < 65_536 {
        out.push(mt | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg < 4_294_967_296 {
        out.push(mt | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn encode_into(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(CoreError::DcborDepthLimit);
    }
    match value {
        Value::Unsigned(v) => encode_head(out, 0, *v),
        Value::Negative(v) => {
            // v in [-2^63, -1] => argument -1-v fits u64 by construction.
            encode_head(out, 1, (*v as i128).unsigned_abs() as u64 - 1);
        }
        Value::Bytes(bytes) => {
            encode_head(out, 2, bytes.len() as u64);
            out.extend_from_slice(bytes);
        }
        Value::Text(text) => {
            if !is_nfc(text) {
                return Err(CoreError::DcborNonNfcText);
            }
            encode_head(out, 3, text.len() as u64);
            out.extend_from_slice(text.as_bytes());
        }
        Value::Array(items) => {
            encode_head(out, 4, items.len() as u64);
            for item in items {
                encode_into(item, out, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            // Sort by encoded key bytes (RFC 8949 §4.2.1); reject duplicates.
            let mut encoded: Vec<(Vec<u8>, &Value)> = Vec::with_capacity(entries.len());
            for (key, val) in entries {
                let mut key_bytes = Vec::new();
                encode_into(key, &mut key_bytes, depth + 1)?;
                encoded.push((key_bytes, val));
            }
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            for window in encoded.windows(2) {
                if window[0].0 == window[1].0 {
                    return Err(CoreError::DcborDuplicateKey);
                }
            }
            encode_head(out, 5, encoded.len() as u64);
            for (key_bytes, val) in &encoded {
                out.extend_from_slice(key_bytes);
                encode_into(val, out, depth + 1)?;
            }
        }
        Value::Bool(true) => out.push(0xf5),
        Value::Bool(false) => out.push(0xf4),
        Value::Null => out.push(0xf6),
    }
    Ok(())
}

/// Canonically encodes a value under the SELO v1 profile.
pub fn encode(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_into(value, &mut out, 0)?;
    Ok(out)
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn read_byte(&mut self) -> Result<u8> {
        let byte = *self.bytes.get(self.pos).ok_or(CoreError::DcborTruncated)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&end| end <= self.bytes.len())
            .ok_or(CoreError::DcborTruncated)?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u16(&mut self) -> Result<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    /// Reads an argument with shortest-form enforcement. The caller handles
    /// major type 7 (simple/float) itself.
    fn read_argument(&mut self, additional: u8) -> Result<u64> {
        match additional {
            0..=23 => Ok(u64::from(additional)),
            24 => {
                let v = u64::from(self.read_byte()?);
                if v < 24 {
                    Err(CoreError::DcborNonCanonical)
                } else {
                    Ok(v)
                }
            }
            25 => {
                let v = u64::from(self.read_u16()?);
                if v < 256 {
                    Err(CoreError::DcborNonCanonical)
                } else {
                    Ok(v)
                }
            }
            26 => {
                let v = u64::from(self.read_u32()?);
                if v < 65_536 {
                    Err(CoreError::DcborNonCanonical)
                } else {
                    Ok(v)
                }
            }
            27 => {
                let v = self.read_u64()?;
                if v < 4_294_967_296 {
                    Err(CoreError::DcborNonCanonical)
                } else {
                    Ok(v)
                }
            }
            28..=30 => Err(CoreError::DcborReserved),
            // 31 = indefinite length / break: never canonical here.
            _ => Err(CoreError::DcborNonCanonical),
        }
    }

    fn read_length(&mut self, additional: u8) -> Result<usize> {
        let arg = self.read_argument(additional)?;
        // Every item/container entry costs at least one byte; a length
        // larger than the remaining input is necessarily truncated. This
        // also prevents huge pre-allocations from hostile headers.
        if arg > (self.bytes.len() - self.pos) as u64 {
            return Err(CoreError::DcborTruncated);
        }
        Ok(arg as usize)
    }

    fn decode_value(&mut self, depth: usize) -> Result<Value> {
        if depth > MAX_DEPTH {
            return Err(CoreError::DcborDepthLimit);
        }
        let initial = self.read_byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;
        match major {
            0 => Ok(Value::Unsigned(self.read_argument(additional)?)),
            1 => {
                let arg = self.read_argument(additional)?;
                if arg > i64::MAX as u64 {
                    return Err(CoreError::DcborIntegerOutOfRange);
                }
                Ok(Value::Negative(-1 - arg as i64))
            }
            2 => {
                let len = self.read_length(additional)?;
                Ok(Value::Bytes(self.read_exact(len)?.to_vec()))
            }
            3 => {
                let len = self.read_length(additional)?;
                let raw = self.read_exact(len)?;
                let text = std::str::from_utf8(raw)
                    .map_err(|_| CoreError::DcborInvalidUtf8)?
                    .to_owned();
                if !is_nfc(&text) {
                    return Err(CoreError::DcborNonNfcText);
                }
                Ok(Value::Text(text))
            }
            4 => {
                let len = self.read_length(additional)?;
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.decode_value(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len = self.read_length(additional)?;
                let mut entries = Vec::with_capacity(len);
                let mut previous_key: Option<Vec<u8>> = None;
                for _ in 0..len {
                    let key_start = self.pos;
                    let key = self.decode_value(depth + 1)?;
                    let encoded_key = self.bytes[key_start..self.pos].to_vec();
                    if let Some(prev) = &previous_key {
                        if encoded_key == *prev {
                            return Err(CoreError::DcborDuplicateKey);
                        }
                        if encoded_key < *prev {
                            return Err(CoreError::DcborUnsortedKeys);
                        }
                    }
                    previous_key = Some(encoded_key);
                    let value = self.decode_value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(CoreError::DcborUnsupportedType),
            7 => match additional {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                24 => {
                    let _ = self.read_byte()?;
                    Err(CoreError::DcborUnsupportedType)
                }
                // 25/26/27 are floats; 31 is break. All outside v1 objects.
                _ => Err(CoreError::DcborUnsupportedType),
            },
            _ => unreachable!("major type is 3 bits"),
        }
    }
}

/// Strictly decodes exactly one CBOR item under the SELO v1 profile.
/// Rejects trailing bytes.
pub fn decode_strict(bytes: &[u8]) -> Result<Value> {
    let mut reader = Reader { bytes, pos: 0 };
    let value = reader.decode_value(0)?;
    if reader.pos != bytes.len() {
        return Err(CoreError::DcborTrailingBytes);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn canonical_map_sorting() {
        let value = Value::Map(vec![
            (Value::Text("bb".into()), Value::Unsigned(4)),
            (Value::Text("a".into()), Value::Unsigned(0)),
            (Value::Text("c".into()), Value::Unsigned(2)),
            (Value::Text("aa".into()), Value::Unsigned(3)),
            (Value::Text("b".into()), Value::Unsigned(1)),
        ]);
        assert_eq!(
            hex(&encode(&value).unwrap()),
            "a56161006162016163026261610362626204"
        );
    }

    #[test]
    fn round_trip_and_rejections() {
        let value = Value::Array(vec![Value::Unsigned(1), Value::Text("x".into())]);
        let bytes = encode(&value).unwrap();
        assert_eq!(decode_strict(&bytes).unwrap(), value);

        for bad_hex in [
            "1805",
            "9f0102ff",
            "a2616201616102",
            "f7",
            "fb3ff8000000000000",
        ] {
            let raw: Vec<u8> = (0..bad_hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&bad_hex[i..i + 2], 16).unwrap())
                .collect();
            assert!(decode_strict(&raw).is_err(), "accepted {bad_hex}");
        }
    }
}
