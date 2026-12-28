//! Canonical lowercase base32 (RFC 4648, no padding) for alias ids.
//!
//! A 16-byte alias id encodes to 26 characters. The final character carries
//! only 3 data bits, so its value must be a multiple of 4 (`aeimquy4`);
//! decoders reject anything else, uppercase, padding, and wrong lengths.

use crate::error::{CoreError, Result};

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn value_of(byte: u8) -> Option<u32> {
    match byte {
        b'a'..=b'z' => Some((byte - b'a') as u32),
        b'2'..=b'7' => Some((byte - b'2' + 26) as u32),
        _ => None,
    }
}

/// Encodes bytes as lowercase base32 without padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let index = ((buffer >> bits) & 0x1f) as usize;
            out.push(ALPHABET[index] as char);
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0x1f) as usize;
        out.push(ALPHABET[index] as char);
    }
    out
}

/// Encodes a 16-byte alias id (26 characters).
pub fn encode_alias_id(alias_id: &[u8; 16]) -> String {
    encode(alias_id)
}

/// Decodes canonical lowercase base32 into exactly `N` bytes.
pub fn decode<const N: usize>(text: &str) -> Result<[u8; N]> {
    // Expected character count for N bytes without padding.
    let expected = (N * 8).div_ceil(5);
    if text.len() != expected {
        return Err(CoreError::InvalidAliasIdEncoding);
    }
    let mut out = [0u8; N];
    let mut buffer: u64 = 0;
    let mut bits: u32 = 0;
    let mut pos = 0usize;
    for (i, byte) in text.bytes().enumerate() {
        let value = value_of(byte).ok_or(CoreError::InvalidAliasIdEncoding)?;
        // The final character only carries the leftover low bits; a
        // canonical encoding zero-pads them, so its low bits must be zero.
        if i == expected - 1 {
            let leftover = expected * 5 - N * 8;
            if leftover > 0 && value & ((1u32 << leftover) - 1) != 0 {
                return Err(CoreError::InvalidAliasIdEncoding);
            }
        }
        buffer = (buffer << 5) | u64::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            if pos >= N {
                return Err(CoreError::InvalidAliasIdEncoding);
            }
            out[pos] = ((buffer >> bits) & 0xff) as u8;
            pos += 1;
        }
    }
    if pos != N {
        return Err(CoreError::InvalidAliasIdEncoding);
    }
    Ok(out)
}

/// Decodes a 26-character alias id.
pub fn decode_alias_id(text: &str) -> Result<[u8; 16]> {
    decode::<16>(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_encodings() {
        assert_eq!(encode_alias_id(&[0u8; 16]), "aaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(encode_alias_id(&[0xffu8; 16]), "77777777777777777777777774");
        let id: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(encode_alias_id(&id), "aaisem2ekvthpcezvk54zxpo74");
        assert_eq!(decode_alias_id("aaisem2ekvthpcezvk54zxpo74").unwrap(), id);
    }

    #[test]
    fn rejects_non_canonical() {
        // Uppercase, padding, wrong length, non-canonical final character.
        for bad in [
            "AAISEM2EKVTHPCEZVK54ZXPO74",
            "aaisem2ekvthpcezvk54zxpo74=",
            "aaisem2ekvthpcezvk54zxpo7",
            "aaisem2ekvthpcezvk54zxpo75",
            "",
        ] {
            assert!(decode_alias_id(bad).is_err(), "accepted {bad:?}");
        }
    }
}
