//! Domain attestation records (RFC-0002 §4.1): parsing the
//! `_selo.<domain>` TXT value `v=selo; key=<base32>; relay=<https-url>`.
//!
//! Parsing is strict (exact field order and separators); fetching is the
//! caller's job (DNS resolution lives outside `selo-core`).

use crate::base32::decode;
use crate::error::{CoreError, Result};

/// A parsed `_selo.<domain>` attestation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainAttestation {
    /// Attested Ed25519 public key.
    pub pubkey: [u8; 32],
    /// Relay URL the key is attested for.
    pub relay: String,
}

fn valid_relay_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty() || !url.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return false;
    }
    let host = rest.split('/').next().unwrap_or("");
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
}

/// Parses one TXT record value under the v1 grammar. No extra fields,
/// exact `; ` separators, exact field order.
pub fn parse_attestation(record: &str) -> Result<DomainAttestation> {
    let mut parts = record.split("; ");
    let (first, second, third) = (
        parts.next().ok_or(CoreError::InvalidAttestation)?,
        parts.next().ok_or(CoreError::InvalidAttestation)?,
        parts.next().ok_or(CoreError::InvalidAttestation)?,
    );
    if parts.next().is_some() || first != "v=selo" {
        return Err(CoreError::InvalidAttestation);
    }
    let key_text = second
        .strip_prefix("key=")
        .ok_or(CoreError::InvalidAttestation)?;
    let pubkey = decode::<32>(key_text).map_err(|_| CoreError::InvalidAttestation)?;
    let relay = third
        .strip_prefix("relay=")
        .ok_or(CoreError::InvalidAttestation)?;
    if !valid_relay_url(relay) {
        return Err(CoreError::InvalidAttestation);
    }
    Ok(DomainAttestation {
        pubkey,
        relay: relay.to_owned(),
    })
}

/// Whether any record attests exactly `(pubkey, relay)`. Invalid records
/// are ignored (other publishers' records may coexist); rotation publishes
/// two valid records.
pub fn is_attested(records: &[&str], pubkey: &[u8; 32], relay: &str) -> bool {
    records
        .iter()
        .filter_map(|r| parse_attestation(r).ok())
        .any(|a| a.pubkey == *pubkey && a.relay == relay)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base32::encode;

    #[test]
    fn parses_valid_and_rejects_shape() {
        let key = [7u8; 32];
        let record = format!("v=selo; key={}; relay=https://relay.example", encode(&key));
        let parsed = parse_attestation(&record).unwrap();
        assert_eq!(parsed.pubkey, key);
        assert!(is_attested(&[&record], &key, "https://relay.example"));
        assert!(!is_attested(&[&record], &key, "https://other.example"));
        assert!(parse_attestation("v=selo;key=x;relay=https://r.example").is_err());
        assert!(parse_attestation("v=selo; key=x; relay=http://r.example").is_err());
    }
}
