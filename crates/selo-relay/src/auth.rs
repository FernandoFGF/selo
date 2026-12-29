//! RFC 9421 request authentication for the SELO v1 profile (RFC-0004 §3).
//!
//! Verifies Ed25519 signatures over exactly the covered components the
//! profile mandates, freshness (`created`/`expires` ±300 s), single-use
//! nonces (recorded in relay state), and the SHA-256 `Content-Digest`.
//! Role authorization (who may call what) is the handlers' job.

use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use sha2::{Digest, Sha256};

use selo_core::base32::decode;
use selo_core::{SignatureBaseInput, signature_base, verify_signature_base};

use crate::AppState;

/// A successfully authenticated requester.
#[derive(Clone, Debug)]
pub struct AuthInfo {
    /// Ed25519 public key that signed the request (from `keyid`).
    pub pubkey: [u8; 32],
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        axum::Json(serde_json::json!({
            "code": "authentication_failed",
            "message": "authentication_failed",
        })),
    )
        .into_response()
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

struct ParsedSignature {
    covered: Vec<String>,
    created: u64,
    expires: u64,
    nonce: String,
    keyid: String,
    signature: Vec<u8>,
}

fn strip_quotes(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

fn parse_signature_headers(headers: &HeaderMap) -> Option<ParsedSignature> {
    let input = header_str(headers, "signature-input")?;
    let sig_header = header_str(headers, "signature")?;
    let (label, rest) = input.split_once('=')?;
    let label = label.trim();
    if label.is_empty() {
        return None;
    }
    let rest = rest.trim();
    let close = rest.find(')')?;
    let covered_raw = rest.get(1..close)?;
    let covered: Vec<String> = covered_raw
        .split_whitespace()
        .map(|t| strip_quotes(t).to_owned())
        .collect();
    let mut created = None;
    let mut expires = None;
    let mut nonce = None;
    let mut keyid = None;
    for pair in rest[close + 1..].split(';') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=')?;
        match k.trim() {
            "created" => created = v.trim().parse().ok(),
            "expires" => expires = v.trim().parse().ok(),
            "nonce" => nonce = Some(strip_quotes(v.trim()).to_owned()),
            "keyid" => keyid = Some(strip_quotes(v.trim()).to_owned()),
            _ => {}
        }
    }
    // Find our label's `:base64:` value in the Signature dictionary.
    let mut signature = None;
    for member in sig_header.split(',') {
        let member = member.trim();
        if let Some((name, value)) = member.split_once('=')
            && name.trim() == label
        {
            let value = value.trim().strip_prefix(':')?.strip_suffix(':')?;
            signature = base64::engine::general_purpose::STANDARD.decode(value).ok();
        }
    }
    Some(ParsedSignature {
        covered,
        created: created?,
        expires: expires?,
        nonce: nonce?,
        keyid: keyid?,
        signature: signature?,
    })
}

/// Current Unix time in seconds.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Verifies an RFC 9421 request per RFC-0004 §3 and records its nonce.
/// `body` is the exact request body (for `Content-Digest`).
pub fn verify_request(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    uri: &Uri,
    body: &[u8],
) -> Result<AuthInfo, Response> {
    let parsed = parse_signature_headers(headers).ok_or_else(unauthorized)?;
    let date = header_str(headers, "date").ok_or_else(unauthorized)?;
    let content_digest = header_str(headers, "content-digest");

    // Expected covered components for this request shape.
    let mut expected: Vec<String> = vec!["@method".into(), "@target-uri".into()];
    if uri.query().is_some() {
        expected.push("@query".into());
    }
    expected.push("date".into());
    if !body.is_empty() {
        expected.push("content-digest".into());
        let digest = content_digest.clone().ok_or_else(unauthorized)?;
        let computed = format!(
            "sha-256=:{}:",
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body))
        );
        if digest != computed {
            return Err(unauthorized());
        }
    }
    if parsed.covered != expected {
        return Err(unauthorized());
    }

    let pubkey: [u8; 32] = decode(&parsed.keyid).map_err(|_| unauthorized())?;

    let now = now_unix();
    let skew = (parsed.created as i128 - now as i128).abs();
    if skew > 300
        || parsed.expires <= now
        || parsed.expires < parsed.created
        || parsed.expires - parsed.created > 300
    {
        return Err(unauthorized());
    }
    if !state.try_record_nonce(&parsed.keyid, &parsed.nonce, parsed.expires, now) {
        return Err(unauthorized());
    }

    // @target-uri scheme: forwarded proto (TLS terminator) wins, then the
    // request URI's own scheme, then the relay's configured public scheme.
    let forwarded_proto = header_str(headers, "x-forwarded-proto")
        .and_then(|v| v.split(',').next().map(|s| s.trim().to_owned()))
        .filter(|s| !s.is_empty());
    let scheme_owned: String = forwarded_proto
        .or_else(|| uri.scheme_str().map(str::to_owned))
        .unwrap_or_else(|| state.scheme.clone());
    let scheme = scheme_owned.as_str();
    let host = header_str(headers, "host")
        .or_else(|| uri.host().map(str::to_owned))
        .unwrap_or_else(|| state.domain.clone());
    let target_uri = format!("{scheme}://{host}{}", uri.path());
    let query_owned = uri.query().map(|q| format!("?{q}"));
    let base = signature_base(&SignatureBaseInput {
        method,
        target_uri: &target_uri,
        query: query_owned.as_deref(),
        date: &date,
        content_digest: content_digest.as_deref(),
        created: parsed.created,
        expires: parsed.expires,
        nonce: &parsed.nonce,
        keyid: &parsed.keyid,
    });
    let signature: [u8; 64] = parsed.signature.try_into().map_err(|_| unauthorized())?;
    verify_signature_base(&base, &pubkey, &signature).map_err(|_| unauthorized())?;

    Ok(AuthInfo { pubkey })
}
