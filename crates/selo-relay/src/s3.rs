//! Minimal S3 client (SigV4 + HTTP/1.1) for blob storage.
//!
//! Deliberately small: bucket ensure, PUT, GET and DELETE of opaque
//! ciphertext objects against path-style endpoints such as the compose
//! service (`http://s3:9000`) or a local RustFS/MinIO on `localhost`.
//! HTTPS endpoints are rejected (terminate TLS in front of the relay or
//! use the internal compose network); this keeps the dependency surface
//! at `tokio` + `sha2` instead of the full AWS SDK.

use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

type S3Result<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// A minimal path-style S3 client.
#[derive(Clone, Debug)]
pub struct S3Client {
    endpoint: String,
    host: String,
    access_key: String,
    secret_key: String,
    region: String,
    bucket: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    // HMAC-SHA256 over a 64-byte block (RFC 2104), via sha2.
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = block_key[i] ^ 0x36;
        opad[i] = block_key[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

/// `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` for a Unix timestamp (civil conversion).
fn amz_dates(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    let date8 = format!("{year:04}{month:02}{day:02}");
    let amz = format!(
        "{date8}T{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    );
    (date8, amz)
}

impl S3Client {
    /// Creates a client for `endpoint` (e.g. `http://localhost:9000`).
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        region: impl Into<String>,
    ) -> Self {
        let endpoint = endpoint.into();
        let host = endpoint
            .strip_prefix("http://")
            .or_else(|| endpoint.strip_prefix("https://"))
            .unwrap_or(&endpoint)
            .split('/')
            .next()
            .unwrap_or("")
            .to_owned();
        Self {
            endpoint,
            host,
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            region: region.into(),
            bucket: bucket.into(),
        }
    }

    fn now_amz(&self) -> (String, String) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        amz_dates(secs)
    }

    fn authorization(
        &self,
        method: &str,
        path: &str,
        payload_hash: &str,
        date8: &str,
        amz_date: &str,
    ) -> String {
        let canonical = [
            method,
            path,
            "",
            &format!("host:{}", self.host),
            &format!("x-amz-content-sha256:{payload_hash}"),
            &format!("x-amz-date:{amz_date}"),
            "",
            "host;x-amz-content-sha256;x-amz-date",
            payload_hash,
        ]
        .join("\n");
        let scope = format!("{date8}/{}/s3/aws4_request", self.region);
        let string_to_sign = [
            "AWS4-HMAC-SHA256",
            amz_date,
            &scope,
            &sha256_hex(canonical.as_bytes()),
        ]
        .join("\n");
        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date8.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hmac_sha256(&k_signing, string_to_sign.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={signature}",
            self.access_key
        )
    }

    async fn request(&self, method: &str, path: &str, body: &[u8]) -> S3Result<(u16, Vec<u8>)> {
        if self.endpoint.starts_with("https://") {
            return Err("https S3 endpoints are not supported by the minimal client; use http on a trusted network or terminate TLS in front".into());
        }
        let (date8, amz_date) = self.now_amz();
        let payload_hash = sha256_hex(body);
        let auth = self.authorization(method, path, &payload_hash, &date8, &amz_date);
        let mut stream = TcpStream::connect(&self.host).await?;
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nx-amz-content-sha256: {payload_hash}\r\nx-amz-date: {amz_date}\r\nAuthorization: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.host,
            body.len()
        );
        stream.write_all(request.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await?;

        // Read headers first, then the body per Content-Length/chunked.
        let mut raw: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        let header_end = loop {
            if let Some(pos) = find_subsequence(&raw, b"\r\n\r\n") {
                break pos + 4;
            }
            if raw.len() > 65_536 {
                return Err("S3 response headers too large".into());
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err("S3 connection closed before headers".into());
            }
            raw.extend_from_slice(&chunk[..n]);
        };
        let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let status: u16 = header_text
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut body_bytes = raw[header_end..].to_vec();
        let lower = header_text.to_lowercase();
        if lower.contains("transfer-encoding: chunked") {
            return Ok((status, decode_chunked(&mut stream, body_bytes).await?));
        }
        if let Some(len) = header_text.lines().find_map(|l| {
            l.to_lowercase()
                .strip_prefix("content-length:")
                .and_then(|v| v.trim().parse::<usize>().ok())
        }) {
            while body_bytes.len() < len {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                body_bytes.extend_from_slice(&chunk[..n]);
            }
            body_bytes.truncate(len);
        } else {
            stream.read_to_end(&mut body_bytes).await?;
        }
        Ok((status, body_bytes))
    }

    /// Creates the bucket if a HEAD probe returns 404.
    pub async fn ensure_bucket(&self) -> S3Result<()> {
        let path = format!("/{}", self.bucket);
        let (status, _) = self.request("HEAD", &path, b"").await?;
        if status == 200 || status == 301 {
            return Ok(());
        }
        let (status, body) = self.request("PUT", &path, b"").await?;
        if status == 200 {
            Ok(())
        } else {
            Err(format!(
                "create bucket failed: HTTP {status} {}",
                String::from_utf8_lossy(&body)
            )
            .into())
        }
    }

    /// Stores `bytes` under `key` (path-style).
    pub async fn put_object(&self, key: &str, bytes: &[u8]) -> S3Result<()> {
        let path = format!("/{}/{}", self.bucket, key);
        let (status, body) = self.request("PUT", &path, bytes).await?;
        if status == 200 {
            Ok(())
        } else {
            Err(format!(
                "S3 PUT failed: HTTP {status} {}",
                String::from_utf8_lossy(&body)
            )
            .into())
        }
    }

    /// Fetches `key`; errors with NotFound kind when the object is absent.
    pub async fn get_object(&self, key: &str) -> S3Result<Vec<u8>> {
        let path = format!("/{}/{}", self.bucket, key);
        let (status, body) = self.request("GET", &path, b"").await?;
        if status == 200 {
            Ok(body)
        } else if status == 404 {
            Err(std::io::Error::new(std::io::ErrorKind::NotFound, "s3 object not found").into())
        } else {
            Err(format!("S3 GET failed: HTTP {status}").into())
        }
    }

    /// Deletes `key` (missing objects are success, per S3 semantics).
    pub async fn delete_object(&self, key: &str) -> S3Result<()> {
        let path = format!("/{}/{}", self.bucket, key);
        let (status, _) = self.request("DELETE", &path, b"").await?;
        if status == 200 || status == 204 || status == 404 {
            Ok(())
        } else {
            Err(format!("S3 DELETE failed: HTTP {status}").into())
        }
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn decode_chunked(stream: &mut TcpStream, mut buffered: Vec<u8>) -> S3Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let Some(line_end) = find_subsequence(&buffered, b"\r\n") else {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buffered.extend_from_slice(&chunk[..n]);
            continue;
        };
        let size_line = String::from_utf8_lossy(&buffered[..line_end]).into_owned();
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        buffered.drain(..line_end + 2);
        if size == 0 {
            break;
        }
        while buffered.len() < size + 2 {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            buffered.extend_from_slice(&chunk[..n]);
        }
        let take = size.min(buffered.len());
        out.extend_from_slice(&buffered[..take]);
        buffered.drain(..(size + 2).min(buffered.len()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sigv4_matches_reference_value() {
        let client = S3Client::new(
            "http://localhost:9000",
            "selo-blobs",
            "minioadmin",
            "minioadmin",
            "us-east-1",
        );
        let empty_hash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let auth = client.authorization(
            "PUT",
            "/selo-blobs",
            empty_hash,
            "20261229",
            "20261229T000000Z",
        );
        assert!(
            auth.contains(
                "Signature=6dba863eadec207249fc8ca8bd7d813e701548ebb477597d897b0f129581be1b"
            ),
            "unexpected authorization: {auth}"
        );
        assert_eq!(amz_dates(0), ("19700101".into(), "19700101T000000Z".into()));
    }
}
