//! HTTP sync client for a `selod` relay (RFC-0004): RFC 9421-signed
//! requests for registration, grants, blobs, message submission and
//! inbox/events polling.
//!
//! The client never uses environment proxies (a relay URL is a private
//! endpoint by design; `reqwest` proxy-from-env is disabled) and times
//! out ordinary requests after 10 seconds.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};

use selo_core::base32::{decode, encode as base32_encode};
use selo_core::{
    AliasPolicy, Envelope, Grant, Revocation, SignatureBaseInput, Value as DcborValue,
    decode_strict, encode as dcbor_encode, signature_base,
};

use crate::{ClientError, Identity, Result};

/// One page of inbox envelopes.
pub struct InboxPage {
    /// Decoded envelopes in server sequence order.
    pub envelopes: Vec<Envelope>,
    /// Cursor for the next fetch (`since`).
    pub next_since: u64,
}

/// One events notification (long-poll result entry).
#[derive(Clone, Debug)]
pub struct RelayEvent {
    /// Server sequence number.
    pub seq: u64,
    /// Assigned space at submission.
    pub space: String,
    /// Envelope kind (`message` / `contact_request`).
    pub kind: String,
}

/// HTTP client for one relay base URL (e.g. `http://127.0.0.1:8080`).
#[derive(Clone)]
pub struct RelayClient {
    base_url: String,
    domain: String,
    http: reqwest::Client,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Formats an IMF-fixdate (`Tue, 29 Dec 2026 00:00:00 GMT`).
fn http_date(unix_secs: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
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
    let weekday = WEEKDAYS[((days + 4) % 7) as usize];
    format!(
        "{weekday}, {day:02} {} {year:04} {:02}:{:02}:{:02} GMT",
        MONTHS[(month - 1) as usize],
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Normalizes a relay base URL typed by a user: loopback hosts always use
/// plain `http://` (local `selod` has no TLS), a missing scheme defaults
/// to `https://` for public hosts and `http://` for loopback.
fn normalize_base_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let (given_scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        ("", trimmed)
    };
    let hostport = rest.split('/').next().unwrap_or(rest);
    let hostport = hostport.rsplit('@').next().unwrap_or(hostport);
    let bare_host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(stripped)
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    let loopback = bare_host == "localhost" || bare_host == "::1" || bare_host.starts_with("127.");
    let scheme = if loopback {
        "http"
    } else if given_scheme.is_empty() {
        "https"
    } else {
        given_scheme
    };
    format!("{scheme}://{rest}")
}

impl RelayClient {
    /// Creates a client for `base_url` (no trailing slash needed; scheme
    /// optional — see `normalize_base_url`).
    pub fn new(base_url: impl Into<String>) -> Result<Self> {
        let base_url = normalize_base_url(&base_url.into());
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| ClientError::Http {
                status: 0,
                code: format!("client build failed: {e}"),
            })?;
        // Domain for @target-uri reconstruction: host part of the base URL.
        let domain = base_url
            .strip_prefix("https://")
            .or_else(|| base_url.strip_prefix("http://"))
            .unwrap_or(&base_url)
            .split('/')
            .next()
            .unwrap_or("relay.example")
            .to_owned();
        Ok(Self {
            base_url,
            domain,
            http,
        })
    }

    fn signed_headers(
        &self,
        method: &str,
        path_with_query: &str,
        body: &[u8],
        signing_key: &SigningKey,
    ) -> Vec<(String, String)> {
        let (path, query) = match path_with_query.split_once('?') {
            Some((p, q)) => (p, Some(format!("?{q}"))),
            None => (path_with_query, None),
        };
        let target_uri = format!("{}://{}{}", self.scheme(), self.domain, path);
        let date = http_date(now_unix());
        let created = now_unix();
        let nonce = format!("{}-{}", created, rand_nonce());
        let keyid = base32_encode(&signing_key.verifying_key().to_bytes());
        let content_digest = if body.is_empty() {
            None
        } else {
            Some(format!("sha-256=:{}:", b64(&Sha256::digest(body))))
        };
        let base = signature_base(&SignatureBaseInput {
            method,
            target_uri: &target_uri,
            query: query.as_deref(),
            date: &date,
            content_digest: content_digest.as_deref(),
            created,
            expires: created + 300,
            nonce: &nonce,
            keyid: &keyid,
        });
        let params = base.rsplit_once(": ").unwrap().1.to_owned();
        let signature = signing_key.sign(base.as_bytes()).to_bytes();
        let mut headers = vec![
            ("host".to_owned(), self.domain.clone()),
            ("signature-input".to_owned(), format!("sig1={params}")),
            (
                "signature".to_owned(),
                format!("sig1=:{}:", b64(&signature)),
            ),
            ("date".to_owned(), date),
        ];
        if let Some(digest) = content_digest {
            headers.push(("content-digest".to_owned(), digest));
        }
        headers
    }

    fn scheme(&self) -> &str {
        if self.base_url.starts_with("https://") {
            "https"
        } else {
            "http"
        }
    }

    async fn send_signed(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &[u8],
        signing_key: &SigningKey,
    ) -> Result<(u16, Vec<u8>)> {
        let mut request = self
            .http
            .request(method.clone(), format!("{}{}", self.base_url, path));
        for (name, value) in self.signed_headers(method.as_str(), path, body, signing_key) {
            request = request.header(name, value);
        }
        if !body.is_empty() {
            request = request.header("content-type", "application/cbor");
        }
        let response = request
            .body(body.to_vec())
            .send()
            .await
            .map_err(|e| ClientError::Http {
                status: 0,
                code: if e.is_connect() {
                    format!(
                        "could not connect to the relay at {} — is selod running there? ({e})",
                        self.base_url
                    )
                } else {
                    format!("request failed: {e}")
                },
            })?;
        let status = response.status().as_u16();
        let bytes = response
            .bytes()
            .await
            .map_err(|e| ClientError::Http {
                status: 0,
                code: format!("response read failed: {e}"),
            })?
            .to_vec();
        Ok((status, bytes))
    }

    fn http_error(status: u16, body: &[u8]) -> ClientError {
        let code = serde_json::from_slice::<JsonValue>(body)
            .ok()
            .and_then(|v| v["code"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "http_error".to_owned());
        ClientError::Http {
            status,
            code: format!("{code} (HTTP {status})"),
        }
    }

    /// `GET /.well-known/selo` sanity check.
    pub async fn health(&self) -> Result<JsonValue> {
        let response = self
            .http
            .get(format!("{}/healthz", self.base_url))
            .send()
            .await
            .map_err(|e| ClientError::Http {
                status: 0,
                code: format!("health request failed: {e}"),
            })?;
        let bytes = response.bytes().await.map_err(|e| ClientError::Http {
            status: 0,
            code: format!("health read failed: {e}"),
        })?;
        serde_json::from_slice(&bytes).map_err(|_| ClientError::InvalidResponse)
    }

    /// Fetches the current signed policy for an alias (public).
    pub async fn fetch_policy(&self, alias_id: &[u8; 16]) -> Result<AliasPolicy> {
        let path = format!("/v1/aliases/{}/policy", base32_encode(alias_id));
        let response = self
            .http
            .get(format!("{}{}", self.base_url, path))
            .send()
            .await
            .map_err(|e| ClientError::Http {
                status: 0,
                code: format!("policy request failed: {e}"),
            })?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(|e| ClientError::Http {
            status: 0,
            code: format!("policy read failed: {e}"),
        })?;
        if status != 200 {
            return Err(Self::http_error(status, &bytes));
        }
        Ok(AliasPolicy::from_bytes(&bytes)?)
    }

    /// Registers an alias (signed by its alias key); succeeds silently if
    /// the same policy is already registered.
    pub async fn register_alias(&self, identity: &Identity, policy: &AliasPolicy) -> Result<()> {
        if self.fetch_policy(&policy.alias_id).await.is_ok() {
            return Ok(());
        }
        let derived = identity.derive_alias(&policy.alias_id)?;
        let key = selo_core::alias_signing_key(&derived);
        let (status, body) = self
            .send_signed(
                reqwest::Method::POST,
                "/v1/aliases",
                &policy.to_bytes()?,
                &key,
            )
            .await?;
        if status == 201 || status == 409 {
            Ok(())
        } else {
            Err(Self::http_error(status, &body))
        }
    }

    /// Deletes an alias on the relay (signed by its alias key). Succeeds
    /// silently if the alias is not registered there.
    pub async fn delete_alias(&self, identity: &Identity, alias_id: &[u8; 16]) -> Result<()> {
        let derived = identity.derive_alias(alias_id)?;
        let key = selo_core::alias_signing_key(&derived);
        let path = format!("/v1/aliases/{}", base32_encode(alias_id));
        let (status, body) = self
            .send_signed(reqwest::Method::DELETE, &path, &[], &key)
            .await?;
        if status == 204 || status == 404 {
            Ok(())
        } else {
            Err(Self::http_error(status, &body))
        }
    }

    /// Publishes a new policy (signed by the alias key).
    pub async fn publish_policy(&self, identity: &Identity, policy: &AliasPolicy) -> Result<()> {
        let derived = identity.derive_alias(&policy.alias_id)?;
        let key = selo_core::alias_signing_key(&derived);
        let path = format!("/v1/aliases/{}/policy", base32_encode(&policy.alias_id));
        let (status, body) = self
            .send_signed(reqwest::Method::POST, &path, &policy.to_bytes()?, &key)
            .await?;
        if status == 200 {
            Ok(())
        } else {
            Err(Self::http_error(status, &body))
        }
    }

    /// Registers a grant with the authoritative relay (signed by alias key).
    pub async fn register_grant(
        &self,
        identity: &Identity,
        alias_id: &[u8; 16],
        grant: &Grant,
    ) -> Result<()> {
        let derived = identity.derive_alias(alias_id)?;
        let key = selo_core::alias_signing_key(&derived);
        let path = format!("/v1/aliases/{}/grants", base32_encode(alias_id));
        let (status, body) = self
            .send_signed(reqwest::Method::POST, &path, &grant.to_bytes()?, &key)
            .await?;
        if status == 201 || status == 200 {
            Ok(())
        } else {
            Err(Self::http_error(status, &body))
        }
    }

    /// Registers a revocation (signed by the alias key).
    pub async fn revoke_grant(
        &self,
        identity: &Identity,
        alias_id: &[u8; 16],
        revocation: &Revocation,
    ) -> Result<()> {
        let derived = identity.derive_alias(alias_id)?;
        let key = selo_core::alias_signing_key(&derived);
        let path = format!("/v1/aliases/{}/revocations", base32_encode(alias_id));
        let (status, body) = self
            .send_signed(reqwest::Method::POST, &path, &revocation.to_bytes()?, &key)
            .await?;
        if status == 201 || status == 200 {
            Ok(())
        } else {
            Err(Self::http_error(status, &body))
        }
    }

    /// Uploads an encrypted blob (signed by `signing_key`, typically the
    /// sender's device key).
    pub async fn upload_blob(
        &self,
        signing_key: &SigningKey,
        blob_id: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<()> {
        let path = format!("/v1/blobs/{}", base32_encode(blob_id));
        let (status, body) = self
            .send_signed(reqwest::Method::POST, &path, ciphertext, signing_key)
            .await?;
        if status == 201 || status == 200 {
            Ok(())
        } else {
            Err(Self::http_error(status, &body))
        }
    }

    /// Downloads an encrypted blob (signed by the owner alias/device key
    /// or the original uploader key).
    pub async fn download_blob(
        &self,
        signing_key: &SigningKey,
        blob_id: &[u8; 32],
    ) -> Result<Vec<u8>> {
        let path = format!("/v1/blobs/{}", base32_encode(blob_id));
        let (status, body) = self
            .send_signed(reqwest::Method::GET, &path, b"", signing_key)
            .await?;
        if status == 200 {
            Ok(body)
        } else {
            Err(Self::http_error(status, &body))
        }
    }

    /// Requests a PoW challenge for a contact request (public).
    pub async fn request_challenge(&self, alias_id: &[u8; 16]) -> Result<([u8; 32], u32, u64)> {
        let path = format!(
            "/v1/aliases/{}/admission/challenge",
            base32_encode(alias_id)
        );
        let response = self
            .http
            .post(format!("{}{}", self.base_url, path))
            .send()
            .await
            .map_err(|e| ClientError::Http {
                status: 0,
                code: format!("challenge request failed: {e}"),
            })?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(|e| ClientError::Http {
            status: 0,
            code: format!("challenge read failed: {e}"),
        })?;
        if status != 200 {
            return Err(Self::http_error(status, &bytes));
        }
        let value: JsonValue =
            serde_json::from_slice(&bytes).map_err(|_| ClientError::InvalidResponse)?;
        let challenge_id: [u8; 32] = decode(
            value["challenge_id"]
                .as_str()
                .ok_or(ClientError::InvalidResponse)?,
        )
        .map_err(|_| ClientError::InvalidResponse)?;
        Ok((
            challenge_id,
            value["difficulty"].as_u64().unwrap_or(0) as u32,
            value["expires_at"].as_u64().unwrap_or(0),
        ))
    }

    /// Submits a sealed envelope under a grant, signed by the grantee key.
    /// Returns the relay-assigned space.
    pub async fn submit_message(
        &self,
        signing_key: &SigningKey,
        envelope: &Envelope,
    ) -> Result<String> {
        let wrapper = DcborValue::Map(vec![(
            DcborValue::Text("envelope".into()),
            DcborValue::Bytes(envelope.to_bytes()?),
        )]);
        let body = dcbor_encode(&wrapper)?;
        let (status, bytes) = self
            .send_signed(reqwest::Method::POST, "/v1/messages", &body, signing_key)
            .await?;
        if status == 202 {
            let value: JsonValue =
                serde_json::from_slice(&bytes).map_err(|_| ClientError::InvalidResponse)?;
            Ok(value["space"].as_str().unwrap_or("Quarantine").to_owned())
        } else {
            Err(Self::http_error(status, &bytes))
        }
    }

    /// Submits a PoW contact request (no identity signature).
    pub async fn submit_contact_request(
        &self,
        envelope: &Envelope,
        pow_solution: u64,
    ) -> Result<String> {
        let wrapper = DcborValue::Map(vec![
            (
                DcborValue::Text("envelope".into()),
                DcborValue::Bytes(envelope.to_bytes()?),
            ),
            (
                DcborValue::Text("pow_solution".into()),
                DcborValue::Unsigned(pow_solution),
            ),
        ]);
        let body = dcbor_encode(&wrapper)?;
        let response = self
            .http
            .post(format!("{}/v1/messages", self.base_url))
            .header("content-type", "application/cbor")
            .body(body)
            .send()
            .await
            .map_err(|e| ClientError::Http {
                status: 0,
                code: format!("submit request failed: {e}"),
            })?;
        let status = response.status().as_u16();
        let bytes = response.bytes().await.map_err(|e| ClientError::Http {
            status: 0,
            code: format!("submit read failed: {e}"),
        })?;
        if status == 202 {
            let value: JsonValue =
                serde_json::from_slice(&bytes).map_err(|_| ClientError::InvalidResponse)?;
            Ok(value["space"].as_str().unwrap_or("Quarantine").to_owned())
        } else {
            Err(Self::http_error(status, &bytes))
        }
    }

    /// Fetches one inbox page (signed by the owner alias or a device key).
    pub async fn fetch_inbox(
        &self,
        signing_key: &SigningKey,
        alias_id: &[u8; 16],
        since: u64,
        limit: u64,
    ) -> Result<InboxPage> {
        let path = format!(
            "/v1/aliases/{}/inbox?since={since}&limit={limit}",
            base32_encode(alias_id)
        );
        let (status, body) = self
            .send_signed(reqwest::Method::GET, &path, b"", signing_key)
            .await?;
        if status != 200 {
            return Err(Self::http_error(status, &body));
        }
        let decoded = decode_strict(&body)?;
        let DcborValue::Map(entries) = decoded else {
            return Err(ClientError::InvalidResponse);
        };
        let get = |key: &str| -> Result<DcborValue> {
            entries
                .iter()
                .find(|(k, _)| matches!(k, DcborValue::Text(k) if k == key))
                .map(|(_, v)| v.clone())
                .ok_or(ClientError::InvalidResponse)
        };
        let next_since = match get("next_since")? {
            DcborValue::Unsigned(n) => n,
            _ => return Err(ClientError::InvalidResponse),
        };
        let DcborValue::Array(items) = get("messages")? else {
            return Err(ClientError::InvalidResponse);
        };
        let mut envelopes = Vec::with_capacity(items.len());
        for item in &items {
            let DcborValue::Map(entry) = item else {
                return Err(ClientError::InvalidResponse);
            };
            let env_value = entry
                .iter()
                .find(|(k, _)| matches!(k, DcborValue::Text(k) if k == "envelope"))
                .map(|(_, v)| v.clone())
                .ok_or(ClientError::InvalidResponse)?;
            let DcborValue::Bytes(env_bytes) = env_value else {
                return Err(ClientError::InvalidResponse);
            };
            envelopes.push(Envelope::from_bytes(&env_bytes)?);
        }
        Ok(InboxPage {
            envelopes,
            next_since,
        })
    }

    /// Long-polls events (signed by the owner alias or a device key).
    pub async fn poll_events(
        &self,
        signing_key: &SigningKey,
        alias_id: &[u8; 16],
        since: u64,
        timeout_secs: u64,
    ) -> Result<(Vec<RelayEvent>, u64)> {
        let path = format!(
            "/v1/aliases/{}/events?since={since}&timeout={timeout_secs}",
            base32_encode(alias_id)
        );
        let (status, body) = self
            .send_signed(reqwest::Method::GET, &path, b"", signing_key)
            .await?;
        if status != 200 {
            return Err(Self::http_error(status, &body));
        }
        let value: JsonValue =
            serde_json::from_slice(&body).map_err(|_| ClientError::InvalidResponse)?;
        let mut events = Vec::new();
        if let Some(items) = value["events"].as_array() {
            for item in items {
                events.push(RelayEvent {
                    seq: item["seq"].as_u64().unwrap_or(0),
                    space: item["space"].as_str().unwrap_or("").to_owned(),
                    kind: item["kind"].as_str().unwrap_or("").to_owned(),
                });
            }
        }
        Ok((events, value["next_since"].as_u64().unwrap_or(since)))
    }
}

fn rand_nonce() -> String {
    use rand::RngCore as _;
    let mut buf = [0u8; 12];
    rand::rng().fill_bytes(&mut buf);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
}

#[cfg(test)]
mod tests {
    use super::normalize_base_url;

    #[test]
    fn loopback_urls_are_http_and_scheme_is_optional() {
        assert_eq!(
            normalize_base_url("127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_base_url("https://127.0.0.1:8080/"),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            normalize_base_url("localhost:8080"),
            "http://localhost:8080"
        );
        assert_eq!(
            normalize_base_url("http://10.0.0.2:8080"),
            "http://10.0.0.2:8080"
        );
        assert_eq!(normalize_base_url("relay.example"), "https://relay.example");
        assert_eq!(
            normalize_base_url("https://relay.example/"),
            "https://relay.example"
        );
    }
}
