//! `selod` configuration: TOML file (`SELO_CONFIG`) with environment
//! overrides per field (`SELO_DOMAIN`, `SELO_BIND`, `SELO_DATABASE_URL`,
//! `SELO_S3_ENDPOINT`, `SELO_TTL_SECS`, `SELO_LOG`).

use serde::Deserialize;

/// S3 blob-storage configuration.
#[derive(Clone, Debug, Deserialize, Default)]
pub struct S3Config {
    /// S3 endpoint URL (path-style, e.g. `http://s3:9000`).
    pub endpoint: Option<String>,
    /// Bucket name.
    pub bucket: Option<String>,
    /// Access key.
    pub access_key: Option<String>,
    /// Secret key.
    pub secret_key: Option<String>,
    /// Region for SigV4.
    pub region: Option<String>,
}

/// Relay configuration file contents (all fields optional).
#[derive(Clone, Debug, Deserialize, Default)]
pub struct SelodConfig {
    /// Authoritative relay domain.
    pub domain: Option<String>,
    /// Bind address (`host:port`).
    pub bind: Option<String>,
    /// Postgres URL; absent means in-memory state.
    pub database_url: Option<String>,
    /// Message/blob retention TTL in seconds.
    pub ttl_secs: Option<u64>,
    /// Log filter (e.g. `info`, `selod=debug`).
    pub log: Option<String>,
    /// Blob object storage (absent endpoint = Postgres/in-memory blobs).
    pub s3: Option<S3Config>,
}

impl SelodConfig {
    /// Parses TOML text.
    pub fn from_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Loads from `SELO_CONFIG` if set, then applies environment overrides.
    pub fn load() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let mut config = match std::env::var("SELO_CONFIG") {
            Ok(path) => {
                let text = std::fs::read_to_string(&path)?;
                Self::from_toml(&text)?
            }
            Err(_) => Self::default(),
        };
        config.apply_env();
        Ok(config)
    }

    /// Environment variables win over file values, field by field.
    fn apply_env(&mut self) {
        if let Ok(v) = std::env::var("SELO_DOMAIN") {
            self.domain = Some(v);
        }
        if let Ok(v) = std::env::var("SELO_BIND") {
            self.bind = Some(v);
        }
        if let Ok(v) = std::env::var("SELO_DATABASE_URL") {
            self.database_url = Some(v);
        }
        if let Ok(v) = std::env::var("SELO_TTL_SECS")
            && let Ok(secs) = v.parse()
        {
            self.ttl_secs = Some(secs);
        }
        if let Ok(v) = std::env::var("SELO_LOG") {
            self.log = Some(v);
        }
        if let Ok(endpoint) = std::env::var("SELO_S3_ENDPOINT") {
            let s3 = self.s3.get_or_insert_with(S3Config::default);
            s3.endpoint = Some(endpoint);
        }
        if let Ok(bucket) = std::env::var("SELO_S3_BUCKET") {
            self.s3.get_or_insert_with(S3Config::default).bucket = Some(bucket);
        }
        if let Ok(key) = std::env::var("SELO_S3_ACCESS_KEY") {
            self.s3.get_or_insert_with(S3Config::default).access_key = Some(key);
        }
        if let Ok(secret) = std::env::var("SELO_S3_SECRET_KEY") {
            self.s3.get_or_insert_with(S3Config::default).secret_key = Some(secret);
        }
        if let Ok(region) = std::env::var("SELO_S3_REGION") {
            self.s3.get_or_insert_with(S3Config::default).region = Some(region);
        }
    }

    /// Relay domain with the historical default.
    pub fn domain_or_default(&self) -> String {
        self.domain
            .clone()
            .unwrap_or_else(|| "relay.example".to_owned())
    }

    /// Bind address with the historical default.
    pub fn bind_or_default(&self) -> String {
        self.bind
            .clone()
            .unwrap_or_else(|| "127.0.0.1:8080".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toml_config() {
        let config = SelodConfig::from_toml(
            r#"
            domain = "relay.example"
            bind = "0.0.0.0:8080"
            database_url = "postgres://selo:secret@postgres:5432/selo"
            ttl_secs = 86400
            [s3]
            endpoint = "http://s3:9000"
            bucket = "selo-blobs"
            access_key = "minioadmin"
            secret_key = "minioadmin"
            region = "us-east-1"
            "#,
        )
        .unwrap();
        assert_eq!(config.domain_or_default(), "relay.example");
        assert_eq!(config.bind_or_default(), "0.0.0.0:8080");
        assert_eq!(config.ttl_secs, Some(86_400));
        assert_eq!(
            config.s3.unwrap().endpoint.as_deref(),
            Some("http://s3:9000")
        );
    }
}
