//! Typed errors for `selo-core` with stable codes.
//!
//! Codes are part of the internal contract (relay mapping lives in
//! RFC-0004); messages never contain secret material or parsed content.

/// Errors returned by core operations.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// Alias id text form is not canonical lowercase base32 (RFC-0001).
    #[error("invalid alias id encoding")]
    InvalidAliasIdEncoding,
    /// Input ended before a complete CBOR item was read.
    #[error("truncated CBOR input")]
    DcborTruncated,
    /// Extra bytes after the first complete CBOR item.
    #[error("trailing bytes after CBOR item")]
    DcborTrailingBytes,
    /// Non-shortest form, indefinite length, or other CDE violation.
    #[error("non-canonical CBOR encoding")]
    DcborNonCanonical,
    /// Reserved additional information (28/29/30).
    #[error("reserved CBOR additional information")]
    DcborReserved,
    /// CBOR type outside the SELO v1 profile (floats, tags, simple values).
    #[error("CBOR type outside the SELO v1 profile")]
    DcborUnsupportedType,
    /// Map keys not in strictly increasing encoded order.
    #[error("CBOR map keys out of order")]
    DcborUnsortedKeys,
    /// Duplicate map key.
    #[error("duplicate CBOR map key")]
    DcborDuplicateKey,
    /// Text string is not valid UTF-8.
    #[error("invalid UTF-8 in CBOR text string")]
    DcborInvalidUtf8,
    /// Text string is not in Unicode Normalization Form C.
    #[error("CBOR text string is not NFC")]
    DcborNonNfcText,
    /// Integer outside `[-2^63, 2^64 - 1]` (RFC-0002 §1.2).
    #[error("CBOR integer out of range")]
    DcborIntegerOutOfRange,
    /// Nesting deeper than the decoder limit.
    #[error("CBOR nesting too deep")]
    DcborDepthLimit,
    /// Recomputed `grant_id` does not match the stored one.
    #[error("grant_id mismatch")]
    GrantIdMismatch,
    /// Ed25519 signature verification failed.
    #[error("invalid signature")]
    InvalidSignature,
    /// A fixed-size key or identifier had the wrong length.
    #[error("invalid key or identifier length")]
    InvalidKeyLength,
    /// A `DeviceCert` does not belong to the presented root identity.
    #[error("identity mismatch")]
    IdentityMismatch,
    /// Envelope structure or payload schema violation.
    #[error("invalid envelope")]
    InvalidEnvelope,
    /// HPKE seal/open failed.
    #[error("HPKE operation failed")]
    HpkeFailed,
    /// AEAD decryption or authentication failed.
    #[error("decryption failed")]
    DecryptionFailed,
    /// AEAD encryption failed.
    #[error("encryption failed")]
    EncryptionFailed,
    /// Decrypted blob does not hash to its `blob_id`.
    #[error("blob hash mismatch")]
    BlobHashMismatch,
    /// Mnemonic phrase invalid (word count, words or checksum).
    #[error("invalid mnemonic phrase")]
    InvalidMnemonic,
    /// `_selo.<domain>` TXT record does not match the v1 grammar.
    #[error("invalid domain attestation record")]
    InvalidAttestation,
    /// Encrypted backup bytes are malformed.
    #[error("invalid backup format")]
    InvalidBackup,
    /// Backup KDF parameters are missing, malformed or above safety caps.
    #[error("invalid backup parameters")]
    InvalidBackupParameters,
}

impl CoreError {
    /// Stable machine-readable code for this error.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidAliasIdEncoding => "invalid_alias_id_encoding",
            Self::DcborTruncated => "dcbor_truncated",
            Self::DcborTrailingBytes => "dcbor_trailing_bytes",
            Self::DcborNonCanonical => "dcbor_non_canonical",
            Self::DcborReserved => "dcbor_reserved",
            Self::DcborUnsupportedType => "dcbor_unsupported_type",
            Self::DcborUnsortedKeys => "dcbor_unsorted_keys",
            Self::DcborDuplicateKey => "dcbor_duplicate_key",
            Self::DcborInvalidUtf8 => "dcbor_invalid_utf8",
            Self::DcborNonNfcText => "dcbor_non_nfc_text",
            Self::DcborIntegerOutOfRange => "dcbor_integer_out_of_range",
            Self::DcborDepthLimit => "dcbor_depth_limit",
            Self::GrantIdMismatch => "grant_id_mismatch",
            Self::InvalidSignature => "invalid_signature",
            Self::InvalidKeyLength => "invalid_key_length",
            Self::IdentityMismatch => "identity_mismatch",
            Self::InvalidEnvelope => "invalid_envelope",
            Self::HpkeFailed => "hpke_failed",
            Self::DecryptionFailed => "decryption_failed",
            Self::EncryptionFailed => "encryption_failed",
            Self::BlobHashMismatch => "blob_hash_mismatch",
            Self::InvalidMnemonic => "invalid_mnemonic",
            Self::InvalidAttestation => "invalid_attestation",
            Self::InvalidBackup => "invalid_backup",
            Self::InvalidBackupParameters => "invalid_backup_parameters",
        }
    }
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, CoreError>;
