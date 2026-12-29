//! Admission providers (RFC-0004 §5): the policy decision for one
//! envelope, extracted from the submission handler so the grant and
//! contact-request rules are unit-testable policy objects.
//!
//! Providers mutate the stored alias in place (quota counters, challenge
//! consumption) under the caller's write lock — the atomicity boundary
//! from RFC-0004 §4.3 — and report any write-through updates for the
//! handler to persist in the same step.

use axum::http::StatusCode;
use axum::response::Response;

use selo_core::{Envelope, Grantee, MessageKind, Provenance, pow_valid};

use crate::{StoredAlias, error, error_details, period_bounds, sha256};

/// Inputs one admission decision needs beyond the stored alias.
pub struct AdmissionContext<'a> {
    /// The parsed envelope being admitted.
    pub envelope: &'a Envelope,
    /// RFC 9421-verified sender key, when authenticated.
    pub auth_pub: Option<[u8; 32]>,
    /// PoW solution from the submission wrapper, if any.
    pub pow_solution: Option<u64>,
    /// Relay time at submission (Unix seconds).
    pub now: u64,
    /// `_selo.<grantee-domain>` TXT records resolved for this submission
    /// (empty for key grantees and contact requests).
    pub txt_records: &'a [String],
}

/// What a provider decided, plus the persistence follow-ups for the handler.
pub struct AdmissionOutcome {
    /// Space the envelope is filed into.
    pub space: String,
    /// `(grant_id, period_start, new_count)` to upsert in `usage`.
    pub usage_update: Option<([u8; 32], u64, u64)>,
    /// Challenge to mark used in persistence, if consumed.
    pub consumed_challenge: Option<[u8; 32]>,
}

/// Admission policy decision point (ARCHITECTURE §6.6).
pub trait AdmissionProvider {
    /// Stable provider identifier.
    fn id(&self) -> &'static str;
    /// Decides admission for one envelope against the stored alias.
    fn decide(
        &self,
        stored: &mut StoredAlias,
        ctx: &AdmissionContext<'_>,
    ) -> Result<AdmissionOutcome, Response>;
}

/// Built-in provider for grant-backed deliveries (`kind = "message"`).
pub struct GrantsProvider;

impl AdmissionProvider for GrantsProvider {
    fn id(&self) -> &'static str {
        "grants"
    }

    fn decide(
        &self,
        stored: &mut StoredAlias,
        ctx: &AdmissionContext<'_>,
    ) -> Result<AdmissionOutcome, Response> {
        let header = &ctx.envelope.clear_header;
        let envelope = ctx.envelope;
        let now = ctx.now;
        let grant_id = header
            .grant_id
            .ok_or_else(|| error(StatusCode::FORBIDDEN, "grant_invalid"))?;
        let grant = stored
            .grants
            .get(&grant_id)
            .cloned()
            .ok_or_else(|| error(StatusCode::FORBIDDEN, "grant_invalid"))?;
        if grant.verify().is_err()
            || grant.alias_id != header.alias_id
            || grant.issuer_pub != stored.policy.sign_pub
            || grant.domain != header.domain
            || grant.relay != stored.policy.relay_url
        {
            return Err(error(StatusCode::FORBIDDEN, "grant_invalid"));
        }
        if !stored.policy.accepted_categories.contains(&grant.category) {
            return Err(error(StatusCode::FORBIDDEN, "category_not_allowed"));
        }
        if now + 300 < grant.not_before || now > grant.not_after {
            return Err(error(StatusCode::FORBIDDEN, "grant_expired"));
        }
        if stored.revocations.contains(&grant_id) {
            return Err(error(StatusCode::FORBIDDEN, "grant_revoked"));
        }
        let grantee_pub = match &grant.grantee {
            Grantee::Key { pubkey } => *pubkey,
            Grantee::Domain { key, .. } => *key,
            Grantee::Bridge { key, .. } => *key,
        };
        // Domain/bridge grantees must currently attest this key in DNS.
        let record_refs: Vec<&str> = ctx.txt_records.iter().map(String::as_str).collect();
        if matches!(
            grant.grantee,
            Grantee::Domain { .. } | Grantee::Bridge { .. }
        ) && !selo_core::is_attested(&record_refs, &grantee_pub, &grant.relay)
        {
            return Err(error(StatusCode::FORBIDDEN, "grant_invalid"));
        }
        if ctx.auth_pub != Some(grantee_pub) {
            return Err(error(StatusCode::UNAUTHORIZED, "authentication_failed"));
        }
        let sig = envelope
            .sender_signature
            .ok_or_else(|| error(StatusCode::FORBIDDEN, "grant_invalid"))?;
        if selo_core::verify_sender(header, &envelope.ciphertext, &grantee_pub, &sig).is_err() {
            return Err(error(StatusCode::FORBIDDEN, "grant_invalid"));
        }

        // Legacy-bridge provenance classification (RFC-0002 §5).
        let mut assigned = grant.category.as_str().to_owned();
        if let Some(Provenance::LegacyBridge(prov)) = &header.provenance {
            let eligible = matches!(&grant.grantee, Grantee::Bridge { domain, key } if *domain == prov.bridge_domain && *key == grantee_pub)
                && prov.verify_signature(&grantee_pub).is_ok()
                && prov.dmarc == "pass"
                && (prov.spf == "pass" || prov.dkim == "pass")
                && grant.constraints.delegation.as_ref().is_some_and(|d| {
                    d.legacy_senders
                        .iter()
                        .any(|addr| sha256(addr.to_lowercase().as_bytes()) == prov.legacy_from_hash)
                });
            if !eligible {
                assigned = "Quarantine".to_owned();
            }
        }

        // Quota: atomic period counter + rolling daily rate.
        let Some((period_start, period_len)) = period_bounds(&grant, now) else {
            return Err(error(StatusCode::FORBIDDEN, "grant_invalid"));
        };
        let count = stored
            .usage_periods
            .get(&(grant_id, period_start))
            .copied()
            .unwrap_or(0);
        if count >= grant.constraints.max_messages {
            return Err(error_details(
                StatusCode::TOO_MANY_REQUESTS,
                "quota_exceeded",
                serde_json::json!({"reset_at": period_start + period_len}),
            ));
        }
        let timestamps = stored.grant_timestamps.entry(grant_id).or_default();
        timestamps.retain(|ts| *ts + 86_400 > now);
        if timestamps.len() as u64 >= grant.constraints.rate_per_day {
            let reset_at = timestamps.first().copied().unwrap_or(now) + 86_400;
            return Err(error_details(
                StatusCode::TOO_MANY_REQUESTS,
                "quota_exceeded",
                serde_json::json!({"reset_at": reset_at}),
            ));
        }
        if let Some(max_bytes) = grant.constraints.max_message_bytes
            && header.content_size > max_bytes
        {
            return Err(error(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"));
        }
        *stored
            .usage_periods
            .entry((grant_id, period_start))
            .or_insert(0) += 1;
        timestamps.push(now);
        Ok(AdmissionOutcome {
            space: assigned,
            usage_update: Some((grant_id, period_start, count + 1)),
            consumed_challenge: None,
        })
    }
}

/// Built-in provider for proof-of-work contact requests.
pub struct ContactRequestsProvider;

impl AdmissionProvider for ContactRequestsProvider {
    fn id(&self) -> &'static str {
        "contact_requests"
    }

    fn decide(
        &self,
        stored: &mut StoredAlias,
        ctx: &AdmissionContext<'_>,
    ) -> Result<AdmissionOutcome, Response> {
        let header = &ctx.envelope.clear_header;
        match &stored.policy.admission {
            selo_core::Admission::GrantsOnly => {
                return Err(error(StatusCode::CONFLICT, "admission_required"));
            }
            selo_core::Admission::Extension { .. } => {
                return Err(error(StatusCode::CONFLICT, "extension_required"));
            }
            selo_core::Admission::ContactRequests { .. } => {}
        }
        let admission = header
            .admission
            .as_ref()
            .ok_or_else(|| error(StatusCode::CONFLICT, "admission_required"))?;
        let challenge = stored
            .challenges
            .get(&admission.challenge_id)
            .ok_or_else(|| error(StatusCode::GONE, "pow_expired"))?;
        if ctx.now > challenge.expires_at {
            return Err(error(StatusCode::GONE, "pow_expired"));
        }
        if challenge.used {
            return Err(error(StatusCode::FORBIDDEN, "pow_invalid"));
        }
        let solution = ctx
            .pow_solution
            .ok_or_else(|| error(StatusCode::CONFLICT, "admission_required"))?;
        if !pow_valid(
            &admission.challenge_id,
            &header.alias_id,
            solution,
            challenge.difficulty,
        ) {
            return Err(error(StatusCode::FORBIDDEN, "pow_invalid"));
        }
        if let Some(ch) = stored.challenges.get_mut(&admission.challenge_id) {
            ch.used = true;
        }
        Ok(AdmissionOutcome {
            space: "Quarantine".to_owned(),
            usage_update: None,
            consumed_challenge: Some(admission.challenge_id),
        })
    }
}

/// Picks the provider for an envelope kind.
pub fn provider_for(kind: MessageKind) -> &'static dyn AdmissionProvider {
    match kind {
        MessageKind::Message => &GrantsProvider,
        MessageKind::ContactRequest => &ContactRequestsProvider,
    }
}
