//! Layer 2 Ed25519 signature verification and offline state reconciliation for `ProTokenV1`.

use ring::signature::{ED25519, UnparsedPublicKey};
use thiserror::Error;

use crate::core::pro_token::{
    ProAccessStatus, ProPlan, ProTokenParseError, ProTokenPayload, parse_pro_token,
    resolve_pro_access_status,
};
use crate::state::{AppState, AppStateData, ProEntitlementState, ProEntitlementStatus};

/// Active signing key ID (`kid`) issued by `zastava-bot` (`generate_pro_keypair.py --kid p1`).
pub const PRO_TOKEN_KEY_ID_P1: &str = "p1";

/// Production Ed25519 public key (`kid = "p1"`) for `zastava://pro/...` tokens issued by `zastava-bot`.
///
/// Provisioning workflow:
/// 1. Run `python3 zastava-bot/scripts/generate_pro_keypair.py --kid p1` (or `--write-dir keys`).
/// 2. Set `PRO_TOKEN_SIGNING_KEY` and `PRO_TOKEN_KEY_ID=p1` in `zastava-bot` `.env`.
/// 3. Paste the emitted `pub const PRO_TOKEN_PUBKEY_P1: [u8; 32] = [...];` bytes here.
///
/// Until provisioned (all zeros), verification fails closed with
/// [`ProTokenVerifyError::PubkeyNotConfigured`] and Pro access resolves to [`ProAccessStatus::Free`].
pub const PRO_TOKEN_PUBKEY_P1: [u8; 32] = [
    0x2c, 0xc2, 0xb4, 0xef, 0xe7, 0x6b, 0x31, 0x88, 0xfb, 0xb3, 0xf3, 0x31, 0x4c, 0xf5, 0x82, 0x7a,
    0x00, 0x44, 0xd5, 0x14, 0x06, 0xcc, 0x5b, 0x1b, 0x29, 0xf8, 0x8e, 0xa4, 0xab, 0xed, 0x41, 0xfe,
];

/// Current Unix timestamp in seconds (monotonic-safe floor at 0).
pub fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
fn test_env_pubkey_override() -> Option<[u8; 32]> {
    let raw = std::env::var("ZASTAVA_PRO_TEST_PUBKEY_HEX").ok()?;
    let hex = raw.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    (out != [0u8; 32]).then_some(out)
}

/// Resolves the trusted 32-byte Ed25519 public key for `kid`.
/// Returns `None` if `kid` is unknown or the embedded production key is still `[0u8; 32]`.
pub fn resolve_pro_pubkey(kid: &str) -> Option<[u8; 32]> {
    if kid.trim() != PRO_TOKEN_KEY_ID_P1 {
        return None;
    }
    if PRO_TOKEN_PUBKEY_P1 != [0u8; 32] {
        return Some(PRO_TOKEN_PUBKEY_P1);
    }
    #[cfg(test)]
    if let Some(test_pk) = test_env_pubkey_override() {
        return Some(test_pk);
    }
    None
}

/// Returns `true` when a non-zero production Ed25519 public key for `p1` is provisioned.
pub fn is_pro_pubkey_configured() -> bool {
    resolve_pro_pubkey(PRO_TOKEN_KEY_ID_P1).is_some()
}

/// Errors returned while verifying a `zastava://pro/...` token.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProTokenVerifyError {
    #[error("Pro Ed25519 public key is not configured")]
    PubkeyNotConfigured,
    #[error("Unsupported Pro signing key id: {0}")]
    UnsupportedKeyId(String),
    #[error("Pro token parse error: {0}")]
    Parse(#[from] ProTokenParseError),
    #[error("Pro Ed25519 signature verification failed")]
    InvalidSignature,
}

/// Verifies a `zastava://pro/...` token against the embedded production public key (`kid` lookup).
/// Fails closed with [`ProTokenVerifyError::PubkeyNotConfigured`] until provisioned.
pub fn verify_pro_token(raw_token: &str) -> Result<ProTokenPayload, ProTokenVerifyError> {
    verify_pro_token_with_lookup(raw_token, resolve_pro_pubkey)
}

/// Verifies a `zastava://pro/...` token against an explicit 32-byte Ed25519 public key.
pub fn verify_pro_token_with_pubkey(
    raw_token: &str,
    pubkey: &[u8; 32],
) -> Result<ProTokenPayload, ProTokenVerifyError> {
    if *pubkey == [0u8; 32] {
        return Err(ProTokenVerifyError::PubkeyNotConfigured);
    }
    let parsed = parse_pro_token(raw_token)?;
    let msg = parsed.signing_message();
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&msg, &parsed.signature)
        .map_err(|_| ProTokenVerifyError::InvalidSignature)?;
    Ok(parsed.payload)
}

/// Verifies a `zastava://pro/...` token using a caller-supplied `kid -> Option<[u8; 32]>` resolver.
pub fn verify_pro_token_with_lookup<F>(
    raw_token: &str,
    lookup_pubkey: F,
) -> Result<ProTokenPayload, ProTokenVerifyError>
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    let parsed = parse_pro_token(raw_token)?;
    let pubkey = match lookup_pubkey(&parsed.payload.kid) {
        Some(pk) if pk != [0u8; 32] => pk,
        Some(_) => return Err(ProTokenVerifyError::PubkeyNotConfigured),
        None if parsed.payload.kid == PRO_TOKEN_KEY_ID_P1 => {
            return Err(ProTokenVerifyError::PubkeyNotConfigured);
        }
        None => return Err(ProTokenVerifyError::UnsupportedKeyId(parsed.payload.kid)),
    };
    let msg = parsed.signing_message();
    UnparsedPublicKey::new(&ED25519, &pubkey)
        .verify(&msg, &parsed.signature)
        .map_err(|_| ProTokenVerifyError::InvalidSignature)?;
    Ok(parsed.payload)
}

/// Resolves offline [`ProAccessStatus`] from persisted [`ProEntitlementState`] at `now_unix`.
/// Unverified (`PendingVerification`), `Invalid`, or `Free` entitlements always resolve to `Free`.
pub fn resolve_pro_access_from_state(ent: &ProEntitlementState, now_unix: u64) -> ProAccessStatus {
    if !matches!(
        ent.status,
        ProEntitlementStatus::Active | ProEntitlementStatus::Grace
    ) {
        return ProAccessStatus::Free;
    }
    let Some(plan) = ent.plan.as_deref().and_then(ProPlan::parse_str) else {
        return ProAccessStatus::Free;
    };
    let Some(expires_at) = ent.expires_at else {
        return ProAccessStatus::Free;
    };
    resolve_pro_access_status(plan, expires_at, ent.grace_hours, now_unix)
}

fn is_explicit_pro_activation(activated_via: &str) -> bool {
    matches!(
        activated_via.trim(),
        "deep_link" | "pro_code" | "activate_pro_token"
    )
}

fn should_skip_passive_overwrite(
    ent: &ProEntitlementState,
    new_expires_at: u64,
    activated_via: &str,
    now_unix: u64,
) -> bool {
    if is_explicit_pro_activation(activated_via) {
        return false;
    }
    let has_existing = ent.pro_token.is_some()
        || ent.expires_at.is_some()
        || matches!(
            ent.status,
            ProEntitlementStatus::Active | ProEntitlementStatus::Grace
        );
    if !has_existing {
        return false;
    }
    if new_expires_at <= now_unix {
        return true;
    }
    if let Some(cur_exp) = ent.expires_at
        && cur_exp > now_unix
        && new_expires_at < cur_exp
    {
        return true;
    }
    false
}

/// Updates `ent` with an already-verified [`ProTokenPayload`] and returns the resolved access status.
pub fn apply_verified_pro_payload(
    ent: &mut ProEntitlementState,
    raw_token: &str,
    payload: &ProTokenPayload,
    activated_via: &str,
    now_unix: u64,
) -> ProAccessStatus {
    if should_skip_passive_overwrite(ent, payload.expires_at, activated_via, now_unix) {
        return resolve_pro_access_from_state(ent, now_unix);
    }
    let access = resolve_pro_access_status(
        payload.plan,
        payload.expires_at,
        payload.grace_hours,
        now_unix,
    );
    ent.pro_token = Some(raw_token.trim().to_string());
    ent.plan = Some(payload.plan.as_str().to_string());
    ent.kid = Some(payload.kid.clone());
    ent.issued_at = Some(payload.issued_at);
    ent.expires_at = Some(payload.expires_at);
    ent.grace_hours = payload.grace_hours;
    ent.last_verified_at = Some(now_unix);
    ent.activated_via = Some(activated_via.to_string());
    ent.last_error = None;
    match access {
        ProAccessStatus::ProActive { .. } => {
            ent.status = ProEntitlementStatus::Active;
            ent.offline_grace_started_at = None;
        }
        ProAccessStatus::ProGrace { .. } => {
            ent.status = ProEntitlementStatus::Grace;
            if ent.offline_grace_started_at.is_none() {
                ent.offline_grace_started_at = Some(now_unix);
            }
        }
        ProAccessStatus::Free => {
            ent.status = ProEntitlementStatus::Free;
            ent.offline_grace_started_at = None;
        }
    }
    access
}

/// Validates and ingests an incoming `pro_token` string into `data.v43.pro_entitlement`.
///
/// - Valid signature: updates fields and resolves `Active` / `Grace` / `Free`.
/// - `PubkeyNotConfigured` on syntactically valid token: records token metadata with
///   `PendingVerification` (which strictly resolves to `ProAccessStatus::Free` until verified).
/// - Parse or signature error: never activates Pro and never clobbers an existing active token.
pub fn apply_pro_token_to_data_with_lookup<F>(
    data: &mut AppStateData,
    raw_token: &str,
    activated_via: &str,
    now_unix: u64,
    lookup_pubkey: F,
) -> bool
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return false;
    }
    let before = data.v43.pro_entitlement.clone();
    match verify_pro_token_with_lookup(trimmed, lookup_pubkey) {
        Ok(payload) => {
            apply_verified_pro_payload(
                &mut data.v43.pro_entitlement,
                trimmed,
                &payload,
                activated_via,
                now_unix,
            );
        }
        Err(ProTokenVerifyError::PubkeyNotConfigured) => {
            if let Ok(parsed) = parse_pro_token(trimmed) {
                let ent = &mut data.v43.pro_entitlement;
                if !matches!(
                    ent.status,
                    ProEntitlementStatus::Active | ProEntitlementStatus::Grace
                ) && !should_skip_passive_overwrite(
                    ent,
                    parsed.payload.expires_at,
                    activated_via,
                    now_unix,
                ) {
                    ent.pro_token = Some(trimmed.to_string());
                    ent.plan = Some(parsed.payload.plan.as_str().to_string());
                    ent.kid = Some(parsed.payload.kid);
                    ent.issued_at = Some(parsed.payload.issued_at);
                    ent.expires_at = Some(parsed.payload.expires_at);
                    ent.grace_hours = parsed.payload.grace_hours;
                    ent.last_verified_at = None;
                    ent.activated_via = Some(activated_via.to_string());
                    ent.offline_grace_started_at = None;
                    ent.status = ProEntitlementStatus::PendingVerification;
                    ent.last_error = Some("PubkeyNotConfigured".to_string());
                }
            }
        }
        Err(err) => {
            let ent = &mut data.v43.pro_entitlement;
            if !matches!(
                ent.status,
                ProEntitlementStatus::Active | ProEntitlementStatus::Grace
            ) {
                ent.last_error = Some(err.to_string());
            }
        }
    }
    data.v43.pro_entitlement != before
}

/// Validates and persists an incoming `pro_token` in `AppState` using the embedded pubkey resolver.
pub async fn ingest_pro_token_into_state(
    state: &AppState,
    raw_token: &str,
    activated_via: &str,
) -> bool {
    let now = now_unix_secs();
    let changed = {
        let mut w = state.write().await;
        apply_pro_token_to_data_with_lookup(
            &mut w,
            raw_token,
            activated_via,
            now,
            resolve_pro_pubkey,
        )
    };
    if changed {
        let _ = state.save_async().await;
    }
    changed
}

/// Handles `403 ProSubscriptionRequiredError` from `GuardBridge` without disrupting local protection.
/// Transitions a Guard-activated (`guard_*`) `Active` entitlement into `Grace` (or `Free` once `grace_hours` elapses).
/// Standalone entitlements (`pro_code`, `key_v2`, `deep_link`, etc.) are never downgraded by Guard 403.
pub fn apply_guard_403_downgrade_to_data(ent: &mut ProEntitlementState, now_unix: u64) -> bool {
    if !ent
        .activated_via
        .as_deref()
        .map(str::trim)
        .is_some_and(|src| src.starts_with("guard_"))
    {
        return false;
    }
    let before = ent.clone();
    match ent.status {
        ProEntitlementStatus::Active => {
            if let Some(exp) = ent.expires_at
                && exp >= now_unix
            {
                ent.expires_at = Some(now_unix.saturating_sub(1));
            }
            if ent.offline_grace_started_at.is_none() {
                ent.offline_grace_started_at = Some(now_unix);
            }
            let next_access = resolve_pro_access_status(
                ent.plan
                    .as_deref()
                    .and_then(ProPlan::parse_str)
                    .unwrap_or(ProPlan::Pro),
                ent.expires_at.unwrap_or(0),
                ent.grace_hours,
                now_unix,
            );
            ent.status = match next_access {
                ProAccessStatus::ProGrace { .. } => ProEntitlementStatus::Grace,
                ProAccessStatus::ProActive { .. } => ProEntitlementStatus::Active,
                ProAccessStatus::Free => ProEntitlementStatus::Free,
            };
            ent.last_error = Some("GuardBridge HTTP 403: subscription required".to_string());
        }
        ProEntitlementStatus::Grace => {
            if !resolve_pro_access_from_state(ent, now_unix).is_pro_allowed() {
                ent.status = ProEntitlementStatus::Free;
            }
            ent.last_error = Some("GuardBridge HTTP 403: subscription required".to_string());
        }
        ProEntitlementStatus::Free
        | ProEntitlementStatus::PendingVerification
        | ProEntitlementStatus::Invalid => {}
    }
    *ent != before
}

/// Persists the non-fatal `GuardBridge` 403 Pro downgrade into `AppState`.
pub async fn handle_guard_403_pro_downgrade(state: &AppState) {
    let now = now_unix_secs();
    let changed = {
        let mut w = state.write().await;
        apply_guard_403_downgrade_to_data(&mut w.v43.pro_entitlement, now)
    };
    if changed {
        let _ = state.save_async().await;
    }
}
