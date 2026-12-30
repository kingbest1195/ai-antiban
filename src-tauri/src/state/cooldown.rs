//! IP-change cooldown reason tracking and Anthropic override confirmation gate.

use super::AppState;
use super::schema::{AppStateData, DEFAULT_IP_CHANGE_COOLDOWN_SECS, StateError};

pub const COOLDOWN_OVERRIDE_REQUIRED_PREFIX: &str = "COOLDOWN_OVERRIDE_REQUIRED:";

/// Formats the structured error returned when an Anthropic unblock/pin/allow action requires
/// explicit confirmation to override an active 4-hour IP-change cooldown.
pub fn format_cooldown_override_error(remaining_secs: u64, reason: &str) -> String {
    let payload = serde_json::json!({
        "remaining_secs": remaining_secs,
        "reason": reason,
    });
    format!("{COOLDOWN_OVERRIDE_REQUIRED_PREFIX}{payload}")
}

impl AppStateData {
    /// Starts or extends the IP-change cooldown window starting at `now` for `secs` seconds
    /// and records the machine-readable `reason` (e.g. `"safe_logout"` or `"unexpected_ip_change"`).
    pub fn start_ip_change_cooldown_with_reason(
        &mut self,
        now: i64,
        secs: u64,
        reason: &str,
    ) -> i64 {
        let effective = if secs == 0 {
            DEFAULT_IP_CHANGE_COOLDOWN_SECS
        } else {
            secs
        };
        let delta = i64::try_from(effective).unwrap_or(i64::MAX);
        let until = now.saturating_add(delta);
        self.ip_change_cooldown_until = Some(until);
        let trimmed = reason.trim();
        self.ip_change_cooldown_reason = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        until
    }

    /// Returns the active cooldown reason relative to `now`, or `None` if no cooldown is active.
    pub fn effective_ip_change_cooldown_reason(&self, now: i64) -> Option<String> {
        self.ip_change_cooldown_remaining_secs(now)?;
        let explicit = self
            .ip_change_cooldown_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        Some(match explicit {
            Some(r) => r.to_string(),
            None if self.last_safe_logout_at.is_some() => "safe_logout".to_string(),
            None => "ip_change_cooldown".to_string(),
        })
    }

    /// Clears `ip_change_cooldown_until` and `ip_change_cooldown_reason` if the cooldown window
    /// has already expired relative to `now` (or an orphan reason exists without a timestamp).
    /// Returns `true` if any stale field was cleared.
    pub fn clear_expired_ip_change_cooldown(&mut self, now: i64) -> bool {
        if self.ip_change_cooldown_until.is_none() && self.ip_change_cooldown_reason.is_none() {
            return false;
        }
        if self.ip_change_cooldown_remaining_secs(now).is_none() {
            self.ip_change_cooldown_until = None;
            self.ip_change_cooldown_reason = None;
            return true;
        }
        false
    }

    /// Enforces the confirmation gate for Anthropic actions when `ip_change_cooldown` is active.
    pub fn check_anthropic_cooldown_override(
        &self,
        now: i64,
        confirm_cooldown_override: bool,
    ) -> Result<(), String> {
        if confirm_cooldown_override {
            return Ok(());
        }
        let Some(remaining_secs) = self.ip_change_cooldown_remaining_secs(now) else {
            return Ok(());
        };
        let reason = self
            .effective_ip_change_cooldown_reason(now)
            .unwrap_or_else(|| "ip_change_cooldown".to_string());
        Err(format_cooldown_override_error(remaining_secs, &reason))
    }
}

impl AppState {
    /// Starts the IP-change cooldown for `secs` seconds with `reason` and persists state.
    pub async fn start_ip_change_cooldown_with_reason(
        &self,
        secs: u64,
        reason: &str,
    ) -> Result<i64, StateError> {
        let now = crate::auditor::network::current_timestamp() as i64;
        let until = {
            let mut w = self.inner.write().await;
            w.start_ip_change_cooldown_with_reason(now, secs, reason)
        };
        self.save_async().await?;
        Ok(until)
    }

    /// Clears an expired IP-change cooldown (or orphan reason) from memory and `state.json`.
    /// Returns `true` if state was modified and persisted.
    pub async fn clear_expired_ip_change_cooldown(&self, now: i64) -> Result<bool, StateError> {
        let cleared = {
            let mut w = self.inner.write().await;
            w.clear_expired_ip_change_cooldown(now)
        };
        if cleared {
            self.save_async().await?;
        }
        Ok(cleared)
    }

    /// Returns `Err("COOLDOWN_OVERRIDE_REQUIRED:<json>")` when an IP-change cooldown is active
    /// and `confirm_cooldown_override` is `false`.
    pub async fn check_anthropic_cooldown_override(
        &self,
        confirm_cooldown_override: bool,
    ) -> Result<(), String> {
        if confirm_cooldown_override {
            return Ok(());
        }
        let now = crate::auditor::network::current_timestamp() as i64;
        let (result, has_stale) = {
            let r = self.inner.read().await;
            let res = r.check_anthropic_cooldown_override(now, confirm_cooldown_override);
            let stale = res.is_ok()
                && (r.ip_change_cooldown_until.is_some() || r.ip_change_cooldown_reason.is_some());
            (res, stale)
        };
        if has_stale {
            let _ = self.clear_expired_ip_change_cooldown(now).await;
        }
        result
    }
}
