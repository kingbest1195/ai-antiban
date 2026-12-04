//! IP pinning and scoped exit-IP history management.

use super::AppState;
use super::exceptions::normalize_ip_str;
use super::schema::{AppStateData, IpHistoryEntry, MAX_HISTORY_ENTRIES_PER_PROVIDER, StateError};
use crate::routing::{DIRECT_ROUTE_ID, INVALID_PROFILE_ROUTE_ID, RouteSelection, select_route};
use std::collections::HashMap;

fn clean_pin_opt(ip: Option<&str>) -> Option<String> {
    ip.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn push_unique_norm(out: &mut Vec<String>, raw: &str) {
    let norm = normalize_ip_str(raw);
    if !norm.is_empty() && !out.iter().any(|existing| existing == &norm) {
        out.push(norm);
    }
}

fn sync_single_pin_into_multi(w: &mut AppStateData, key: &str, cleaned: Option<String>) {
    match cleaned {
        Some(val) => {
            let norm = normalize_ip_str(&val);
            w.pinned_ips.insert(key.to_string(), val);
            if !norm.is_empty() {
                w.pinned_ips_multi.insert(key.to_string(), vec![norm]);
            }
        }
        None => {
            w.pinned_ips.remove(key);
            w.pinned_ips_multi.remove(key);
        }
    }
}

impl AppStateData {
    /// True when `pinned_ips` or `pinned_ips_multi` has a non-empty explicit per-provider entry.
    pub fn has_explicit_pinned_ip(&self, provider: &str) -> bool {
        self.pinned_ips
            .get(provider)
            .map(String::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
            || self
                .pinned_ips_multi
                .get(provider)
                .is_some_and(|ips| ips.iter().any(|s| !s.trim().is_empty()))
    }

    /// Returns the primary pinned IP that applies to `provider`.
    ///
    /// When `is_routed` is `true` (provider is routed via a bound Zastava key), only an explicit
    /// entry in `pinned_ips[provider]` / `pinned_ips_multi[provider]` is returned — it never falls
    /// back to `"default"` or the global `pinned_ip`. When `is_routed` is `false` (Direct / VPN),
    /// it checks `provider`, then `"default"`, then legacy `pinned_ip`.
    pub fn pinned_ip_for_provider(&self, provider: &str, is_routed: bool) -> Option<&str> {
        let first_non_empty = |key: &str| {
            self.pinned_ips
                .get(key)
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    self.pinned_ips_multi.get(key).and_then(|ips| {
                        ips.iter()
                            .map(String::as_str)
                            .map(str::trim)
                            .find(|s| !s.is_empty())
                    })
                })
        };
        if let Some(ip) = first_non_empty(provider) {
            return Some(ip);
        }
        if is_routed {
            return None;
        }
        first_non_empty("default").or_else(|| {
            self.pinned_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    }

    fn collect_scope_pins(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(single) = self.pinned_ips.get(key) {
            push_unique_norm(&mut out, single);
        }
        if let Some(multi) = self.pinned_ips_multi.get(key) {
            for ip in multi {
                push_unique_norm(&mut out, ip);
            }
        }
        if key == "default"
            && let Some(legacy) = self.pinned_ip.as_deref()
        {
            push_unique_norm(&mut out, legacy);
        }
        out
    }

    /// Returns all normalized pinned exit IPs applicable to `provider` (supporting multi-IP / 2-relay).
    pub fn pinned_ips_for_provider(&self, provider: &str, is_routed: bool) -> Vec<String> {
        let provider_pins = self.collect_scope_pins(provider);
        if !provider_pins.is_empty() {
            return provider_pins;
        }
        if is_routed {
            return Vec::new();
        }
        self.collect_scope_pins("default")
    }

    /// True when `ip` matches any pinned exit IP for `provider` (normalized IP comparison).
    pub fn is_ip_pinned_for_provider(&self, provider: &str, is_routed: bool, ip: &str) -> bool {
        let norm = normalize_ip_str(ip);
        !norm.is_empty()
            && self
                .pinned_ips_for_provider(provider, is_routed)
                .iter()
                .any(|p| p == &norm)
    }

    /// True when `ip` is either in `provider`'s multi-pin set or in `trusted_exceptions`.
    pub fn is_ip_pinned_or_trusted(&self, provider: &str, is_routed: bool, ip: &str) -> bool {
        self.is_ip_pinned_for_provider(provider, is_routed, ip)
            || self.is_ip_trusted_for_provider(provider, ip)
    }

    /// Key into `ip_history` for `provider` under `selection`.
    pub fn ip_history_key_for_selection(
        &self,
        provider: &str,
        selection: &RouteSelection,
    ) -> String {
        ip_history_key_for_selection(provider, selection)
    }

    /// Key into `ip_history` for `provider` using its current route selection.
    pub fn ip_history_key_for_provider(&self, provider: &str) -> String {
        let selection = select_route(self, provider);
        ip_history_key_for_selection(provider, &selection)
    }

    /// Returns the scoped IP history slice for `(provider, selection)`.
    /// Does not fall back to legacy unscoped keys so switching routes never inherits stale hops.
    pub fn ip_history_for_selection(
        &self,
        provider: &str,
        selection: &RouteSelection,
    ) -> Vec<IpHistoryEntry> {
        let key = ip_history_key_for_selection(provider, selection);
        self.ip_history.get(&key).cloned().unwrap_or_default()
    }

    /// Returns the scoped IP history for `provider` under its active route selection.
    pub fn ip_history_for_provider(&self, provider: &str) -> Vec<IpHistoryEntry> {
        let key = self.ip_history_key_for_provider(provider);
        self.ip_history.get(&key).cloned().unwrap_or_default()
    }
}

impl AppState {
    pub async fn get_pinned_ip(&self) -> Option<String> {
        self.inner.read().await.pinned_ip.clone()
    }

    pub async fn set_pinned_ip(&self, ip: Option<String>) -> Result<(), StateError> {
        {
            let mut w = self.inner.write().await;
            let cleaned = clean_pin_opt(ip.as_deref());
            w.pinned_ip = cleaned.clone();
            sync_single_pin_into_multi(&mut w, "default", cleaned);
        }
        self.save_async().await
    }

    pub async fn get_pinned_ips(&self) -> HashMap<String, String> {
        self.inner.read().await.pinned_ips.clone()
    }

    pub async fn get_pinned_ips_multi(&self) -> HashMap<String, Vec<String>> {
        let r = self.inner.read().await;
        let mut keys: Vec<String> = r
            .pinned_ips_multi
            .keys()
            .chain(r.pinned_ips.keys())
            .cloned()
            .collect();
        if r.pinned_ip.is_some() {
            keys.push("default".to_string());
        }
        keys.sort();
        keys.dedup();
        let mut out = HashMap::new();
        for key in keys {
            let pins = r.collect_scope_pins(&key);
            if !pins.is_empty() {
                out.insert(key, pins);
            }
        }
        out
    }

    pub async fn has_explicit_pinned_ip(&self, provider: &str) -> bool {
        self.inner.read().await.has_explicit_pinned_ip(provider)
    }

    /// Sets or clears a pinned IP for a specific scope (`"default"` or provider ID such as
    /// `"anthropic"`, `"openai"`, `"gemini"`). Updating `"default"` keeps `pinned_ip` in sync
    /// for backwards compatibility.
    pub async fn set_pinned_ip_for(&self, key: &str, ip: Option<String>) -> Result<(), StateError> {
        {
            let mut w = self.inner.write().await;
            let cleaned = clean_pin_opt(ip.as_deref());
            sync_single_pin_into_multi(&mut w, key, cleaned.clone());
            if key == "default" {
                w.pinned_ip = cleaned;
            }
        }
        self.save_async().await
    }

    /// Adds a trusted pinned exit IP to `key`'s multi-IP pin list (preserving existing pins).
    pub async fn add_pinned_ip_for(&self, key: &str, ip: &str) -> Result<(), StateError> {
        let norm = normalize_ip_str(ip);
        if norm.is_empty() {
            return Ok(());
        }
        let changed = {
            let mut w = self.inner.write().await;
            let mut pins = w.collect_scope_pins(key);
            let before_len = pins.len();
            push_unique_norm(&mut pins, &norm);
            let added = pins.len() != before_len;
            if added || !w.pinned_ips_multi.contains_key(key) {
                let primary = pins[0].clone();
                w.pinned_ips.insert(key.to_string(), primary.clone());
                w.pinned_ips_multi.insert(key.to_string(), pins);
                if key == "default" {
                    w.pinned_ip = Some(primary);
                }
                true
            } else {
                false
            }
        };
        if changed {
            self.save_async().await
        } else {
            Ok(())
        }
    }

    /// Removes one exit IP from `key`'s multi-IP pin list, updating `pinned_ips`/`pinned_ip`.
    pub async fn remove_pinned_ip_for(&self, key: &str, ip: &str) -> Result<(), StateError> {
        let norm = normalize_ip_str(ip);
        if norm.is_empty() {
            return Ok(());
        }
        let changed = {
            let mut w = self.inner.write().await;
            let mut pins = w.collect_scope_pins(key);
            let before_len = pins.len();
            pins.retain(|p| p != &norm);
            if pins.len() == before_len {
                false
            } else {
                if pins.is_empty() {
                    w.pinned_ips.remove(key);
                    w.pinned_ips_multi.remove(key);
                    if key == "default" {
                        w.pinned_ip = None;
                    }
                } else {
                    let primary = pins[0].clone();
                    w.pinned_ips.insert(key.to_string(), primary.clone());
                    w.pinned_ips_multi.insert(key.to_string(), pins);
                    if key == "default" {
                        w.pinned_ip = Some(primary);
                    }
                }
                true
            }
        };
        if changed {
            self.save_async().await
        } else {
            Ok(())
        }
    }

    /// Replaces `key`'s multi-IP pin list with `ips`, keeping `pinned_ips`/`pinned_ip` in sync.
    pub async fn set_pinned_ips_for(&self, key: &str, ips: Vec<String>) -> Result<(), StateError> {
        let mut deduped = Vec::new();
        for ip in ips {
            push_unique_norm(&mut deduped, &ip);
        }
        {
            let mut w = self.inner.write().await;
            if deduped.is_empty() {
                w.pinned_ips.remove(key);
                w.pinned_ips_multi.remove(key);
                if key == "default" {
                    w.pinned_ip = None;
                }
            } else {
                let primary = deduped[0].clone();
                w.pinned_ips.insert(key.to_string(), primary.clone());
                w.pinned_ips_multi.insert(key.to_string(), deduped);
                if key == "default" {
                    w.pinned_ip = Some(primary);
                }
            }
        }
        self.save_async().await
    }

    pub async fn clear_all_pinned_ips(&self) -> Result<(), StateError> {
        {
            let mut w = self.inner.write().await;
            w.pinned_ip = None;
            w.pinned_ips.clear();
            w.pinned_ips_multi.clear();
        }
        self.save_async().await
    }

    /// Appends a new IP history entry for the given provider, keeping at most 10 recent entries.
    /// Repeated sightings of the same IP/country only refresh the timestamp of the last entry
    /// (and are persisted at most once per minute) so busy sessions don't flood the disk.
    pub async fn record_ip_history(
        &self,
        provider: &str,
        entry: IpHistoryEntry,
    ) -> Result<(), StateError> {
        let mut should_save = true;
        {
            let mut w = self.inner.write().await;
            let history = w.ip_history.entry(provider.to_string()).or_default();

            let same_as_last = history
                .last()
                .map(|l| l.ip == entry.ip && l.country_code == entry.country_code)
                .unwrap_or(false);

            if same_as_last {
                if let Some(last) = history.last_mut() {
                    should_save = entry.timestamp.saturating_sub(last.timestamp) >= 60;
                    last.timestamp = last.timestamp.max(entry.timestamp);
                }
            } else {
                history.push(entry);
                if history.len() > MAX_HISTORY_ENTRIES_PER_PROVIDER {
                    let overflow = history.len() - MAX_HISTORY_ENTRIES_PER_PROVIDER;
                    history.drain(0..overflow);
                }
            }
        }
        if should_save {
            self.save_async().await
        } else {
            Ok(())
        }
    }

    /// Appends an IP history entry scoped to `(provider, selection)`.
    pub async fn record_ip_history_for_selection(
        &self,
        provider: &str,
        selection: &RouteSelection,
        entry: IpHistoryEntry,
    ) -> Result<(), StateError> {
        let key = ip_history_key_for_selection(provider, selection);
        self.record_ip_history(&key, entry).await
    }

    pub async fn get_ip_history(&self, provider: &str) -> Vec<IpHistoryEntry> {
        self.inner
            .read()
            .await
            .ip_history
            .get(provider)
            .cloned()
            .unwrap_or_default()
    }

    pub async fn get_ip_history_for_selection(
        &self,
        provider: &str,
        selection: &RouteSelection,
    ) -> Vec<IpHistoryEntry> {
        let key = ip_history_key_for_selection(provider, selection);
        self.get_ip_history(&key).await
    }

    pub async fn get_last_ip_history(&self, provider: &str) -> Option<IpHistoryEntry> {
        self.inner
            .read()
            .await
            .ip_history
            .get(provider)
            .and_then(|h| h.last().cloned())
    }

    pub async fn clear_ip_history_for_provider(&self, provider: &str) -> Result<(), StateError> {
        {
            let mut w = self.inner.write().await;
            let prefix = format!("{provider}::");
            for (k, h) in w.ip_history.iter_mut() {
                if k == provider || k.starts_with(&prefix) {
                    h.clear();
                }
            }
        }
        self.save_async().await
    }
}

/// Returns the canonical `AppStateData::ip_history` key for `(provider, route_id)`.
/// Direct / VPN traffic (`None` or `DIRECT_ROUTE_ID`) uses `"{provider}::direct"`;
/// routed traffic uses `"{provider}::route:{route_id}"`.
pub fn ip_history_scope_key(provider: &str, route_id: Option<&str>) -> String {
    match route_id.filter(|id| !id.is_empty() && *id != DIRECT_ROUTE_ID) {
        Some(id) => format!("{provider}::route:{id}"),
        None => format!("{provider}::direct"),
    }
}

/// Returns the canonical `AppStateData::ip_history` key for `(provider, selection)`.
pub fn ip_history_key_for_selection(provider: &str, selection: &RouteSelection) -> String {
    match selection {
        RouteSelection::Direct => ip_history_scope_key(provider, None),
        RouteSelection::Route(r) => ip_history_scope_key(provider, Some(&r.id)),
        RouteSelection::Missing(id) => ip_history_scope_key(provider, Some(id)),
        RouteSelection::Invalid(_) => {
            ip_history_scope_key(provider, Some(INVALID_PROFILE_ROUTE_ID))
        }
    }
}
