//! Persistent `AppState` accessors and setters for `V51State`.

use std::collections::BTreeMap;

use super::AppState;
use super::schema::StateError;
use super::schema_v51::{MAX_RESET_RADAR_FIRED_KEYS, ResetRadarPendingEntry};

impl AppState {
    pub async fn is_ios_launch_notice_dismissed(&self) -> bool {
        self.inner.read().await.v51.ios_launch_notice_dismissed
    }

    pub async fn set_ios_launch_notice_dismissed(&self, dismissed: bool) -> Result<(), StateError> {
        {
            let mut w = self.inner.write().await;
            w.v51.ios_launch_notice_dismissed = dismissed;
        }
        self.save_async().await
    }

    /// Reads a snapshot of Reset Radar pending entries and fired deduplication keys.
    pub async fn reset_radar_snapshot(
        &self,
    ) -> (BTreeMap<String, ResetRadarPendingEntry>, Vec<String>) {
        let r = self.inner.read().await;
        (
            r.v51.reset_radar_pending.clone(),
            r.v51.reset_radar_fired_keys.clone(),
        )
    }

    /// Persists updated Reset Radar pending entries and capped fired keys if anything changed.
    pub async fn update_reset_radar_state(
        &self,
        next_pending: BTreeMap<String, ResetRadarPendingEntry>,
        new_fired_keys: &[String],
    ) -> Result<bool, StateError> {
        let changed = {
            let mut w = self.inner.write().await;
            let mut dirty = false;
            if w.v51.reset_radar_pending != next_pending {
                w.v51.reset_radar_pending = next_pending;
                dirty = true;
            }
            for key in new_fired_keys {
                if !w.v51.reset_radar_fired_keys.iter().any(|k| k == key) {
                    w.v51.reset_radar_fired_keys.push(key.clone());
                    dirty = true;
                }
            }
            if w.v51.reset_radar_fired_keys.len() > MAX_RESET_RADAR_FIRED_KEYS {
                let overflow = w.v51.reset_radar_fired_keys.len() - MAX_RESET_RADAR_FIRED_KEYS;
                w.v51.reset_radar_fired_keys.drain(0..overflow);
                dirty = true;
            }
            dirty
        };
        if changed {
            self.save_async().await?;
        }
        Ok(changed)
    }

    /// Removes a fired deduplication key (e.g., to retry after a failed push delivery).
    pub async fn rollback_reset_radar_fired_key(&self, key: &str) {
        let mut w = self.inner.write().await;
        w.v51.reset_radar_fired_keys.retain(|k| k != key);
    }
}
