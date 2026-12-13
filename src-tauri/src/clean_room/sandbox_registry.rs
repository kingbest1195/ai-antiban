//! In-memory registry of active Clean Room sandbox processes and CDP timezone sync tasks.

use std::collections::HashMap;
use std::sync::Mutex;

use super::cdp_tz::CdpTzSyncHandle;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningSandboxProcess {
    pub pid: u32,
    pub alias_port: u16,
    pub browser_engine: String,
}

/// Tracks active Clean Room browser processes per `profile_id` so stale-port launches
/// cleanly terminate the old instance before restarting on the new alias port.
#[derive(Debug, Default)]
pub struct SandboxProcessRegistry {
    running: Mutex<HashMap<String, RunningSandboxProcess>>,
    cdp_handles: Mutex<HashMap<String, CdpTzSyncHandle>>,
}

impl SandboxProcessRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, profile_id: &str) -> Option<RunningSandboxProcess> {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(profile_id)
            .cloned()
    }

    pub fn record(&self, profile_id: &str, info: RunningSandboxProcess) {
        self.record_with_cdp(profile_id, info, None);
    }

    pub fn record_with_cdp(
        &self,
        profile_id: &str,
        info: RunningSandboxProcess,
        cdp_handle: Option<CdpTzSyncHandle>,
    ) {
        self.running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(profile_id.to_string(), info);
        let mut handles = self.cdp_handles.lock().unwrap_or_else(|e| e.into_inner());
        let prev = match cdp_handle {
            Some(h) => handles.insert(profile_id.to_string(), h),
            None => handles.remove(profile_id),
        };
        if let Some(old) = prev {
            old.cancel();
        }
    }

    pub fn attach_cdp_handle(&self, profile_id: &str, handle: CdpTzSyncHandle) {
        let prev = self
            .cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(profile_id.to_string(), handle);
        if let Some(old) = prev {
            old.cancel();
        }
    }

    pub fn has_cdp_handle(&self, profile_id: &str) -> bool {
        self.cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(profile_id)
    }

    pub fn remove(&self, profile_id: &str) -> Option<RunningSandboxProcess> {
        let removed = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(profile_id);
        if let Some(h) = self
            .cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(profile_id)
        {
            h.cancel();
        }
        removed
    }

    /// Returns `Some(old_process)` if `profile_id` is currently tracked on a different `alias_port`.
    pub fn take_if_stale_port(
        &self,
        profile_id: &str,
        new_alias_port: u16,
    ) -> Option<RunningSandboxProcess> {
        let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let is_stale = guard
            .get(profile_id)
            .is_some_and(|p| p.alias_port != new_alias_port);
        if is_stale {
            let old = guard.remove(profile_id);
            drop(guard);
            if let Some(h) = self
                .cdp_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(profile_id)
            {
                h.cancel();
            }
            old
        } else {
            None
        }
    }

    pub fn drain_all(&self) -> Vec<(String, RunningSandboxProcess)> {
        let drained = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        let handles: Vec<_> = self
            .cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        for (_, h) in handles {
            h.cancel();
        }
        drained
    }

    /// Returns `true` when `profile_id` has a tracked process whose PID is alive (evicts stale entries).
    pub fn is_profile_running_with(
        &self,
        profile_id: &str,
        is_alive: impl Fn(u32) -> bool,
    ) -> bool {
        let mut guard = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pid) = guard.get(profile_id).map(|p| p.pid) else {
            return false;
        };
        if is_alive(pid) {
            return true;
        }
        guard.remove(profile_id);
        drop(guard);
        let cdp = self
            .cdp_handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(profile_id);
        if let Some(h) = cdp {
            h.cancel();
        }
        false
    }
}
