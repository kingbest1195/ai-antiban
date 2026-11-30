//! Layer 2 -> Layer 3 event hook and deduplication for `ADMIN_AUTH_REQUIRED:` during
//! background self-heal (`refresh_if_services_changed`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

type AdminAuthHook = Arc<dyn Fn(&str) + Send + Sync>;

static ADMIN_AUTH_HOOK: RwLock<Option<AdminAuthHook>> = RwLock::new(None);
static ADMIN_AUTH_EMITTED: AtomicBool = AtomicBool::new(false);
static NON_AUTH_WARNED: AtomicBool = AtomicBool::new(false);

/// Registers the Layer 3 callback that emits `sysproxy://admin-auth-required` to the frontend.
pub fn register_admin_auth_required_hook<F>(cb: F)
where
    F: Fn(&str) + Send + Sync + 'static,
{
    if let Ok(mut slot) = ADMIN_AUTH_HOOK.write() {
        *slot = Some(Arc::new(cb));
    }
}

/// Clears deduplication state after protection is enabled or refreshed successfully.
pub(super) fn reset_admin_auth_emitted() {
    ADMIN_AUTH_EMITTED.store(false, Ordering::SeqCst);
}

fn emit_registered_hook(err: &str) {
    let cb = ADMIN_AUTH_HOOK
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(Arc::clone));
    if let Some(f) = cb {
        f(err);
    }
}

pub(super) fn handle_refresh_error(err: &str) {
    handle_refresh_error_with(err, emit_registered_hook);
}

pub(super) fn handle_refresh_error_with(err: &str, emit_fn: impl FnOnce(&str)) {
    if err.starts_with("ADMIN_AUTH_REQUIRED:") {
        if !ADMIN_AUTH_EMITTED.swap(true, Ordering::SeqCst) {
            crate::diagnostics::record("sysproxy:refresh", err);
            eprintln!("Застава: {err}");
            emit_fn(err);
        }
        return;
    }
    if !NON_AUTH_WARNED.swap(true, Ordering::SeqCst) {
        eprintln!("Застава: {err}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn admin_auth_required_is_propagated_and_deduplicated_until_reset() {
        let _g = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_admin_auth_emitted();
        let mut emitted = Vec::new();
        let auth_err = "ADMIN_AUTH_REQUIRED:need password";

        handle_refresh_error_with(auth_err, |e| emitted.push(e.to_string()));
        handle_refresh_error_with(auth_err, |e| emitted.push(e.to_string()));
        assert_eq!(emitted, vec![auth_err.to_string()]);

        // Reset after successful enable -> next failure notifies again.
        reset_admin_auth_emitted();
        handle_refresh_error_with(auth_err, |e| emitted.push(e.to_string()));
        assert_eq!(emitted.len(), 2);

        // Non-admin-auth errors never invoke the admin-auth hook.
        handle_refresh_error_with("temporary VPN DNS", |e| emitted.push(e.to_string()));
        assert_eq!(emitted.len(), 2);
        reset_admin_auth_emitted();
    }
}
