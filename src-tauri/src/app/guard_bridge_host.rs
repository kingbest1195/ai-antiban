//! Layer-3 `GuardBridgeHostOps` implementation connecting `GuardBridgeRuntime` to `restart_ai_app`
//! and Tauri `app_data_dir` without introducing Layer-2 -> Layer-3 import cycles.

use std::net::SocketAddr;
use std::path::PathBuf;

use tauri::Manager;

use crate::auditor::Auditor;
use crate::guard_bridge::{GuardBoxFuture, GuardBridgeHostOps};

pub(super) struct RealGuardBridgeHostOps {
    pub app: tauri::AppHandle,
    pub auditor: Auditor,
}

impl GuardBridgeHostOps for RealGuardBridgeHostOps {
    fn app_data_dir(&self) -> Option<PathBuf> {
        self.app.path().app_data_dir().ok()
    }

    fn auditor(&self) -> Option<Auditor> {
        Some(self.auditor.clone())
    }

    fn restart_ai_app(
        &self,
        app_id: &str,
        gateway: Option<SocketAddr>,
    ) -> GuardBoxFuture<'_, Result<String, String>> {
        let owned = app_id.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                crate::commands::restart_ai_app::restart_ai_app_for_guard(&owned, gateway)
            })
            .await
            .map_err(|e| format!("Задача перезапуска прервана: {e}"))?
        })
    }
}
