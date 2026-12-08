//! Unified Layer 3 command error formatting helper.
//!
//! Emits `[ERR:<CODE>] <detail>` so the frontend Error UX layer (`humanizeAppError`)
//! can map errors deterministically by code while preserving `detail` for the
//! collapsible support spoiler.

use std::fmt::Display;

/// Formats a command error with a canonical `ErrorCode` prefix.
#[must_use]
pub fn cmd_err(code: &str, detail: impl Display) -> String {
    format!("[ERR:{code}] {detail}")
}

/// Formats a `tokio::task::spawn_blocking` / background task join failure.
#[must_use]
pub fn cmd_task_err(task: &str, detail: impl Display) -> String {
    cmd_err(
        "BACKGROUND_TASK_FAILED",
        format!("{task} task failed: {detail}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_canonical_error_code_prefix() {
        assert_eq!(
            cmd_err("APP_DIR_NOT_FOUND", "missing app_data_dir"),
            "[ERR:APP_DIR_NOT_FOUND] missing app_data_dir"
        );
    }

    #[test]
    fn formats_background_task_error_with_code() {
        assert_eq!(
            cmd_task_err("Bunker status", "cancelled"),
            "[ERR:BACKGROUND_TASK_FAILED] Bunker status task failed: cancelled"
        );
    }
}
