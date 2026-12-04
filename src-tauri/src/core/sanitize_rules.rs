//! Pure Layer-0 sanitization rule tables and exclusion predicates.
//!
//! Strictly pure: zero dependencies on `std::fs`, `tauri`, `bunker`, `auditor`,
//! or any higher architectural layer.

const SECRET_EXACT_FILENAMES: &[&str] = &[
    ".credentials.json",
    "credentials.json",
    "auth.json",
    "oauth_creds.json",
    "cookies",
    "cookies-journal",
    "ant-device-registry.json",
    "ccd-ids.json",
    "dispatch-footprint-census.json",
    "state.vscdb",
    "state.vscdb.backup",
];

const SECRET_JSON_KEY_SUBSTRINGS: &[&str] = &[
    "oauth",
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "apikey",
    "credential",
    "sessionkey",
    "session_key",
    "private_key",
    "auth_cookie",
    "bearer",
];

const EXCLUDED_BACKUP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "extensions",
    "service worker",
    "indexeddb",
    "blob_storage",
    "ebwebview",
    "dist",
    "build",
    "target",
    ".venv",
    "__pycache__",
    "tmp",
    "temp",
];

const SANITIZED_TEXT_EXTENSIONS: &[&str] = &[
    ".jsonl",
    ".md",
    ".markdown",
    ".txt",
    ".toml",
    ".yaml",
    ".yml",
    ".mdc",
    ".rules",
    ".sh",
    ".bash",
    ".zsh",
    ".ps1",
    ".bat",
    ".cmd",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".py",
    ".rs",
    ".log",
    ".cursorrules",
];

/// Returns `true` for credential/auth/session files that must NEVER enter a backup/export.
pub fn is_excluded_secret_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    if SECRET_EXACT_FILENAMES.contains(&lower.as_str()) {
        return true;
    }
    if lower == ".env"
        || lower.starts_with(".env.")
        || lower.starts_with(".credentials")
        || lower.starts_with("state.vscdb")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
    {
        return true;
    }
    matches!(
        lower.as_str(),
        "local storage" | "session storage" | "network" | "cache" | "code cache" | "gpucache"
    )
}

/// Returns `true` for dependency, build-artifact, or browser/runtime cache directories
/// that must NEVER be traversed or copied into backups/exports.
pub fn is_excluded_backup_dir(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    !lower.is_empty() && EXCLUDED_BACKUP_DIRS.contains(&lower.as_str())
}

/// Returns `true` if `key` matches a sensitive OAuth/API/token/password JSON key pattern.
pub fn is_sensitive_json_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SECRET_JSON_KEY_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
}

/// Returns `true` for JSON or `.code-snippets` filenames that undergo JSON key sanitization.
pub fn is_sanitized_json_ext(lower_name: &str) -> bool {
    lower_name.ends_with(".json") || lower_name.ends_with(".code-snippets")
}

/// Returns `true` for text/code/config extensions that undergo secret redaction.
pub fn is_sanitized_text_ext(lower_name: &str) -> bool {
    SANITIZED_TEXT_EXTENSIONS
        .iter()
        .any(|ext| lower_name.ends_with(ext))
}
