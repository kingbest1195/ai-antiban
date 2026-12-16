//! Backup and safe file/lock cleanup passes for Antigravity cleaner & Reanimator.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::auditor::cache_cleaner::{CleanResult, push_unique};
use crate::auditor::geo_matrix::ProviderId;

use super::paths::{
    ANTIGRAVITY_CLI_AUTH_ALLOWLIST, ANTIGRAVITY_CLI_REGION_EXTRA,
    ANTIGRAVITY_ELECTRON_AUTH_TARGETS, ANTIGRAVITY_ELECTRON_REGION_EXTRA, collect_root_lock_names,
    default_preserved_sections, is_antigravity_preserved,
};

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn backup_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(p) = dst.parent() {
        ensure_private_dir(p)?;
    }
    fs::copy(src, dst)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub(crate) struct CleanCtx<'a> {
    backup_root: &'a Path,
    backup_prefix: &'a str,
    pub(crate) backup_dir: Option<PathBuf>,
    pub(crate) cleaned_targets: Vec<String>,
    pub(crate) cleaned_locks: Vec<String>,
    pub(crate) locked_targets: Vec<String>,
    pub(crate) files_removed: usize,
    pub(crate) bytes_freed: u64,
}

impl<'a> CleanCtx<'a> {
    fn new(backup_root: &'a Path, backup_prefix: &'a str) -> Self {
        Self {
            backup_root,
            backup_prefix,
            backup_dir: None,
            cleaned_targets: Vec::new(),
            cleaned_locks: Vec::new(),
            locked_targets: Vec::new(),
            files_removed: 0,
            bytes_freed: 0,
        }
    }

    fn ensure_backup_dir(&mut self) -> std::io::Result<&Path> {
        if self.backup_dir.is_none() {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            let base = format!("{}-{}", self.backup_prefix, now.as_secs());
            let first = self.backup_root.join(&base);
            let chosen = if !first.exists() {
                first
            } else {
                self.backup_root
                    .join(format!("{base}-{}", now.subsec_nanos()))
            };
            ensure_private_dir(&chosen)?;
            self.backup_dir = Some(chosen);
        }
        Ok(self.backup_dir.as_deref().unwrap())
    }

    fn backup_and_remove_file(&mut self, src: &Path, backup_rel: &Path, label: &str) {
        if is_antigravity_preserved(src) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(src) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }
        let size = meta.len();
        let Ok(bdir) = self.ensure_backup_dir() else {
            push_unique(&mut self.locked_targets, label.to_string());
            return;
        };
        if backup_file(src, &bdir.join(backup_rel)).is_err() || fs::remove_file(src).is_err() {
            push_unique(&mut self.locked_targets, label.to_string());
            return;
        }
        self.files_removed += 1;
        self.bytes_freed += size;
        push_unique(&mut self.cleaned_targets, label.to_string());
    }

    fn remove_lock_entry(&mut self, src: &Path, backup_rel: &Path, label: &str) {
        if is_antigravity_preserved(src) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(src) else {
            return;
        };
        if meta.file_type().is_dir() {
            return;
        }
        if meta.file_type().is_file() {
            let before = self.files_removed;
            self.backup_and_remove_file(src, backup_rel, label);
            if self.files_removed > before {
                push_unique(&mut self.cleaned_locks, label.to_string());
            }
            return;
        }
        if let Ok(bdir) = self.ensure_backup_dir() {
            let note = bdir.join(format!("{}.lockmeta.txt", backup_rel.display()));
            if let Some(p) = note.parent() {
                let _ = ensure_private_dir(p);
            }
            let target = fs::read_link(src)
                .map(|t| t.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "socket".into());
            let _ = fs::write(note, target);
        }
        if fs::remove_file(src).is_ok() {
            self.files_removed += 1;
            push_unique(&mut self.cleaned_targets, label.to_string());
            push_unique(&mut self.cleaned_locks, label.to_string());
        } else {
            push_unique(&mut self.locked_targets, label.to_string());
        }
    }

    fn backup_and_remove_dir(&mut self, dir: &Path, backup_rel: &Path, label: &str) {
        if is_antigravity_preserved(dir) {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let (locks_before, files_before) = (self.locked_targets.len(), self.files_removed);
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            let name = entry.file_name();
            let (sub_rel, sub_label) = (
                backup_rel.join(&name),
                format!("{label}/{}", name.to_string_lossy()),
            );
            if meta.file_type().is_dir() {
                self.backup_and_remove_dir(&p, &sub_rel, &sub_label);
            } else if meta.file_type().is_file() {
                self.backup_and_remove_file(&p, &sub_rel, &sub_label);
            }
        }
        if self.locked_targets.len() == locks_before
            && fs::remove_dir(dir).is_ok()
            && self.files_removed > files_before
        {
            push_unique(&mut self.cleaned_targets, label.to_string());
        }
    }

    fn clean_target(&mut self, root: &Path, target: &str, scope_prefix: &str, label_prefix: &str) {
        let path = root.join(target);
        if is_antigravity_preserved(&path) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return;
        };
        let (backup_rel, label) = (
            Path::new(scope_prefix).join(target),
            format!("{label_prefix}{target}"),
        );
        if meta.file_type().is_dir() {
            self.backup_and_remove_dir(&path, &backup_rel, &label);
        } else if meta.file_type().is_file() {
            self.backup_and_remove_file(&path, &backup_rel, &label);
        }
    }

    fn clean_electron_indexeddb(&mut self, electron_dir: &Path, scope_prefix: &str) {
        let Ok(entries) = fs::read_dir(electron_dir.join("IndexedDB")) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let lower = name_str.to_ascii_lowercase();
            if lower.starts_with("vscode-webview") || is_antigravity_preserved(&entry.path()) {
                continue;
            }
            let is_auth = lower.starts_with("https_")
                || lower.starts_with("http_")
                || ["google", "antigravity", "oauth", "auth", "session"]
                    .iter()
                    .any(|kw| lower.contains(kw));
            if !is_auth {
                continue;
            }
            let Ok(emeta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let (backup_rel, label) = (
                Path::new(scope_prefix).join("IndexedDB").join(&name),
                format!("electron:IndexedDB/{name_str}"),
            );
            if emeta.file_type().is_dir() {
                self.backup_and_remove_dir(&entry.path(), &backup_rel, &label);
            } else if emeta.file_type().is_file() {
                self.backup_and_remove_file(&entry.path(), &backup_rel, &label);
            }
        }
    }
}

pub(crate) fn empty_clean_result(message: impl Into<String>, found_dir: bool) -> CleanResult {
    CleanResult {
        provider: ProviderId::Gemini,
        cleaned_targets: Vec::new(),
        files_removed: 0,
        bytes_freed: 0,
        success: true,
        message: message.into(),
        found_dir,
        locked_targets: Vec::new(),
        backup_path: None,
        preserved_sections: default_preserved_sections(),
    }
}

pub(crate) fn run_clean_pass<'a>(
    cli_dirs: &[PathBuf],
    electron_dirs: &[PathBuf],
    backup_root: &'a Path,
    backup_prefix: &'a str,
    reanimator_mode: bool,
) -> (bool, CleanCtx<'a>) {
    let is_dir = |d: &&PathBuf| fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_dir());
    let (existing_cli, existing_el): (Vec<&PathBuf>, Vec<&PathBuf>) = (
        cli_dirs.iter().filter(is_dir).collect(),
        electron_dirs.iter().filter(is_dir).collect(),
    );
    let mut ctx = CleanCtx::new(backup_root, backup_prefix);
    if existing_cli.is_empty() && existing_el.is_empty() {
        return (false, ctx);
    }
    for (idx, dir) in existing_cli.iter().enumerate() {
        let name = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("cli-{idx}"));
        let (scope, label_pfx) = (
            format!("cli/{name}"),
            if reanimator_mode {
                format!("{name}/")
            } else {
                String::new()
            },
        );
        if reanimator_mode {
            for lk in collect_root_lock_names(dir) {
                ctx.remove_lock_entry(
                    &dir.join(&lk),
                    &Path::new(&scope).join(&lk),
                    &format!("{name}/{lk}"),
                );
            }
            for t in ANTIGRAVITY_CLI_REGION_EXTRA {
                ctx.clean_target(dir, t, &scope, &label_pfx);
            }
        }
        for t in ANTIGRAVITY_CLI_AUTH_ALLOWLIST {
            ctx.clean_target(dir, t, &scope, &label_pfx);
        }
    }
    for (idx, dir) in existing_el.iter().enumerate() {
        let scope = format!("electron/{idx}");
        if reanimator_mode {
            for lk in collect_root_lock_names(dir) {
                ctx.remove_lock_entry(
                    &dir.join(&lk),
                    &Path::new(&scope).join(&lk),
                    &format!("electron:{lk}"),
                );
            }
            for t in ANTIGRAVITY_ELECTRON_REGION_EXTRA {
                ctx.clean_target(dir, t, &scope, "electron:");
            }
        }
        for t in ANTIGRAVITY_ELECTRON_AUTH_TARGETS {
            ctx.clean_target(dir, t, &scope, "electron:");
        }
        ctx.clean_electron_indexeddb(dir, &scope);
        let net_dir = dir.join("Network");
        if net_dir.is_dir() && fs::read_dir(&net_dir).is_ok_and(|mut e| e.next().is_none()) {
            let _ = fs::remove_dir(&net_dir);
        }
    }
    (true, ctx)
}
