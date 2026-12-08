//! Local-only AI project discovery (`~/.claude.json` + common project folders, depth <= 2)
//! and native OS folder picker (macOS `osascript` / Windows native Win32 `SHBrowseForFolderW`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_DISCOVERED_PROJECTS: usize = 8;
const SKIP_DIRS: &[&str] = &["node_modules", ".git", "target", "dist", "build"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredProject {
    pub path: String,
    pub name: String,
    pub has_claude_md: bool,
    pub has_agents_md: bool,
    pub has_gemini_md: bool,
}

fn inspect_project_dir(dir: &Path) -> Option<DiscoveredProject> {
    if !dir.is_dir() {
        return None;
    }
    let has_claude_md = dir.join("CLAUDE.md").is_file();
    let has_agents_md = dir.join("AGENTS.md").is_file();
    let has_gemini_md = dir.join(".gemini").join("GEMINI.md").is_file();
    if !has_claude_md && !has_agents_md && !has_gemini_md {
        return None;
    }
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("project")
        .to_string();
    Some(DiscoveredProject {
        path: dir.to_string_lossy().to_string(),
        name,
        has_claude_md,
        has_agents_md,
        has_gemini_md,
    })
}

fn should_skip_dir(dir: &Path) -> bool {
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    name.starts_with('.') || SKIP_DIRS.contains(&name)
}

fn try_push_project(dir: &Path, seen: &mut HashSet<PathBuf>, out: &mut Vec<DiscoveredProject>) {
    if out.len() >= MAX_DISCOVERED_PROJECTS {
        return;
    }
    let key = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if seen.contains(&key) {
        return;
    }
    if let Some(proj) = inspect_project_dir(dir) {
        seen.insert(key);
        out.push(proj);
    }
}

fn scan_dir_bounded(
    root: &Path,
    depth: usize,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredProject>,
) {
    if out.len() >= MAX_DISCOVERED_PROJECTS || !root.is_dir() {
        return;
    }
    if depth > 0 {
        try_push_project(root, seen, out);
    }
    if depth >= 2 || out.len() >= MAX_DISCOVERED_PROJECTS {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut subdirs: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir() && !should_skip_dir(p))
        .collect();
    subdirs.sort();
    for sub in subdirs {
        if out.len() >= MAX_DISCOVERED_PROJECTS {
            break;
        }
        scan_dir_bounded(&sub, depth + 1, seen, out);
    }
}

fn collect_claude_json_paths(home_dir: &Path) -> Vec<PathBuf> {
    let claude_json = home_dir.join(".claude.json");
    let Ok(raw) = fs::read_to_string(&claude_json) else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    let Some(obj) = val.get("projects").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = obj.keys().map(PathBuf::from).collect();
    paths.sort();
    paths
}

/// Discovers up to 8 real local AI projects containing `CLAUDE.md`, `AGENTS.md`, or
/// `.gemini/GEMINI.md` from `~/.claude.json` and common workspace folders (depth <= 2).
pub fn discover_teleport_projects_in(
    home_dir: &Path,
    extra_roots: &[PathBuf],
) -> Vec<DiscoveredProject> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for p in collect_claude_json_paths(home_dir) {
        if out.len() >= MAX_DISCOVERED_PROJECTS {
            break;
        }
        try_push_project(&p, &mut seen, &mut out);
    }

    let mut roots: Vec<PathBuf> = [
        "projects",
        "Projects",
        "local-projects",
        "Desktop",
        "Documents",
        "code",
        "dev",
    ]
    .into_iter()
    .map(|sub| home_dir.join(sub))
    .collect();

    #[cfg(target_os = "windows")]
    roots.push(PathBuf::from(r"C:\projects"));

    roots.extend(extra_roots.iter().cloned());

    for root in roots {
        if out.len() >= MAX_DISCOVERED_PROJECTS {
            break;
        }
        scan_dir_bounded(&root, 0, &mut seen, &mut out);
    }

    out.truncate(MAX_DISCOVERED_PROJECTS);
    out
}

pub fn discover_teleport_projects(home_dir: &Path) -> Vec<DiscoveredProject> {
    discover_teleport_projects_in(home_dir, &[])
}

/// Opens a native OS folder picker dialog. Returns `Ok(None)` if the user cancels.
#[cfg(target_os = "macos")]
pub fn pick_project_folder() -> Result<Option<String>, String> {
    let out = std::process::Command::new("osascript")
        .args([
            "-e",
            "POSIX path of (choose folder with prompt \"Выберите папку проекта\")",
        ])
        .output()
        .map_err(|e| format!("Не удалось открыть выбор папки: {e}"))?;
    if !out.status.success() {
        return Ok(None);
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return Ok(None);
    }
    let normalized = if raw.len() > 1 {
        raw.trim_end_matches('/').to_string()
    } else {
        raw
    };
    Ok((!normalized.is_empty()).then_some(normalized))
}

/// Opens the native Win32 `SHBrowseForFolderW` dialog without spawning any shell/LOLBin process.
#[cfg(target_os = "windows")]
pub fn pick_project_folder() -> Result<Option<String>, String> {
    use std::ffi::c_void;
    use std::ptr;

    const BIF_RETURNONLYFSDIRS: u32 = 0x0000_0001;
    const BIF_NEWDIALOGSTYLE: u32 = 0x0000_0040;
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const MAX_PATH: usize = 260;

    #[repr(C)]
    #[allow(non_snake_case, clippy::upper_case_acronyms)]
    struct BROWSEINFOW {
        hwndOwner: isize,
        pidlRoot: *const c_void,
        pszDisplayName: *mut u16,
        lpszTitle: *const u16,
        ulFlags: u32,
        lpfn: Option<unsafe extern "system" fn(isize, u32, isize, isize) -> i32>,
        lParam: isize,
        iImage: i32,
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHBrowseForFolderW(lpbi: *mut BROWSEINFOW) -> *mut c_void;
        fn SHGetPathFromIDListW(pidl: *const c_void, pszPath: *mut u16) -> i32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(pvReserved: *const c_void, dwCoInit: u32) -> i32;
        fn CoUninitialize();
        fn CoTaskMemFree(pv: *mut c_void);
    }

    let title: Vec<u16> = "Выберите папку проекта"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut display_name = [0u16; MAX_PATH];

    unsafe {
        let hr = CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED);
        let need_uninit = hr >= 0;

        let mut bi = BROWSEINFOW {
            hwndOwner: 0,
            pidlRoot: ptr::null(),
            pszDisplayName: display_name.as_mut_ptr(),
            lpszTitle: title.as_ptr(),
            ulFlags: BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE,
            lpfn: None,
            lParam: 0,
            iImage: 0,
        };

        let pidl = SHBrowseForFolderW(&mut bi);
        let result = if pidl.is_null() {
            Ok(None)
        } else {
            let mut path_buf = [0u16; 32768];
            let ok = SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr());
            CoTaskMemFree(pidl);
            if ok != 0 {
                let len = path_buf.iter().position(|&c| c == 0).unwrap_or(0);
                let path = String::from_utf16_lossy(&path_buf[..len])
                    .trim()
                    .to_string();
                Ok((!path.is_empty()).then_some(path))
            } else {
                Ok(None)
            }
        };

        if need_uninit {
            CoUninitialize();
        }
        result
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn pick_project_folder() -> Result<Option<String>, String> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_claude_json_and_bounded_dirs_skipping_ignored_and_capping_at_8() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();

        let claude_proj = home.join("custom-claude-app");
        fs::create_dir_all(&claude_proj).unwrap();
        fs::write(claude_proj.join("CLAUDE.md"), "# rules").unwrap();
        let claude_json = serde_json::json!({
            "projects": {
                claude_proj.to_string_lossy().to_string(): { "allowedTools": [] }
            }
        });
        fs::write(home.join(".claude.json"), claude_json.to_string()).unwrap();

        let projects_root = home.join("projects");
        for i in 0..10 {
            let dir = projects_root.join(format!("app-{i:02}"));
            fs::create_dir_all(dir.join(".gemini")).unwrap();
            if i % 2 == 0 {
                fs::write(dir.join("AGENTS.md"), "# agents").unwrap();
            } else {
                fs::write(dir.join(".gemini").join("GEMINI.md"), "# gemini").unwrap();
            }
        }
        // Ignored dirs must be skipped
        let nm = projects_root.join("node_modules").join("pkg");
        fs::create_dir_all(&nm).unwrap();
        fs::write(nm.join("CLAUDE.md"), "# ignore").unwrap();
        let tgt = projects_root.join("target").join("debug");
        fs::create_dir_all(&tgt).unwrap();
        fs::write(tgt.join("CLAUDE.md"), "# ignore").unwrap();

        // Depth > 2 must be skipped
        let deep = projects_root.join("nested").join("lvl2").join("too-deep");
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("CLAUDE.md"), "# deep").unwrap();

        let found = discover_teleport_projects(home);
        assert_eq!(found.len(), 8);
        assert_eq!(found[0].name, "custom-claude-app");
        assert!(found[0].has_claude_md);
        assert!(
            !found
                .iter()
                .any(|p| p.name == "pkg" || p.name == "debug" || p.name == "too-deep")
        );
    }
}
