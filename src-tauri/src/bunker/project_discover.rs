//! Local-only AI project discovery (`~/.claude.json` + common project folders, depth <= 2)
//! and native OS folder picker (macOS `osascript` / Windows native Win32 `SHBrowseForFolderW`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_DISCOVERED_PROJECTS: usize = 8;
const SKIP_DIRS: &[&str] = &["node_modules", ".git", "target", "dist", "build"];
const MACOS_TCC_PROTECTED_SUBDIRS: &[&str] = &["documents", "desktop", "downloads"];
const AUTO_PROJECT_ROOTS: &[&str] = &[
    "Projects",
    "projects",
    "Code",
    "code",
    "Developer",
    "dev",
    "workspace",
    "local-projects",
    "work",
    "src",
    "repos",
];

fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            _ => out.push(comp),
        }
    }
    out
}

/// Returns `true` when `candidate` points to `~/Documents`, `~/Desktop`, `~/Downloads`
/// or any path inside them. Performs purely lexical inspection of `candidate` (only
/// canonicalizes `home_dir` itself) so calling it never triggers a macOS TCC prompt.
pub fn is_macos_tcc_protected_dir(home_dir: &Path, candidate: &Path) -> bool {
    let norm_candidate = normalize_lexical_path(candidate);
    let norm_home = normalize_lexical_path(home_dir);
    let canon_home = fs::canonicalize(home_dir)
        .map(|p| normalize_lexical_path(&p))
        .ok();

    for base in std::iter::once(&norm_home).chain(canon_home.iter()) {
        if let Ok(rel) = norm_candidate.strip_prefix(base)
            && let Some(first) = rel.components().next()
            && let Some(name) = first.as_os_str().to_str()
            && MACOS_TCC_PROTECTED_SUBDIRS
                .iter()
                .any(|tcc| name.eq_ignore_ascii_case(tcc))
        {
            return true;
        }
    }
    false
}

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
/// Never auto-scans macOS TCC-protected folders (`~/Documents`, `~/Desktop`, `~/Downloads`).
pub fn discover_teleport_projects_in(
    home_dir: &Path,
    extra_roots: &[PathBuf],
) -> Vec<DiscoveredProject> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let norm_extras: Vec<PathBuf> = extra_roots
        .iter()
        .map(|r| normalize_lexical_path(r))
        .collect();

    for p in collect_claude_json_paths(home_dir) {
        if out.len() >= MAX_DISCOVERED_PROJECTS {
            break;
        }
        if cfg!(target_os = "macos") && is_macos_tcc_protected_dir(home_dir, &p) {
            let norm_p = normalize_lexical_path(&p);
            let explicitly_allowed = norm_extras.iter().any(|r| norm_p.starts_with(r));
            if !explicitly_allowed {
                continue;
            }
        }
        try_push_project(&p, &mut seen, &mut out);
    }

    let mut roots: Vec<PathBuf> = AUTO_PROJECT_ROOTS
        .iter()
        .map(|sub| home_dir.join(sub))
        .collect();

    #[cfg(target_os = "windows")]
    roots.push(PathBuf::from(r"C:\projects"));

    roots.extend(extra_roots.iter().cloned());

    let mut scanned_roots = HashSet::new();
    for root in roots {
        if out.len() >= MAX_DISCOVERED_PROJECTS {
            break;
        }
        if !root.is_dir() {
            continue;
        }
        let root_key = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
        if !scanned_roots.insert(root_key) {
            continue;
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
#[path = "project_discover_tests.rs"]
mod tests;
