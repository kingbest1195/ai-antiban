//! Read-only detection of currently running web browsers during Safe Logout.
//!
//! Security invariant (§2.2): NEVER touches, reads, inspects, or deletes Safari
//! `Cookies.binarycookies`, TCC-protected containers, or DataVault directories.
//! Only process listings are inspected (`ps` on macOS, native Win32
//! `CreateToolhelp32Snapshot` via `win_native::process::list_processes` on Windows).

#[cfg(target_os = "macos")]
const MACOS_BROWSER_BUNDLES: &[(&str, &str)] = &[
    ("Safari", "/safari.app/contents/macos/"),
    ("Google Chrome", "/google chrome.app/contents/macos/"),
    ("Arc", "/arc.app/contents/macos/"),
    ("Microsoft Edge", "/microsoft edge.app/contents/macos/"),
    ("Firefox", "/firefox.app/contents/macos/"),
    ("Brave Browser", "/brave browser.app/contents/macos/"),
];

#[cfg(any(target_os = "windows", test))]
const WINDOWS_BROWSER_EXES: &[(&str, &str)] = &[
    ("Google Chrome", "chrome.exe"),
    ("Microsoft Edge", "msedge.exe"),
    ("Firefox", "firefox.exe"),
    ("Arc", "arc.exe"),
    ("Brave Browser", "brave.exe"),
];

/// Classifies running macOS browsers from `ps -axo args=` output without touching the filesystem.
#[cfg(any(target_os = "macos", test))]
pub fn classify_macos_running_browsers(ps_args_output: &str) -> Vec<String> {
    #[cfg(not(target_os = "macos"))]
    const MACOS_BROWSER_BUNDLES: &[(&str, &str)] = &[
        ("Safari", "/safari.app/contents/macos/"),
        ("Google Chrome", "/google chrome.app/contents/macos/"),
        ("Arc", "/arc.app/contents/macos/"),
        ("Microsoft Edge", "/microsoft edge.app/contents/macos/"),
        ("Firefox", "/firefox.app/contents/macos/"),
        ("Brave Browser", "/brave browser.app/contents/macos/"),
    ];

    let lines: Vec<String> = ps_args_output
        .lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();

    let mut found = Vec::new();
    for (display_name, needle) in MACOS_BROWSER_BUNDLES {
        if lines.iter().any(|line| line.contains(needle)) {
            found.push((*display_name).to_string());
        }
    }
    found
}

/// Classifies running Windows browsers from process image names or paths (case-insensitive).
#[cfg(any(target_os = "windows", test))]
pub fn classify_windows_running_browsers<'a, I>(exe_names: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let basenames: Vec<String> = exe_names
        .into_iter()
        .map(|raw| {
            crate::win_native::extract_exe_basename(raw)
                .trim()
                .to_ascii_lowercase()
        })
        .filter(|name| !name.is_empty())
        .collect();

    let mut found = Vec::new();
    for (display_name, target_exe) in WINDOWS_BROWSER_EXES {
        if basenames.iter().any(|name| name == target_exe) {
            found.push((*display_name).to_string());
        }
    }
    found
}

/// Returns display names of currently running supported browsers.
/// Respects `os_effects_enabled()` so unit/integration tests remain deterministic.
pub fn detect_running_browsers() -> Vec<String> {
    if !crate::sysproxy::os_effects_enabled() {
        return Vec::new();
    }

    #[cfg(target_os = "macos")]
    {
        let Ok(out) = crate::sysproxy::silent_command("ps")
            .args(["-axo", "args="])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        classify_macos_running_browsers(&String::from_utf8_lossy(&out.stdout))
    }

    #[cfg(target_os = "windows")]
    {
        let Ok(entries) = crate::win_native::process::list_processes() else {
            return Vec::new();
        };
        classify_windows_running_browsers(entries.iter().map(|e| e.exe_name.as_str()))
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}
