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

#[cfg(target_os = "macos")]
const MACOS_IDE_BUNDLES: &[(&str, &str)] = &[
    ("Cursor", "/cursor.app/contents/macos/"),
    (
        "Visual Studio Code",
        "/visual studio code.app/contents/macos/",
    ),
];

#[cfg(any(target_os = "windows", test))]
const WINDOWS_BROWSER_EXES: &[(&str, &str)] = &[
    ("Google Chrome", "chrome.exe"),
    ("Microsoft Edge", "msedge.exe"),
    ("Firefox", "firefox.exe"),
    ("Arc", "arc.exe"),
    ("Brave Browser", "brave.exe"),
];

#[cfg(any(target_os = "windows", test))]
const WINDOWS_IDE_EXES: &[(&str, &str)] =
    &[("Cursor", "cursor.exe"), ("Visual Studio Code", "code.exe")];

#[cfg(any(target_os = "macos", test))]
fn classify_macos_from_bundles(ps_args_output: &str, bundles: &[(&str, &str)]) -> Vec<String> {
    let lines: Vec<String> = ps_args_output
        .lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();

    let mut found = Vec::new();
    for (display_name, needle) in bundles {
        if lines.iter().any(|line| line.contains(needle)) {
            found.push((*display_name).to_string());
        }
    }
    found
}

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

    classify_macos_from_bundles(ps_args_output, MACOS_BROWSER_BUNDLES)
}

/// Classifies running macOS IDEs that may host Claude extensions (`Cursor`, `Visual Studio Code`)
/// strictly via process listings (never touching `state.vscdb`).
#[cfg(any(target_os = "macos", test))]
pub fn classify_macos_running_ides(ps_args_output: &str) -> Vec<String> {
    #[cfg(not(target_os = "macos"))]
    const MACOS_IDE_BUNDLES: &[(&str, &str)] = &[
        ("Cursor", "/cursor.app/contents/macos/"),
        (
            "Visual Studio Code",
            "/visual studio code.app/contents/macos/",
        ),
    ];

    classify_macos_from_bundles(ps_args_output, MACOS_IDE_BUNDLES)
}

#[cfg(any(target_os = "windows", test))]
fn classify_windows_from_exes<'a, I>(exe_names: I, targets: &[(&str, &str)]) -> Vec<String>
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
    for (display_name, target_exe) in targets {
        if basenames.iter().any(|name| name == target_exe) {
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
    classify_windows_from_exes(exe_names, WINDOWS_BROWSER_EXES)
}

/// Classifies running Windows IDEs (`Cursor`, `Visual Studio Code`) from process image names
/// without touching `state.vscdb`.
#[cfg(any(target_os = "windows", test))]
pub fn classify_windows_running_ides<'a, I>(exe_names: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    classify_windows_from_exes(exe_names, WINDOWS_IDE_EXES)
}

/// Returns `(browsers, ides)` currently running on the host.
/// Respects `os_effects_enabled()` so unit/integration tests remain deterministic.
pub fn detect_running_browsers_and_ides() -> (Vec<String>, Vec<String>) {
    if !crate::sysproxy::os_effects_enabled() {
        return (Vec::new(), Vec::new());
    }

    #[cfg(target_os = "macos")]
    {
        let Ok(out) = crate::sysproxy::silent_command("ps")
            .args(["-axo", "args="])
            .output()
        else {
            return (Vec::new(), Vec::new());
        };
        if !out.status.success() {
            return (Vec::new(), Vec::new());
        }
        let ps = String::from_utf8_lossy(&out.stdout);
        (
            classify_macos_running_browsers(&ps),
            classify_macos_running_ides(&ps),
        )
    }

    #[cfg(target_os = "windows")]
    {
        let Ok(entries) = crate::win_native::process::list_processes() else {
            return (Vec::new(), Vec::new());
        };
        let names: Vec<&str> = entries.iter().map(|e| e.exe_name.as_str()).collect();
        (
            classify_windows_running_browsers(names.iter().copied()),
            classify_windows_running_ides(names.iter().copied()),
        )
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        (Vec::new(), Vec::new())
    }
}

/// Returns display names of currently running supported browsers.
#[allow(dead_code)]
pub fn detect_running_browsers() -> Vec<String> {
    detect_running_browsers_and_ides().0
}
