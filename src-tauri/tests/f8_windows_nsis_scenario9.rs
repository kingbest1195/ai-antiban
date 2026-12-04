//! Scenario 9 (F8) integration tests: NSIS process-tree decoupling, complete Windows uninstaller
//! (fast vs with-files, upgrade preservation), Clean Room orphan cleanup, `os_tz_baseline.json`
//! restoration, and strict Zero-LOLBin verification across `windows/hooks.nsh` & `installer.nsi`.

use std::fs;
use std::path::Path;
use tempfile::TempDir;
use zastava_lib::clean_room::sandbox_prefs::{SandboxMeta, write_sandbox_meta};
use zastava_lib::clean_room::sandbox_proc::{
    terminate_orphaned_sandboxes_in, terminate_orphaned_sandboxes_with,
};
use zastava_lib::os_tz::{
    OsTzBaseline, OsTzPlatform, read_baseline, restore_baseline_on_cleanup_with,
    write_baseline_atomic,
};
use zastava_lib::win_native::process::{
    ProcessEntry, is_chromium_exe_name, is_pid_chromium_descendant_in,
};

type RestoredEntry = (String, Option<String>, Option<bool>);

struct RecordingTzPlatform {
    restored: std::sync::Mutex<Vec<RestoredEntry>>,
}

impl RecordingTzPlatform {
    fn new() -> Self {
        Self {
            restored: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl OsTzPlatform for RecordingTzPlatform {
    fn current_iana_timezone(&self) -> Result<String, String> {
        Ok("Europe/Berlin".to_string())
    }

    fn current_windows_tz_id(&self) -> Result<Option<String>, String> {
        Ok(Some("W. Europe Standard Time".to_string()))
    }

    fn is_auto_tz_enabled(&self) -> Result<Option<bool>, String> {
        Ok(Some(false))
    }

    fn apply_timezone(&self, _target_iana: &str, _disable_auto_tz: bool) -> Result<(), String> {
        Ok(())
    }

    fn restore_timezone(
        &self,
        orig_iana: &str,
        orig_win_id: Option<&str>,
        restore_auto_tz: Option<bool>,
    ) -> Result<(), String> {
        self.restored.lock().unwrap().push((
            orig_iana.to_string(),
            orig_win_id.map(str::to_string),
            restore_auto_tz,
        ));
        Ok(())
    }
}

#[test]
fn nsis_template_and_hooks_decouple_process_tree_and_cover_fast_with_files_and_upgrade() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tauri_conf = fs::read_to_string(manifest_dir.join("tauri.conf.json")).unwrap();
    let hooks = fs::read_to_string(manifest_dir.join("windows/hooks.nsh"))
        .unwrap()
        .replace("\r\n", "\n");
    let installer = fs::read_to_string(manifest_dir.join("windows/installer.nsi"))
        .unwrap()
        .replace("\r\n", "\n");

    // 1. tauri.conf.json wires both hooks.nsh and custom template installer.nsi.
    assert!(tauri_conf.contains("\"installerHooks\": \"./windows/hooks.nsh\""));
    assert!(tauri_conf.contains("\"template\": \"./windows/installer.nsi\""));

    // 2. Process-tree decoupling: unchecked finish page run + Explorer shell delegation (no setup.exe parent).
    assert!(installer.contains("!define MUI_FINISHPAGE_RUN_NOTCHECKED"));
    assert!(
        installer.contains("Exec '\"$WINDIR\\explorer.exe\" \"$INSTDIR\\${MAINBINARYNAME}.exe\"'"),
        "RunMainBinary and .onInstSuccess must launch via explorer.exe shell delegation"
    );
    assert!(!installer.contains("Function RunMainBinary\n  nsis_tauri_utils::RunAsUser"));

    // 3.hooks.nsh PREUNINSTALL: stops running app, runs --cleanup retry loop, and on real uninstall
    //    cleans Run\Zastava + checks --uninstall-cowork-guard exit code with single ExecShellWait "runas".
    assert!(hooks.contains("!insertmacro CheckIfAppIsRunning"));
    assert!(hooks.contains("ExecWait '\"$INSTDIR\\${MAINBINARYNAME}.exe\" --cleanup --wait' $0"));
    assert!(hooks.contains("${If} $UpdateMode <> 1"));
    assert!(
        hooks
            .contains("ExecWait '\"$INSTDIR\\${MAINBINARYNAME}.exe\" --uninstall-cowork-guard' $0")
    );
    assert!(hooks.contains("TaskCache\\Tree\\Zastava\\CoworkVMServiceManualGuard"));
    assert!(hooks.contains(
        "ExecShellWait \"runas\" \"$INSTDIR\\${MAINBINARYNAME}.exe\" \"--uninstall-cowork-guard\""
    ));

    // 4. Custom Section Uninstall: cleans HKCU\Software\Classes\zastava when $UpdateMode <> 1,
    //    uses RmDir /r /REBOOTOK for both $APPDATA and $LOCALAPPDATA when DeleteAppData=1,
    //    and preserves bunker/, Run, and CoworkVMServiceManualGuard when $UpdateMode = 1.
    assert!(installer.contains("DeleteRegKey HKCU \"Software\\Classes\\zastava\""));
    assert!(installer.contains("RmDir /r /REBOOTOK \"$APPDATA\\${BUNDLEID}\""));
    assert!(installer.contains("RmDir /r /REBOOTOK \"$LOCALAPPDATA\\${BUNDLEID}\""));
    assert!(
        installer.contains("${If} $DeleteAppDataCheckboxState = 1\n  ${AndIf} $UpdateMode <> 1")
    );
}

#[test]
fn nsis_scripts_are_strictly_zero_lolbin() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let forbidden = [
        "powershell",
        "pwsh",
        "cmd.exe",
        "\"cmd\"",
        "schtasks",
        "sc.exe",
        "taskkill",
        "tasklist",
        "tzutil",
        "netstat",
        "reg.exe",
        "wmic",
        "rundll32",
        "mshta",
        "cscript",
        "wscript",
        "getsecuritydescriptor",
        "setsecuritydescriptor",
    ];
    for rel in ["windows/hooks.nsh", "windows/installer.nsi"] {
        let content = fs::read_to_string(manifest_dir.join(rel)).unwrap();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with(';') {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            for pat in forbidden {
                assert!(
                    !lower.contains(pat),
                    "{rel}:{}: forbidden LOLBin pattern `{pat}` in `{trimmed}`",
                    idx + 1
                );
            }
        }
    }
}

#[test]
fn scenario9_clean_room_orphan_discovery_and_os_tz_baseline_restore() {
    zastava_lib::sysproxy::force_os_dry_run();

    let tmp = TempDir::new().unwrap();
    let p1 = tmp.path().join("clean-profiles").join("cr-one");
    let p2 = tmp.path().join("clean-profiles").join("cr-two");
    let p3 = tmp.path().join("clean-profiles").join("cr-zero");
    fs::create_dir_all(&p1).unwrap();
    fs::create_dir_all(&p2).unwrap();
    fs::create_dir_all(&p3).unwrap();
    fs::write(tmp.path().join("clean-profiles").join("stray.txt"), b"x").unwrap();

    write_sandbox_meta(
        &p1,
        SandboxMeta {
            pid: 4100,
            alias_port: 19001,
        },
    )
    .unwrap();
    write_sandbox_meta(
        &p3,
        SandboxMeta {
            pid: 0,
            alias_port: 19003,
        },
    )
    .unwrap();

    let mut seen: Vec<(String, Option<u32>)> = Vec::new();
    let count = terminate_orphaned_sandboxes_with(tmp.path(), |dir, pid| {
        seen.push((dir.file_name().unwrap().to_string_lossy().into_owned(), pid));
        usize::from(pid.is_some())
    });
    seen.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        seen,
        vec![
            ("cr-one".to_string(), Some(4100)),
            ("cr-two".to_string(), None),
            ("cr-zero".to_string(), None),
        ]
    );
    assert_eq!(count, 1);

    // Dry-run invariant: real OS terminator returns 0 without spawning/terminating anything.
    assert_eq!(terminate_orphaned_sandboxes_in(tmp.path()), 0);

    // Win32 descendant guard blocks reused non-Chromium PIDs and unrelated personal browsers.
    let entries = vec![
        ProcessEntry {
            pid: 4100,
            parent_pid: 100,
            exe_name: "chrome.exe".to_string(),
        },
        ProcessEntry {
            pid: 4101,
            parent_pid: 4100,
            exe_name: "chrome.exe".to_string(),
        },
        ProcessEntry {
            pid: 5000,
            parent_pid: 100,
            exe_name: "msedge.exe".to_string(),
        },
    ];
    assert!(is_chromium_exe_name("msedge.exe"));
    assert!(is_pid_chromium_descendant_in(
        &entries,
        4101,
        Some(4100),
        9999
    ));
    assert!(!is_pid_chromium_descendant_in(
        &entries,
        5000,
        Some(4100),
        9999
    ));

    // os_tz_baseline.json restoration runs when present and removes baseline file.
    let tz_plat = RecordingTzPlatform::new();
    assert!(!restore_baseline_on_cleanup_with(&tz_plat, tmp.path()).unwrap());
    write_baseline_atomic(
        tmp.path(),
        &OsTzBaseline {
            original_iana: "Europe/Moscow".to_string(),
            original_windows_id: Some("Russian Standard Time".to_string()),
            original_auto_tz: Some(true),
            synced_iana: "Europe/Berlin".to_string(),
            synced_at_utc: "2026-12-04T12:00:00Z".to_string(),
        },
    )
    .unwrap();
    assert!(restore_baseline_on_cleanup_with(&tz_plat, tmp.path()).unwrap());
    assert!(read_baseline(tmp.path()).unwrap().is_none());
    assert_eq!(tz_plat.restored.lock().unwrap().len(), 1);
}
