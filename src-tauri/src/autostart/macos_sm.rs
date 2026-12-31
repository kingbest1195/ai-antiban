//! macOS 13+ `SMAppService.mainAppService` and AppleEvent login-item FFI.
//!
//! Uses dynamic `objc_getClass` lookups so the binary safely runs on macOS < 13 (where
//! `SMAppService` does not exist) and with ad-hoc signed `.app` bundles.

#[cfg(target_os = "macos")]
use std::ffi::{CStr, c_char, c_void};
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
#[link(name = "ServiceManagement", kind = "framework")]
unsafe extern "C" {}

#[cfg(target_os = "macos")]
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}

#[cfg(target_os = "macos")]
#[link(name = "objc")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> *mut c_void;
    fn sel_registerName(name: *const c_char) -> *mut c_void;
    fn objc_msgSend();
}

/// Mirror of `SMAppServiceStatus` (macOS 13+).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmAppServiceStatus {
    NotRegistered,
    Enabled,
    RequiresApproval,
    NotFound,
    Unavailable,
    Unknown(isize),
}

impl SmAppServiceStatus {
    pub fn from_raw(raw: isize) -> Self {
        match raw {
            0 => Self::NotRegistered,
            1 => Self::Enabled,
            2 => Self::RequiresApproval,
            3 => Self::NotFound,
            other => Self::Unknown(other),
        }
    }

    pub fn is_enabled(self) -> bool {
        self == Self::Enabled
    }

    pub fn is_available(self) -> bool {
        self != Self::Unavailable
    }
}

/// Finds the enclosing `.app` bundle directory from an executable path if present.
pub fn enclosing_app_bundle_from_exe(exe_path: &Path) -> Option<PathBuf> {
    let mut cur = Some(exe_path);
    while let Some(p) = cur {
        if p.extension().and_then(|e| e.to_str()) == Some("app") {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;

    type MsgSendObj = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type MsgSendIsize = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
    type MsgSendU32 = unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32;
    type MsgSendParamDesc = unsafe extern "C" fn(*mut c_void, *mut c_void, u32) -> *mut c_void;
    type MsgSendBoolErr = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> i8;
    type MsgSendCStr = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const c_char;

    unsafe fn fn_obj() -> MsgSendObj {
        // SAFETY: `objc_msgSend` is cast to the exact ABI signature of `(id, SEL) -> id`.
        unsafe { std::mem::transmute::<unsafe extern "C" fn(), MsgSendObj>(objc_msgSend) }
    }

    unsafe fn fn_isize() -> MsgSendIsize {
        // SAFETY: `objc_msgSend` is cast to the exact ABI signature of `(id, SEL) -> NSInteger`.
        unsafe { std::mem::transmute::<unsafe extern "C" fn(), MsgSendIsize>(objc_msgSend) }
    }

    unsafe fn fn_u32() -> MsgSendU32 {
        // SAFETY: `objc_msgSend` is cast to the exact ABI signature of `(id, SEL) -> uint32_t`.
        unsafe { std::mem::transmute::<unsafe extern "C" fn(), MsgSendU32>(objc_msgSend) }
    }

    unsafe fn fn_param_desc() -> MsgSendParamDesc {
        // SAFETY: `objc_msgSend` is cast to the exact ABI signature of `(id, SEL, AEKeyword) -> id`.
        unsafe { std::mem::transmute::<unsafe extern "C" fn(), MsgSendParamDesc>(objc_msgSend) }
    }

    unsafe fn fn_bool_err() -> MsgSendBoolErr {
        // SAFETY: `objc_msgSend` is cast to the exact ABI signature of `(id, SEL, NSError**) -> BOOL`.
        unsafe { std::mem::transmute::<unsafe extern "C" fn(), MsgSendBoolErr>(objc_msgSend) }
    }

    unsafe fn fn_cstr() -> MsgSendCStr {
        // SAFETY: `objc_msgSend` is cast to the exact ABI signature of `(id, SEL) -> const char*`.
        unsafe { std::mem::transmute::<unsafe extern "C" fn(), MsgSendCStr>(objc_msgSend) }
    }

    unsafe fn nsstring_to_string(nsstr: *mut c_void) -> Option<String> {
        if nsstr.is_null() {
            return None;
        }
        unsafe {
            let sel_utf8 = sel_registerName(c"UTF8String".as_ptr());
            let ptr = (fn_cstr())(nsstr, sel_utf8);
            if ptr.is_null() {
                None
            } else {
                Some(CStr::from_ptr(ptr).to_string_lossy().into_owned())
            }
        }
    }

    unsafe fn format_nserror(err: *mut c_void) -> String {
        if err.is_null() {
            return "unknown error".to_string();
        }
        unsafe {
            let code = (fn_isize())(err, sel_registerName(c"code".as_ptr()));
            let desc_obj = (fn_obj())(err, sel_registerName(c"localizedDescription".as_ptr()));
            let desc = nsstring_to_string(desc_obj).unwrap_or_else(|| "NSError".to_string());
            format!("code={code}: {desc}")
        }
    }

    unsafe fn main_app_service() -> *mut c_void {
        unsafe {
            let cls = objc_getClass(c"SMAppService".as_ptr());
            if cls.is_null() {
                return std::ptr::null_mut();
            }
            let sel = sel_registerName(c"mainAppService".as_ptr());
            (fn_obj())(cls, sel)
        }
    }

    unsafe fn read_status(service: *mut c_void) -> SmAppServiceStatus {
        if service.is_null() {
            return SmAppServiceStatus::Unavailable;
        }
        unsafe {
            let raw = (fn_isize())(service, sel_registerName(c"status".as_ptr()));
            SmAppServiceStatus::from_raw(raw)
        }
    }

    pub fn sm_status() -> SmAppServiceStatus {
        // SAFETY: Checks for `SMAppService` class presence before sending Objective-C messages.
        unsafe { read_status(main_app_service()) }
    }

    pub fn sm_register() -> Result<SmAppServiceStatus, String> {
        // SAFETY: `main_app_service` is checked non-null; `err` is initialized to null.
        unsafe {
            let service = main_app_service();
            if service.is_null() {
                return Err("SMAppService недоступен на этой версии macOS".to_string());
            }
            let before = read_status(service);
            if before == SmAppServiceStatus::Enabled {
                return Ok(SmAppServiceStatus::Enabled);
            }
            let mut err: *mut c_void = std::ptr::null_mut();
            let sel = sel_registerName(c"registerAndReturnError:".as_ptr());
            let ok = (fn_bool_err())(service, sel, &mut err);
            let after = read_status(service);
            if ok != 0 {
                return Ok(after);
            }
            if after == SmAppServiceStatus::RequiresApproval {
                return Ok(SmAppServiceStatus::RequiresApproval);
            }
            Err(format!(
                "SMAppService.mainApp register failed ({})",
                format_nserror(err)
            ))
        }
    }

    pub fn sm_unregister() -> Result<(), String> {
        // SAFETY: `main_app_service` is checked non-null; `err` is initialized to null.
        unsafe {
            let service = main_app_service();
            if service.is_null() {
                return Ok(());
            }
            let status = read_status(service);
            if matches!(
                status,
                SmAppServiceStatus::NotRegistered | SmAppServiceStatus::NotFound
            ) {
                return Ok(());
            }
            let mut err: *mut c_void = std::ptr::null_mut();
            let sel = sel_registerName(c"unregisterAndReturnError:".as_ptr());
            let ok = (fn_bool_err())(service, sel, &mut err);
            if ok != 0 {
                return Ok(());
            }
            let after = read_status(service);
            if matches!(
                after,
                SmAppServiceStatus::NotRegistered | SmAppServiceStatus::NotFound
            ) {
                return Ok(());
            }
            Err(format!(
                "SMAppService.mainApp unregister failed ({})",
                format_nserror(err)
            ))
        }
    }

    pub fn current_bundle_path() -> Option<PathBuf> {
        // SAFETY: `NSBundle` is always available in Foundation; `bundlePath` returns `NSString*`.
        unsafe {
            let cls = objc_getClass(c"NSBundle".as_ptr());
            if cls.is_null() {
                return None;
            }
            let bundle = (fn_obj())(cls, sel_registerName(c"mainBundle".as_ptr()));
            if bundle.is_null() {
                return None;
            }
            let path_obj = (fn_obj())(bundle, sel_registerName(c"bundlePath".as_ptr()));
            nsstring_to_string(path_obj)
                .map(PathBuf::from)
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("app"))
        }
    }

    pub fn launched_as_macos_login_item() -> bool {
        const K_AE_OPEN_APPLICATION: u32 = u32::from_be_bytes(*b"oapp");
        const KEY_AE_PROP_DATA: u32 = u32::from_be_bytes(*b"prdt");
        const KEY_AE_LAUNCHED_AS_LOGIN_ITEM: u32 = u32::from_be_bytes(*b"lgit");

        // SAFETY: Every pointer returned by Cocoa is checked for null before sending selectors.
        unsafe {
            let cls = objc_getClass(c"NSAppleEventManager".as_ptr());
            if cls.is_null() {
                return false;
            }
            let mgr = (fn_obj())(cls, sel_registerName(c"sharedAppleEventManager".as_ptr()));
            if mgr.is_null() {
                return false;
            }
            let event = (fn_obj())(mgr, sel_registerName(c"currentAppleEvent".as_ptr()));
            if event.is_null() {
                return false;
            }
            let event_id = (fn_u32())(event, sel_registerName(c"eventID".as_ptr()));
            if event_id != K_AE_OPEN_APPLICATION {
                return false;
            }
            let prop = (fn_param_desc())(
                event,
                sel_registerName(c"paramDescriptorForKeyword:".as_ptr()),
                KEY_AE_PROP_DATA,
            );
            if prop.is_null() {
                return false;
            }
            let type_code = (fn_u32())(prop, sel_registerName(c"typeCodeValue".as_ptr()));
            type_code == KEY_AE_LAUNCHED_AS_LOGIN_ITEM
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::*;

    pub fn sm_status() -> SmAppServiceStatus {
        SmAppServiceStatus::Unavailable
    }

    pub fn sm_register() -> Result<SmAppServiceStatus, String> {
        Err("SMAppService доступен только на macOS".to_string())
    }

    pub fn sm_unregister() -> Result<(), String> {
        Ok(())
    }

    pub fn current_bundle_path() -> Option<PathBuf> {
        None
    }

    pub fn launched_as_macos_login_item() -> bool {
        false
    }
}

pub use imp::{
    current_bundle_path, launched_as_macos_login_item, sm_register, sm_status, sm_unregister,
};

/// Opens System Settings -> General -> Login Items on macOS 13+ when user approval is required.
pub fn open_system_settings_login_items() {
    if !cfg!(target_os = "macos") || !crate::sysproxy::os_effects_enabled() {
        return;
    }
    let _ = std::process::Command::new("open")
        .arg("x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
        .spawn();
}

#[cfg(unix)]
pub fn current_uid() -> u32 {
    // SAFETY: `getuid()` is always safe to call and returns the real user ID.
    unsafe { libc::getuid() }
}

#[cfg(not(unix))]
pub fn current_uid() -> u32 {
    0
}

pub fn run_launchctl(args: &[&str]) -> Option<(bool, String)> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    if !cfg!(target_os = "macos") || !crate::sysproxy::os_effects_enabled() {
        return None;
    }
    let mut child = Command::new("launchctl")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child.wait_with_output().ok()?;
                return Some((
                    out.status.success(),
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                ));
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                crate::diagnostics::record(
                    "autostart:launchctl",
                    &format!("launchctl {:?} timed out or failed", args.first()),
                );
                return None;
            }
        }
    }
}

fn legacy_plist_matches_bundle(plist_body: &str, bundle_path: Option<&Path>) -> bool {
    let Some(prog) = super::macos::extract_plist_program_arg(plist_body) else {
        return false;
    };
    match bundle_path {
        Some(bundle) => Path::new(&prog).starts_with(bundle.join("Contents").join("MacOS")),
        None => {
            prog == super::macos::APPLICATIONS_APP_EXE
                || prog.starts_with("/Applications/Zastava.app/Contents/MacOS/")
        }
    }
}

/// Removes a leftover `LaunchAgent` plist when it points to the matching Zastava bundle.
pub fn cleanup_legacy_launch_agent_if_present_with(
    home_dir: &Path,
    expected_bundle: Option<&Path>,
    read_plist: impl Fn(&Path) -> Option<String>,
    remove_legacy: impl FnOnce(&Path) -> Result<(), String>,
) -> bool {
    let plist_path = super::macos::launch_agent_plist_path_in(home_dir);
    let Some(body) = read_plist(&plist_path) else {
        return false;
    };
    if !legacy_plist_matches_bundle(&body, expected_bundle) {
        return false;
    }
    if let Err(err) = remove_legacy(home_dir) {
        crate::diagnostics::record(
            "autostart:sm",
            &format!("failed to remove legacy LaunchAgent: {err}"),
        );
        return false;
    }
    crate::diagnostics::record(
        "autostart:sm",
        "removed legacy LaunchAgent plist while SMAppService is Enabled",
    );
    true
}

/// One-shot startup/post-update cleanup of a legacy `LaunchAgent` plist when `SMAppService` is `Enabled`.
pub fn cleanup_legacy_macos_launch_agent_once(home_dir: &Path) -> bool {
    static CLEANUP_ONCE: std::sync::Once = std::sync::Once::new();
    let mut removed = false;
    CLEANUP_ONCE.call_once(|| {
        if !crate::sysproxy::os_effects_enabled() || sm_status() != SmAppServiceStatus::Enabled {
            return;
        }
        let bundle = current_bundle_path().or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|e| enclosing_app_bundle_from_exe(&e))
        });
        removed = cleanup_legacy_launch_agent_if_present_with(
            home_dir,
            bundle.as_deref(),
            |p| std::fs::read_to_string(p).ok(),
            super::macos::launchctl_bootout_and_remove_plist,
        );
    });
    removed
}
