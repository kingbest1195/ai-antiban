//! Native Apple `Security.framework` & `CoreFoundation.framework` code-signing FFI probe.
//! Zero shell-out / Zero-LOLBin; all CF objects are released via RAII `CfGuard`.

use std::ffi::{CStr, c_char, c_long, c_ulong, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use super::macos_signing_gate::{MACOS_SYSEXT_BUNDLE_ID, MacOsSigningProbe};

const ERR_SEC_SUCCESS: i32 = 0;
const K_SEC_CS_CHECK_ALL_ARCHITECTURES: u32 = 1 << 0;
const K_SEC_CS_STRICT_VALIDATE: u32 = 1 << 4;
const K_SEC_CS_VALIDITY_FLAGS: u32 = K_SEC_CS_CHECK_ALL_ARCHITECTURES | K_SEC_CS_STRICT_VALIDATE;
const K_SEC_CS_SIGN_AND_REQ: u32 = (1 << 1) | (1 << 2);
const K_SEC_CODE_SIGNATURE_ADHOC: u64 = 0x0002;
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: c_long = 4;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
    fn CFGetTypeID(cf: *const c_void) -> c_ulong;
    fn CFURLCreateFromFileSystemRepresentation(
        a: *const c_void,
        b: *const u8,
        l: c_long,
        d: u8,
    ) -> *const c_void;
    fn CFStringCreateWithBytes(
        a: *const c_void,
        b: *const u8,
        n: c_long,
        e: u32,
        x: u8,
    ) -> *const c_void;
    fn CFStringGetTypeID() -> c_ulong;
    fn CFStringGetLength(s: *const c_void) -> c_long;
    fn CFStringGetMaximumSizeForEncoding(l: c_long, e: u32) -> c_long;
    fn CFStringGetCString(s: *const c_void, b: *mut c_char, sz: c_long, e: u32) -> u8;
    fn CFDictionaryGetTypeID() -> c_ulong;
    fn CFDictionaryGetValue(d: *const c_void, k: *const c_void) -> *const c_void;
    fn CFBooleanGetTypeID() -> c_ulong;
    fn CFBooleanGetValue(b: *const c_void) -> u8;
    fn CFNumberGetTypeID() -> c_ulong;
    fn CFNumberGetValue(n: *const c_void, t: c_long, o: *mut c_void) -> u8;
    fn CFArrayGetTypeID() -> c_ulong;
    fn CFArrayGetCount(a: *const c_void) -> c_long;
    fn CFArrayGetValueAtIndex(a: *const c_void, i: c_long) -> *const c_void;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecCodeInfoTeamIdentifier: *const c_void;
    static kSecCodeInfoEntitlementsDict: *const c_void;
    static kSecCodeInfoFlags: *const c_void;
    fn SecCodeCopySelf(flags: u32, out: *mut *const c_void) -> i32;
    fn SecCodeCopyStaticCode(code: *const c_void, flags: u32, out: *mut *const c_void) -> i32;
    fn SecStaticCodeCreateWithPath(url: *const c_void, flags: u32, out: *mut *const c_void) -> i32;
    fn SecStaticCodeCheckValidity(code: *const c_void, flags: u32, req: *const c_void) -> i32;
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        out: *mut *const c_void,
    ) -> i32;
}

struct CfGuard(*const c_void);
impl CfGuard {
    fn new(p: *const c_void) -> Option<Self> {
        (!p.is_null()).then_some(Self(p))
    }
}
impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CFRelease(self.0);
            }
        }
    }
}

#[derive(Default)]
struct CodeSignInfo {
    signature_valid: bool,
    is_adhoc: bool,
    team_id: Option<String>,
    has_sysext_install: bool,
    has_packet_tunnel: bool,
}

fn cf_str(ptr: *const c_void) -> Option<String> {
    unsafe {
        if ptr.is_null() || CFGetTypeID(ptr) != CFStringGetTypeID() {
            return None;
        }
        let cap =
            CFStringGetMaximumSizeForEncoding(CFStringGetLength(ptr), K_CF_STRING_ENCODING_UTF8)
                + 1;
        if cap <= 0 {
            return None;
        }
        let mut buf = vec![0u8; cap as usize];
        (CFStringGetCString(
            ptr,
            buf.as_mut_ptr().cast::<c_char>(),
            cap,
            K_CF_STRING_ENCODING_UTF8,
        ) != 0)
            .then(|| {
                CStr::from_ptr(buf.as_ptr().cast::<c_char>())
                    .to_string_lossy()
                    .into_owned()
            })
    }
}

fn dict_val(dict: *const c_void, key: *const c_void) -> *const c_void {
    unsafe {
        if dict.is_null() || key.is_null() || CFGetTypeID(dict) != CFDictionaryGetTypeID() {
            std::ptr::null()
        } else {
            CFDictionaryGetValue(dict, key)
        }
    }
}

fn dict_val_key(dict: *const c_void, key: &str) -> *const c_void {
    let Some(k) = CfGuard::new(unsafe {
        CFStringCreateWithBytes(
            std::ptr::null(),
            key.as_ptr(),
            key.len() as c_long,
            K_CF_STRING_ENCODING_UTF8,
            0,
        )
    }) else {
        return std::ptr::null();
    };
    dict_val(dict, k.0)
}

fn inspect_static_code(static_code: *const c_void, check_sysext: bool) -> CodeSignInfo {
    let mut out = CodeSignInfo::default();
    unsafe {
        out.signature_valid =
            SecStaticCodeCheckValidity(static_code, K_SEC_CS_VALIDITY_FLAGS, std::ptr::null())
                == ERR_SEC_SUCCESS;
        let mut info_ptr = std::ptr::null();
        if SecCodeCopySigningInformation(static_code, K_SEC_CS_SIGN_AND_REQ, &mut info_ptr)
            != ERR_SEC_SUCCESS
        {
            return out;
        }
        let Some(info) = CfGuard::new(info_ptr) else {
            return out;
        };
        let f_val = dict_val(info.0, kSecCodeInfoFlags);
        if !f_val.is_null() && CFGetTypeID(f_val) == CFNumberGetTypeID() {
            let mut raw: i64 = 0;
            if CFNumberGetValue(
                f_val,
                K_CF_NUMBER_SINT64_TYPE,
                (&raw mut raw).cast::<c_void>(),
            ) != 0
            {
                out.is_adhoc = ((raw as u64) & K_SEC_CODE_SIGNATURE_ADHOC) != 0;
            }
        }
        out.team_id = cf_str(dict_val(info.0, kSecCodeInfoTeamIdentifier));
        let ent = dict_val(info.0, kSecCodeInfoEntitlementsDict);
        if check_sysext {
            let b = dict_val_key(ent, "com.apple.developer.system-extension.install");
            out.has_sysext_install =
                !b.is_null() && CFGetTypeID(b) == CFBooleanGetTypeID() && CFBooleanGetValue(b) != 0;
        }
        let arr = dict_val_key(ent, "com.apple.developer.networking.networkextension");
        if !arr.is_null() && CFGetTypeID(arr) == CFArrayGetTypeID() {
            out.has_packet_tunnel = (0..CFArrayGetCount(arr)).any(|i| {
                cf_str(CFArrayGetValueAtIndex(arr, i)).as_deref()
                    == Some("packet-tunnel-provider-systemextension")
            });
        }
    }
    out
}

fn inspect_path(path: &Path, check_sysext: bool) -> CodeSignInfo {
    let bytes = path.as_os_str().as_bytes();
    let Some(url) = CfGuard::new(unsafe {
        CFURLCreateFromFileSystemRepresentation(
            std::ptr::null(),
            bytes.as_ptr(),
            bytes.len() as c_long,
            u8::from(path.is_dir()),
        )
    }) else {
        return CodeSignInfo::default();
    };
    let mut sc = std::ptr::null();
    if unsafe { SecStaticCodeCreateWithPath(url.0, 0, &mut sc) } != ERR_SEC_SUCCESS {
        return CodeSignInfo::default();
    }
    CfGuard::new(sc)
        .map(|g| inspect_static_code(g.0, check_sysext))
        .unwrap_or_default()
}

fn inspect_self() -> CodeSignInfo {
    let (mut code, mut sc) = (std::ptr::null(), std::ptr::null());
    if unsafe { SecCodeCopySelf(0, &mut code) } != ERR_SEC_SUCCESS {
        return CodeSignInfo::default();
    }
    let Some(cg) = CfGuard::new(code) else {
        return CodeSignInfo::default();
    };
    if unsafe { SecCodeCopyStaticCode(cg.0, 0, &mut sc) } != ERR_SEC_SUCCESS {
        return CodeSignInfo::default();
    }
    CfGuard::new(sc)
        .map(|g| inspect_static_code(g.0, true))
        .unwrap_or_default()
}

fn find_app_bundle(path: &Path) -> Option<PathBuf> {
    path.ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "app") && p.join("Contents").is_dir())
        .map(Path::to_path_buf)
}

fn find_sysext_bundle(app_bundle: &Path) -> Option<PathBuf> {
    let dir = app_bundle.join("Contents/Library/SystemExtensions");
    let preferred = dir.join(format!("{MACOS_SYSEXT_BUNDLE_ID}.systemextension"));
    if preferred.is_dir() {
        return Some(preferred);
    }
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir() && p.extension().and_then(|x| x.to_str()) == Some("systemextension"))
}

pub(super) fn probe_host_bundles(bundle_hint_dir: &Path) -> MacOsSigningProbe {
    let raw_app_bundle = find_app_bundle(bundle_hint_dir).or_else(|| {
        std::env::current_exe()
            .ok()
            .as_deref()
            .and_then(find_app_bundle)
    });
    let app_bundle = raw_app_bundle.map(|p| std::fs::canonicalize(&p).unwrap_or(p));
    let app = app_bundle
        .as_deref()
        .map(|p| inspect_path(p, true))
        .unwrap_or_else(inspect_self);
    let sysext_bundle = app_bundle.as_deref().and_then(find_sysext_bundle);
    let sxt = sysext_bundle
        .as_deref()
        .map(|p| inspect_path(p, false))
        .unwrap_or_default();
    let dylib_path = app_bundle
        .as_ref()
        .map(|p| p.join("Contents/Frameworks/libzastava_ne_host.dylib"));
    let ne_host_dylib_present = dylib_path
        .as_ref()
        .is_some_and(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file()));
    let dylib = dylib_path
        .as_deref()
        .filter(|_| ne_host_dylib_present)
        .map(|p| inspect_path(p, false))
        .unwrap_or_default();
    MacOsSigningProbe {
        in_applications: app_bundle
            .as_deref()
            .is_some_and(|p| p.starts_with("/Applications")),
        app_provision_profile_present: app_bundle
            .as_ref()
            .is_some_and(|p| p.join("Contents/embedded.provisionprofile").is_file()),
        sysext_provision_profile_present: sysext_bundle
            .as_ref()
            .is_some_and(|p| p.join("Contents/embedded.provisionprofile").is_file()),
        ne_host_dylib_present,
        app_bundle_path: app_bundle,
        sysext_bundle_path: sysext_bundle,
        app_signature_valid: app.signature_valid,
        app_is_adhoc: app.is_adhoc,
        app_team_id: app.team_id,
        app_has_sysext_install_entitlement: app.has_sysext_install,
        app_has_packet_tunnel_entitlement: app.has_packet_tunnel,
        sysext_signature_valid: sxt.signature_valid,
        sysext_is_adhoc: sxt.is_adhoc,
        sysext_team_id: sxt.team_id,
        sysext_has_packet_tunnel_entitlement: sxt.has_packet_tunnel,
        ne_host_dylib_signature_valid: dylib.signature_valid,
        ne_host_dylib_is_adhoc: dylib.is_adhoc,
        ne_host_dylib_team_id: dylib.team_id,
        ..Default::default()
    }
}
