//! Native OS Keychain / Credential Manager access for Claude Code CLI (`Claude Code-credentials`).
//! Zero shell-out / Zero-LOLBin: macOS `Security.framework` FFI and Windows `advapi32.dll` Cred* FFI.

use std::sync::Mutex;

pub const CLAUDE_CODE_KEYCHAIN_SERVICE: &str = "Claude Code-credentials";

pub trait KeychainBackend: Send + Sync {
    fn read(&self) -> Option<Vec<u8>>;
    fn write(&self, data: &[u8]) -> Result<(), String>;
    fn delete(&self) -> Result<bool, String>;
}

pub struct OsKeychainBackend;

impl KeychainBackend for OsKeychainBackend {
    fn read(&self) -> Option<Vec<u8>> {
        read_claude_code_keychain()
    }
    fn write(&self, data: &[u8]) -> Result<(), String> {
        write_claude_code_keychain(data)
    }
    fn delete(&self) -> Result<bool, String> {
        delete_claude_code_keychain()
    }
}

/// In-memory keychain backend for deterministic unit tests (never touches OS keychain).
#[derive(Default)]
pub struct MemoryKeychainBackend(Mutex<Option<Vec<u8>>>);

impl MemoryKeychainBackend {
    #[allow(dead_code)]
    pub fn with_initial(data: Option<Vec<u8>>) -> Self {
        Self(Mutex::new(data))
    }
}

impl KeychainBackend for MemoryKeychainBackend {
    fn read(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn write(&self, data: &[u8]) -> Result<(), String> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(data.to_vec());
        Ok(())
    }
    fn delete(&self) -> Result<bool, String> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .is_some())
    }
}

fn live_os_keychain_allowed() -> bool {
    !cfg!(test) && crate::sysproxy::os_effects_enabled()
}
pub fn read_claude_code_keychain() -> Option<Vec<u8>> {
    live_os_keychain_allowed().then(platform::read).flatten()
}
pub fn write_claude_code_keychain(data: &[u8]) -> Result<(), String> {
    if live_os_keychain_allowed() {
        platform::write(data)
    } else {
        Ok(())
    }
}
pub fn delete_claude_code_keychain() -> Result<bool, String> {
    if live_os_keychain_allowed() {
        platform::delete()
    } else {
        Ok(false)
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::CLAUDE_CODE_KEYCHAIN_SERVICE;
    use std::ffi::{c_long, c_ulong, c_void};

    const ERR_SEC_SUCCESS: i32 = 0;
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
    const K_CF_UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFTypeDictionaryKeyCallBacks: [usize; 6];
        static kCFTypeDictionaryValueCallBacks: [usize; 5];
        static kCFBooleanTrue: *const c_void;
        fn CFRelease(cf: *const c_void);
        fn CFGetTypeID(cf: *const c_void) -> c_ulong;
        fn CFStringCreateWithBytes(
            a: *const c_void,
            b: *const u8,
            n: c_long,
            e: u32,
            x: u8,
        ) -> *const c_void;
        fn CFDataCreate(a: *const c_void, b: *const u8, n: c_long) -> *const c_void;
        fn CFDataGetTypeID() -> c_ulong;
        fn CFDataGetBytePtr(d: *const c_void) -> *const u8;
        fn CFDataGetLength(d: *const c_void) -> c_long;
        fn CFDictionaryCreateMutable(
            a: *const c_void,
            cap: c_long,
            kcb: *const c_void,
            vcb: *const c_void,
        ) -> *mut c_void;
        fn CFDictionaryAddValue(d: *mut c_void, k: *const c_void, v: *const c_void);
    }

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecClass: *const c_void;
        static kSecClassGenericPassword: *const c_void;
        static kSecAttrService: *const c_void;
        static kSecReturnData: *const c_void;
        static kSecMatchLimit: *const c_void;
        static kSecMatchLimitOne: *const c_void;
        static kSecValueData: *const c_void;
        fn SecItemCopyMatching(query: *const c_void, result: *mut *const c_void) -> i32;
        fn SecItemAdd(attributes: *const c_void, result: *mut *const c_void) -> i32;
        fn SecItemUpdate(query: *const c_void, attributes_to_update: *const c_void) -> i32;
        fn SecItemDelete(query: *const c_void) -> i32;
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

    fn new_dict() -> Option<CfGuard> {
        CfGuard::new(
            unsafe {
                CFDictionaryCreateMutable(
                    std::ptr::null(),
                    0,
                    (&raw const kCFTypeDictionaryKeyCallBacks).cast::<c_void>(),
                    (&raw const kCFTypeDictionaryValueCallBacks).cast::<c_void>(),
                )
            }
            .cast_const(),
        )
    }

    fn base_query(svc: &CfGuard) -> Option<CfGuard> {
        let dict = new_dict()?;
        unsafe {
            CFDictionaryAddValue(dict.0.cast_mut(), kSecClass, kSecClassGenericPassword);
            CFDictionaryAddValue(dict.0.cast_mut(), kSecAttrService, svc.0);
        }
        Some(dict)
    }

    fn service_cf() -> Option<CfGuard> {
        let b = CLAUDE_CODE_KEYCHAIN_SERVICE.as_bytes();
        CfGuard::new(unsafe {
            CFStringCreateWithBytes(
                std::ptr::null(),
                b.as_ptr(),
                b.len() as c_long,
                K_CF_UTF8,
                0,
            )
        })
    }

    pub fn read() -> Option<Vec<u8>> {
        let svc = service_cf()?;
        let query = base_query(&svc)?;
        unsafe {
            CFDictionaryAddValue(query.0.cast_mut(), kSecReturnData, kCFBooleanTrue);
            CFDictionaryAddValue(query.0.cast_mut(), kSecMatchLimit, kSecMatchLimitOne);
            let mut result = std::ptr::null();
            if SecItemCopyMatching(query.0, &mut result) != ERR_SEC_SUCCESS {
                return None;
            }
            let g = CfGuard::new(result)?;
            if CFGetTypeID(g.0) != CFDataGetTypeID() {
                return None;
            }
            let len = CFDataGetLength(g.0);
            if len <= 0 {
                return Some(Vec::new());
            }
            let ptr = CFDataGetBytePtr(g.0);
            if !ptr.is_null() {
                Some(std::slice::from_raw_parts(ptr, len as usize).to_vec())
            } else {
                None
            }
        }
    }
    pub fn write(data: &[u8]) -> Result<(), String> {
        let svc = service_cf().ok_or("CFString alloc failed")?;
        let query = base_query(&svc).ok_or("CFDictionary alloc failed")?;
        let cf_data = CfGuard::new(unsafe {
            CFDataCreate(std::ptr::null(), data.as_ptr(), data.len() as c_long)
        })
        .ok_or("CFData alloc failed")?;
        let upd = new_dict().ok_or("CFDictionary alloc failed")?;
        unsafe {
            CFDictionaryAddValue(upd.0.cast_mut(), kSecValueData, cf_data.0);
        }
        let st = unsafe { SecItemUpdate(query.0, upd.0) };
        if st == ERR_SEC_SUCCESS {
            return Ok(());
        }
        if st != ERR_SEC_ITEM_NOT_FOUND {
            return Err(format!("SecItemUpdate failed ({st})"));
        }
        let add = base_query(&svc).ok_or("CFDictionary alloc failed")?;
        unsafe {
            CFDictionaryAddValue(add.0.cast_mut(), kSecValueData, cf_data.0);
        }
        let add_st = unsafe { SecItemAdd(add.0, std::ptr::null_mut()) };
        if add_st == ERR_SEC_SUCCESS {
            Ok(())
        } else {
            Err(format!("SecItemAdd failed ({add_st})"))
        }
    }
    pub fn delete() -> Result<bool, String> {
        let svc = service_cf().ok_or("CFString alloc failed")?;
        let query = base_query(&svc).ok_or("CFDictionary alloc failed")?;
        match unsafe { SecItemDelete(query.0) } {
            ERR_SEC_SUCCESS => Ok(true),
            ERR_SEC_ITEM_NOT_FOUND => Ok(false),
            st => Err(format!("SecItemDelete failed ({st})")),
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::CLAUDE_CODE_KEYCHAIN_SERVICE;
    use std::ffi::c_void;
    const CRED_TYPE_GENERIC: u32 = 1;
    const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    const ERROR_NOT_FOUND: i32 = 1168;
    #[repr(C)]
    struct CredentialW {
        flags: u32,
        cred_type: u32,
        target_name: *mut u16,
        comment: *mut u16,
        last_written: [u32; 2],
        credential_blob_size: u32,
        credential_blob: *mut u8,
        persist: u32,
        attribute_count: u32,
        attributes: *mut c_void,
        target_alias: *mut u16,
        user_name: *mut u16,
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CredentialW,
        ) -> i32;
        fn CredWriteW(credential: *const CredentialW, flags: u32) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredFree(buffer: *mut c_void);
    }
    fn target_utf16() -> Vec<u16> {
        CLAUDE_CODE_KEYCHAIN_SERVICE
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    }
    pub fn read() -> Option<Vec<u8>> {
        let target = target_utf16();
        let mut ptr: *mut CredentialW = std::ptr::null_mut();
        if unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut ptr) } == 0
            || ptr.is_null()
        {
            return None;
        }
        let bytes = unsafe {
            let c = &*ptr;
            if c.credential_blob.is_null() || c.credential_blob_size == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(c.credential_blob, c.credential_blob_size as usize)
                    .to_vec()
            }
        };
        unsafe {
            CredFree(ptr.cast());
        }
        Some(bytes)
    }
    pub fn write(data: &[u8]) -> Result<(), String> {
        let mut target = target_utf16();
        let size =
            u32::try_from(data.len()).map_err(|_| "credential blob too large".to_string())?;
        let cred = CredentialW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: target.as_mut_ptr(),
            comment: std::ptr::null_mut(),
            last_written: [0, 0],
            credential_blob_size: size,
            credential_blob: data.as_ptr().cast_mut(),
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: std::ptr::null_mut(),
            target_alias: std::ptr::null_mut(),
            user_name: std::ptr::null_mut(),
        };
        if unsafe { CredWriteW(&cred, 0) } != 0 {
            Ok(())
        } else {
            Err(format!(
                "CredWriteW failed: {}",
                std::io::Error::last_os_error()
            ))
        }
    }
    pub fn delete() -> Result<bool, String> {
        let target = target_utf16();
        if unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) } != 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_NOT_FOUND) {
            Ok(false)
        } else {
            Err(format!("CredDeleteW failed: {err}"))
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    pub fn read() -> Option<Vec<u8>> {
        None
    }
    pub fn write(_data: &[u8]) -> Result<(), String> {
        Ok(())
    }
    pub fn delete() -> Result<bool, String> {
        Ok(false)
    }
}
