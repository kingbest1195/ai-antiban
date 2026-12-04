//! Raw Win32 `wininet.dll` FFI (`INTERNET_OPTION_PER_CONNECTION_OPTION = 75`) for Windows.
//!
//! Strictly Zero-LOLBin and 0 new Cargo crates (`#[link(name = "wininet")]`).

#[cfg(target_os = "windows")]
use super::RegValue;
#[cfg(target_os = "windows")]
use super::win_per_conn::{
    INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_OPTION_REFRESH,
    INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_PER_CONN_AUTOCONFIG_URL, INTERNET_PER_CONN_FLAGS,
    PerConnSnapshot, PerConnUpdate, filter_ras_connection_names, note_wininet_self_write,
    plan_per_conn_sweep_orphaned, plan_per_conn_update_for_inet_delete,
    plan_per_conn_update_for_inet_set, sweep_orphaned_per_conn_with,
};

#[cfg(target_os = "windows")]
mod win_ffi {
    use super::*;
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr;

    const CONNECTIONS_SUBKEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetQueryOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
        ) -> i32;
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
        fn GetLastError() -> u32;
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    union PerConnOptionValue {
        dw_value: u32,
        psz_value: *mut u16,
        ft_value: FileTime,
    }

    #[repr(C)]
    struct InternetPerConnOptionW {
        dw_option: u32,
        value: PerConnOptionValue,
    }

    #[repr(C)]
    struct InternetPerConnOptionListW {
        dw_size: u32,
        psz_connection: *mut u16,
        dw_option_count: u32,
        dw_option_error: u32,
        p_options: *mut InternetPerConnOptionW,
    }

    fn to_wide_opt(s: Option<&str>) -> Option<Vec<u16>> {
        s.map(|v| v.encode_utf16().chain(core::iter::once(0)).collect())
    }

    unsafe fn read_and_free_wininet_wstr(ptr_w: *mut u16) -> Option<String> {
        if ptr_w.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < 8192 {
            if unsafe { *ptr_w.add(len) } == 0 {
                break;
            }
            len += 1;
        }
        let slice = unsafe { core::slice::from_raw_parts(ptr_w, len) };
        let text = String::from_utf16_lossy(slice);
        unsafe {
            let _ = GlobalFree(ptr_w.cast());
        }
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub(super) fn query_per_conn(connection: Option<&str>) -> Result<PerConnSnapshot, u32> {
        let mut conn_wide = to_wide_opt(connection);
        let conn_ptr = conn_wide.as_mut().map_or(ptr::null_mut(), Vec::as_mut_ptr);
        let mut options = [
            InternetPerConnOptionW {
                dw_option: INTERNET_PER_CONN_FLAGS,
                value: PerConnOptionValue { dw_value: 0 },
            },
            InternetPerConnOptionW {
                dw_option: INTERNET_PER_CONN_AUTOCONFIG_URL,
                value: PerConnOptionValue {
                    psz_value: ptr::null_mut(),
                },
            },
        ];
        let mut list = InternetPerConnOptionListW {
            dw_size: size_of::<InternetPerConnOptionListW>() as u32,
            psz_connection: conn_ptr,
            dw_option_count: options.len() as u32,
            dw_option_error: 0,
            p_options: options.as_mut_ptr(),
        };
        let mut buf_len = list.dw_size;
        let ok = unsafe {
            InternetQueryOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw mut list).cast(),
                &raw mut buf_len,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            let psz = unsafe { options[1].value.psz_value };
            if !psz.is_null() {
                unsafe {
                    let _ = GlobalFree(psz.cast());
                }
            }
            return Err(err);
        }
        let flags = unsafe { options[0].value.dw_value };
        let psz = unsafe { options[1].value.psz_value };
        let autoconfig_url = unsafe { read_and_free_wininet_wstr(psz) };
        Ok(PerConnSnapshot {
            flags,
            autoconfig_url,
        })
    }

    pub(super) fn apply_per_conn(
        connection: Option<&str>,
        update: &PerConnUpdate,
    ) -> Result<(), u32> {
        note_wininet_self_write();
        let mut conn_wide = to_wide_opt(connection);
        let conn_ptr = conn_wide.as_mut().map_or(ptr::null_mut(), Vec::as_mut_ptr);
        let mut url_wide = update.autoconfig_url.as_deref().map(|u| {
            u.encode_utf16()
                .chain(core::iter::once(0))
                .collect::<Vec<u16>>()
        });

        let mut options = Vec::with_capacity(2);
        options.push(InternetPerConnOptionW {
            dw_option: INTERNET_PER_CONN_FLAGS,
            value: PerConnOptionValue {
                dw_value: update.flags,
            },
        });
        if let Some(ref mut buf) = url_wide {
            options.push(InternetPerConnOptionW {
                dw_option: INTERNET_PER_CONN_AUTOCONFIG_URL,
                value: PerConnOptionValue {
                    psz_value: buf.as_mut_ptr(),
                },
            });
        }
        let mut list = InternetPerConnOptionListW {
            dw_size: size_of::<InternetPerConnOptionListW>() as u32,
            psz_connection: conn_ptr,
            dw_option_count: options.len() as u32,
            dw_option_error: 0,
            p_options: options.as_mut_ptr(),
        };
        let ok = unsafe {
            InternetSetOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_PER_CONNECTION_OPTION,
                (&raw mut list).cast(),
                list.dw_size,
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        refresh_wininet();
        Ok(())
    }

    pub(super) fn refresh_wininet() {
        note_wininet_self_write();
        unsafe {
            let _ = InternetSetOptionW(
                ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                ptr::null_mut(),
                0,
            );
            let _ =
                InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null_mut(), 0);
        }
        note_wininet_self_write();
    }

    pub(super) fn list_ras_connections() -> Vec<String> {
        crate::win_reg::enum_value_names(
            crate::win_reg::RootKey::HkeyCurrentUser,
            CONNECTIONS_SUBKEY,
        )
        .map(filter_ras_connection_names)
        .unwrap_or_default()
    }
}

/// Synchronizes WinINet `DefaultConnectionSettings` on `RealPlatform::set_inet`.
#[cfg(target_os = "windows")]
pub(super) fn sync_on_inet_set(name: &str, value: &RegValue) {
    note_wininet_self_write();
    if name != "AutoConfigURL" && name != "ProxyEnable" {
        return;
    }
    match win_ffi::query_per_conn(None) {
        Ok(snap) => {
            if let Some(update) = plan_per_conn_update_for_inet_set(name, value, &snap)
                && let Err(err) = win_ffi::apply_per_conn(None, &update)
            {
                crate::diagnostics::record(
                    "sysproxy:wininet",
                    &format!("InternetSetOptionW(75) set {name} failed: win32={err}"),
                );
            }
        }
        Err(err) => {
            crate::diagnostics::record(
                "sysproxy:wininet",
                &format!("InternetQueryOptionW(75) set {name} failed: win32={err}"),
            );
        }
    }
}

/// Synchronizes WinINet `DefaultConnectionSettings` (and RAS entries for `AutoConfigURL`) on
/// `RealPlatform::delete_inet`. Foreign/corporate PAC URLs are strictly preserved.
#[cfg(target_os = "windows")]
pub(super) fn sync_on_inet_delete(name: &str) {
    note_wininet_self_write();
    if name != "AutoConfigURL" && name != "ProxyEnable" {
        return;
    }
    if let Ok(snap) = win_ffi::query_per_conn(None)
        && let Some(update) = plan_per_conn_update_for_inet_delete(name, &snap)
        && let Err(err) = win_ffi::apply_per_conn(None, &update)
    {
        crate::diagnostics::record(
            "sysproxy:wininet",
            &format!("InternetSetOptionW(75) delete {name} failed: win32={err}"),
        );
    }
    if name == "AutoConfigURL" {
        for ras in win_ffi::list_ras_connections() {
            if let Ok(snap) = win_ffi::query_per_conn(Some(&ras))
                && let Some(update) = plan_per_conn_sweep_orphaned(&snap)
                && let Err(err) = win_ffi::apply_per_conn(Some(&ras), &update)
            {
                crate::diagnostics::record(
                    "sysproxy:wininet",
                    &format!("InternetSetOptionW(75) RAS cleanup failed: win32={err}"),
                );
            }
        }
    }
}

/// Sweeps any orphaned Zastava loopback `/proxy.pac` from WinINet `DefaultConnectionSettings` and
/// RAS `Connections` entries (signature-safe: foreign/corporate PACs and `ProxyServer` stay intact).
pub(crate) fn sweep_orphaned_wininet_per_conn() -> bool {
    if !crate::sysproxy::os_effects_enabled() {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        sweep_orphaned_per_conn_with(
            win_ffi::list_ras_connections,
            |conn| win_ffi::query_per_conn(conn).ok(),
            |conn, update| win_ffi::apply_per_conn(conn, update).is_ok(),
            win_ffi::refresh_wininet,
        ) > 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}
