//! Windows native Zero-LOLBin sleep/wake (`HWND_MESSAGE` + `WM_POWERBROADCAST`),
//! IP interface change (`NotifyIpInterfaceChange`), and WinINet registry watcher
//! (`RegNotifyChangeKeyValue`) using the `windows` Win32 API crate only.

use std::ffi::c_void;
use std::sync::Arc;

use tokio::sync::mpsc;
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT, NO_ERROR, WAIT_OBJECT_0, WPARAM,
};
use windows::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, NotifyIpInterfaceChange,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_NOTIFY, REG_NOTIFY_CHANGE_LAST_SET, RegCloseKey,
    RegNotifyChangeKeyValue, RegOpenKeyExW,
};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GWLP_USERDATA, GetMessageW,
    GetWindowLongPtrW, HWND_MESSAGE, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND,
    PBT_APMSUSPEND, RegisterClassExW, SetWindowLongPtrW, TranslateMessage, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_NCDESTROY, WM_POWERBROADCAST, WNDCLASSEXW,
};
use windows::core::PCWSTR;

use super::PowerEvent;

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe extern "system" fn power_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_POWERBROADCAST => {
            let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) }
                as *const mpsc::UnboundedSender<PowerEvent>;
            if !ptr.is_null() {
                let tx = unsafe { &*ptr };
                match wparam.0 as u32 {
                    PBT_APMSUSPEND => {
                        let _ = tx.send(PowerEvent::WillSleep);
                    }
                    PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => {
                        let _ = tx.send(PowerEvent::DidWake);
                    }
                    _ => {}
                }
            }
            LRESULT(1)
        }
        WM_NCDESTROY => {
            let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) }
                as *const mpsc::UnboundedSender<PowerEvent>;
            if !ptr.is_null() {
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    drop(Arc::from_raw(ptr));
                }
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

unsafe extern "system" fn ip_interface_change_cb(
    caller_context: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notification_type: MIB_NOTIFICATION_TYPE,
) {
    if caller_context.is_null() {
        return;
    }
    let tx = unsafe { &*(caller_context as *const mpsc::UnboundedSender<PowerEvent>) };
    let _ = tx.send(PowerEvent::NetworkChanged);
}

fn spawn_message_and_ip_monitor(tx: mpsc::UnboundedSender<PowerEvent>) {
    let _ = std::thread::Builder::new()
        .name("zastava-win-power".to_string())
        .spawn(move || {
            let ip_ctx = Box::into_raw(Box::new(tx.clone()));
            let mut ip_handle = HANDLE::default();
            let ip_status = unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(ip_interface_change_cb),
                    Some(ip_ctx.cast()),
                    false,
                    &mut ip_handle,
                )
            };
            if ip_status != NO_ERROR {
                unsafe { drop(Box::from_raw(ip_ctx)) };
                ip_handle = HANDLE::default();
            }

            let hinstance: HINSTANCE = unsafe { GetModuleHandleW(PCWSTR::null()) }
                .map(|m| HINSTANCE(m.0))
                .unwrap_or_default();
            let class_name = to_wide("ZastavaPowerMessageWindow");
            let wnd_name = to_wide("ZastavaPowerMsg");
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(power_wnd_proc),
                hInstance: hinstance,
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            unsafe {
                let _ = RegisterClassExW(&wc);
            }

            let hwnd = unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    PCWSTR(class_name.as_ptr()),
                    PCWSTR(wnd_name.as_ptr()),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    Some(hinstance),
                    None,
                )
            };
            match hwnd {
                Ok(hwnd) => {
                    let tx_ptr = Arc::into_raw(Arc::new(tx));
                    unsafe {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, tx_ptr as isize);
                    }
                    let mut msg = MSG::default();
                    loop {
                        let ret = unsafe { GetMessageW(&mut msg, None, 0, 0) };
                        if ret.0 <= 0 {
                            break;
                        }
                        if crate::startup::is_shutting_down_global() {
                            break;
                        }
                        unsafe {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }
                    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) }
                        as *const mpsc::UnboundedSender<PowerEvent>;
                    if !ptr.is_null() {
                        unsafe {
                            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                            drop(Arc::from_raw(ptr));
                        }
                    }
                }
                Err(_) => {
                    crate::diagnostics::record_startup(
                        "power",
                        "CreateWindowExW_HWND_MESSAGE_failed_clock_jump_fallback_active",
                    );
                }
            }

            if !ip_handle.is_invalid() {
                unsafe {
                    let _ = CancelMibChangeNotify2(ip_handle);
                    drop(Box::from_raw(ip_ctx));
                }
            }
        });
}

fn spawn_internet_settings_reg_watcher(tx: mpsc::UnboundedSender<PowerEvent>) {
    let _ = std::thread::Builder::new()
        .name("zastava-win-reg-watch".to_string())
        .spawn(move || {
            let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
            let mut hkey = HKEY::default();
            let open_err = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(subkey.as_ptr()),
                    None,
                    KEY_NOTIFY,
                    &mut hkey,
                )
            };
            if open_err != NO_ERROR {
                return;
            }
            let Ok(event) = (unsafe { CreateEventW(None, false, false, None) }) else {
                unsafe {
                    let _ = RegCloseKey(hkey);
                }
                return;
            };

            loop {
                if crate::startup::is_shutting_down_global() {
                    break;
                }
                let reg_err = unsafe {
                    RegNotifyChangeKeyValue(
                        hkey,
                        false,
                        REG_NOTIFY_CHANGE_LAST_SET,
                        Some(event),
                        true,
                    )
                };
                if reg_err != NO_ERROR {
                    break;
                }
                loop {
                    if crate::startup::is_shutting_down_global() {
                        unsafe {
                            let _ = CloseHandle(event);
                            let _ = RegCloseKey(hkey);
                        }
                        return;
                    }
                    let wait = unsafe { WaitForSingleObject(event, 2000) };
                    if wait == WAIT_OBJECT_0 {
                        if !crate::sysproxy::platform::is_wininet_self_write_recent() {
                            let _ = tx.send(PowerEvent::SysproxyChanged);
                        }
                        break;
                    }
                }
            }

            unsafe {
                let _ = CloseHandle(event);
                let _ = RegCloseKey(hkey);
            }
        });
}

pub(super) fn spawn_windows_power_monitor(tx: mpsc::UnboundedSender<PowerEvent>) {
    spawn_message_and_ip_monitor(tx.clone());
    spawn_internet_settings_reg_watcher(tx);
}
