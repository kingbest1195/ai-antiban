//! macOS native sleep/wake (`IORegisterForSystemPower`) and network config
//! (`SCDynamicStoreCreate`) observers on a dedicated `CFRunLoop` thread.

use std::ffi::{CString, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::sync::mpsc;

use super::PowerEvent;

const K_IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
const K_IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
const K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

type IoConnect = u32;
type IoObject = u32;
type IoReturn = i32;
type IoServiceInterestCallback = unsafe extern "C" fn(*mut c_void, u32, u32, *mut c_void);
type ScDynamicStoreCallBack = unsafe extern "C" fn(*const c_void, *const c_void, *mut c_void);

#[repr(C)]
struct ScDynamicStoreContext {
    version: isize,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(
        refcon: *mut c_void,
        the_port_ref: *mut *mut c_void,
        callback: IoServiceInterestCallback,
        notifier: *mut IoObject,
    ) -> IoConnect;
    fn IONotificationPortGetRunLoopSource(notify: *mut c_void) -> *mut c_void;
    fn IOAllowPowerChange(kernel_port: IoConnect, notification_id: isize) -> IoReturn;
    fn IODeregisterForSystemPower(notifier: *mut IoObject) -> IoReturn;
    fn IONotificationPortDestroy(notify: *mut c_void);
}

#[repr(C)]
struct CFArrayCallBacks {
    _opaque: [usize; 5],
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: *const c_void;
    static kCFTypeArrayCallBacks: CFArrayCallBacks;
    fn CFRunLoopGetCurrent() -> *mut c_void;
    fn CFRunLoopAddSource(rl: *mut c_void, source: *mut c_void, mode: *const c_void);
    fn CFRunLoopRun();
    fn CFStringCreateWithCString(
        alloc: *const c_void,
        c_str: *const c_char,
        encoding: u32,
    ) -> *const c_void;
    fn CFArrayCreate(
        alloc: *const c_void,
        values: *const *const c_void,
        num_values: isize,
        callbacks: *const CFArrayCallBacks,
    ) -> *const c_void;
    fn CFRelease(cf: *const c_void);
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: *const c_void,
        name: *const c_void,
        callout: Option<ScDynamicStoreCallBack>,
        context: *mut ScDynamicStoreContext,
    ) -> *const c_void;
    fn SCDynamicStoreSetNotificationKeys(
        store: *const c_void,
        keys: *const c_void,
        patterns: *const c_void,
    ) -> u8;
    fn SCDynamicStoreCreateRunLoopSource(
        allocator: *const c_void,
        store: *const c_void,
        order: isize,
    ) -> *mut c_void;
}

struct MacCallbackCtx {
    tx: mpsc::UnboundedSender<PowerEvent>,
    root_port: AtomicU32,
}

unsafe extern "C" fn io_power_callback(
    refcon: *mut c_void,
    _service: u32,
    message_type: u32,
    message_argument: *mut c_void,
) {
    if refcon.is_null() {
        return;
    }
    let ctx = unsafe { &*(refcon as *const MacCallbackCtx) };
    let port = ctx.root_port.load(Ordering::Acquire);
    match message_type {
        K_IO_MESSAGE_CAN_SYSTEM_SLEEP => {
            if port != 0 {
                unsafe {
                    let _ = IOAllowPowerChange(port, message_argument as isize);
                }
            }
        }
        K_IO_MESSAGE_SYSTEM_WILL_SLEEP => {
            let _ = ctx.tx.send(PowerEvent::WillSleep);
            if port != 0 {
                unsafe {
                    let _ = IOAllowPowerChange(port, message_argument as isize);
                }
            }
        }
        K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON => {
            let _ = ctx.tx.send(PowerEvent::DidWake);
        }
        _ => {}
    }
}

unsafe extern "C" fn sc_network_callback(
    _store: *const c_void,
    _changed_keys: *const c_void,
    info: *mut c_void,
) {
    if info.is_null() {
        return;
    }
    let ctx = unsafe { &*(info as *const MacCallbackCtx) };
    let _ = ctx.tx.send(PowerEvent::NetworkChanged);
}

fn cf_string(s: &str) -> *const c_void {
    let Ok(cstr) = CString::new(s) else {
        return ptr::null();
    };
    unsafe { CFStringCreateWithCString(ptr::null(), cstr.as_ptr(), K_CF_STRING_ENCODING_UTF8) }
}

unsafe fn register_sc_dynamic_store(
    run_loop: *mut c_void,
    ctx_ptr: *mut MacCallbackCtx,
) -> *const c_void {
    let name = cf_string("io.zastava.desktop.power_network_watch");
    if name.is_null() {
        return ptr::null();
    }
    let mut sc_ctx = ScDynamicStoreContext {
        version: 0,
        info: ctx_ptr.cast(),
        retain: None,
        release: None,
        copy_description: None,
    };
    let store = unsafe {
        SCDynamicStoreCreate(
            ptr::null(),
            name,
            Some(sc_network_callback),
            &mut sc_ctx as *mut ScDynamicStoreContext,
        )
    };
    unsafe { CFRelease(name) };
    if store.is_null() {
        return ptr::null();
    }

    let key_strs = [
        "State:/Network/Global/IPv4",
        "State:/Network/Global/IPv6",
        "State:/Network/Global/DNS",
    ];
    let cf_keys: Vec<*const c_void> = key_strs.iter().map(|k| cf_string(k)).collect();
    if cf_keys.iter().all(|k| !k.is_null()) {
        let arr = unsafe {
            CFArrayCreate(
                ptr::null(),
                cf_keys.as_ptr(),
                cf_keys.len() as isize,
                &raw const kCFTypeArrayCallBacks,
            )
        };
        if !arr.is_null() {
            unsafe {
                let _ = SCDynamicStoreSetNotificationKeys(store, arr, ptr::null());
                CFRelease(arr);
            }
        }
    }
    for k in cf_keys {
        if !k.is_null() {
            unsafe { CFRelease(k) };
        }
    }

    let source = unsafe { SCDynamicStoreCreateRunLoopSource(ptr::null(), store, 0) };
    if !source.is_null() {
        unsafe {
            CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode);
            CFRelease(source.cast());
        }
    }
    store
}

pub(super) fn spawn_macos_power_monitor(tx: mpsc::UnboundedSender<PowerEvent>) {
    let _ = std::thread::Builder::new()
        .name("zastava-macos-power".to_string())
        .spawn(move || {
            let ctx = Box::new(MacCallbackCtx {
                tx,
                root_port: AtomicU32::new(0),
            });
            let ctx_ptr = Box::into_raw(ctx);

            let mut notify_port: *mut c_void = ptr::null_mut();
            let mut notifier: IoObject = 0;
            let root_port = unsafe {
                IORegisterForSystemPower(
                    ctx_ptr.cast(),
                    &mut notify_port,
                    io_power_callback,
                    &mut notifier,
                )
            };
            if root_port != 0 {
                unsafe {
                    (*ctx_ptr).root_port.store(root_port, Ordering::Release);
                }
            }

            let run_loop = unsafe { CFRunLoopGetCurrent() };
            if root_port != 0 && !notify_port.is_null() {
                let power_src = unsafe { IONotificationPortGetRunLoopSource(notify_port) };
                if !power_src.is_null() {
                    unsafe {
                        CFRunLoopAddSource(run_loop, power_src, kCFRunLoopDefaultMode);
                    }
                }
            } else {
                crate::diagnostics::record_startup(
                    "power",
                    "IORegisterForSystemPower_failed_clock_jump_fallback_active",
                );
            }

            let store = unsafe { register_sc_dynamic_store(run_loop, ctx_ptr) };

            unsafe {
                CFRunLoopRun();
            }

            if !store.is_null() {
                unsafe { CFRelease(store) };
            }
            if notifier != 0 {
                unsafe {
                    let _ = IODeregisterForSystemPower(&mut notifier);
                }
            }
            if !notify_port.is_null() {
                unsafe { IONotificationPortDestroy(notify_port) };
            }
            unsafe {
                drop(Box::from_raw(ctx_ptr));
            }
        });
}
