mod device;
mod engine;
mod packet;
mod socks5;
mod tcp;
mod udp;

use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread::JoinHandle;
use std::time::Instant;

use tokio::sync::{mpsc, watch};
use tokio::task::LocalSet;

use crate::engine::run_engine;
use crate::packet::{family_for_packet, resolve_ip_version};

const DEFAULT_MTU: usize = 1400;
const PACKET_CHANNEL_CAPACITY: usize = 8192;
const DROP_LOG_INTERVAL_MS: u64 = 5_000;

fn monotonic_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    start.elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn record_dropped_packet(dropped: &AtomicU64, last_log_ms: &AtomicU64, now_ms: u64) -> (u64, bool) {
    let total = dropped.fetch_add(1, Ordering::Relaxed) + 1;
    let prev = last_log_ms.load(Ordering::Relaxed);
    if total == 1 || now_ms.saturating_sub(prev) >= DROP_LOG_INTERVAL_MS {
        let should_log = last_log_ms
            .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok();
        return (total, should_log);
    }
    (total, false)
}

pub type ZastavaTunWriteCallback =
    Option<unsafe extern "C" fn(user_ctx: *mut c_void, data: *const u8, len: usize, family: i32)>;

#[derive(Clone)]
pub struct WriteSink {
    cb: unsafe extern "C" fn(user_ctx: *mut c_void, data: *const u8, len: usize, family: i32),
    user_ctx: usize,
}

impl WriteSink {
    pub fn send(&self, data: &[u8]) {
        let Some(family) = family_for_packet(data) else {
            return;
        };
        unsafe {
            (self.cb)(
                self.user_ctx as *mut c_void,
                data.as_ptr(),
                data.len(),
                family,
            );
        }
    }
}

pub struct TunHandle {
    packet_tx: mpsc::Sender<Vec<u8>>,
    shutdown_tx: watch::Sender<bool>,
    dropped_packets: AtomicU64,
    last_drop_log_ms: AtomicU64,
    thread: Option<JoinHandle<()>>,
}

/// Starts the background tun2socks engine and returns an opaque handle.
///
/// # Safety
/// - `write_cb` must remain valid and thread-safe for the lifetime of the returned handle
///   until `zastava_tun_stop` returns.
/// - `user_ctx` (if non-null) must remain valid across all `write_cb` invocations.
#[no_mangle]
pub unsafe extern "C" fn zastava_tun_start(
    mixed_port: u16,
    dns_port: u16,
    mtu: u16,
    write_cb: ZastavaTunWriteCallback,
    user_ctx: *mut c_void,
) -> *mut c_void {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let cb = write_cb?;
        if mixed_port == 0 {
            return None;
        }
        let effective_mtu = if mtu == 0 { DEFAULT_MTU } else { mtu as usize };
        let sink = WriteSink {
            cb,
            user_ctx: user_ctx as usize,
        };

        let (packet_tx, packet_rx) = mpsc::channel(PACKET_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let thread = std::thread::Builder::new()
            .name("zastava-tun2socks".to_string())
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let local = LocalSet::new();
                local.block_on(&rt, async move {
                    run_engine(
                        mixed_port,
                        dns_port,
                        effective_mtu,
                        sink,
                        packet_rx,
                        shutdown_rx,
                    )
                    .await;
                });
            })
            .ok()?;

        let handle = Box::new(TunHandle {
            packet_tx,
            shutdown_tx,
            dropped_packets: AtomicU64::new(0),
            last_drop_log_ms: AtomicU64::new(0),
            thread: Some(thread),
        });
        Some(Box::into_raw(handle) as *mut c_void)
    }));

    result.ok().flatten().unwrap_or(std::ptr::null_mut())
}

/// Pushes a raw L3 IPv4/IPv6 packet into the tun2socks engine.
///
/// # Safety
/// - `handle` must be null or a live pointer returned by `zastava_tun_start` that has not yet
///   been passed to `zastava_tun_stop`.
/// - When `data` is non-null, it must point to at least `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn zastava_tun_push_packet(
    handle: *mut c_void,
    data: *const u8,
    len: usize,
    family: i32,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || data.is_null() || len == 0 || len > 65535 {
            return;
        }
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        if resolve_ip_version(family, slice).is_none() {
            return;
        }
        let tun = unsafe { &*(handle as *const TunHandle) };
        if tun.packet_tx.try_send(slice.to_vec()).is_err() {
            let (total, should_log) =
                record_dropped_packet(&tun.dropped_packets, &tun.last_drop_log_ms, monotonic_ms());
            if should_log {
                eprintln!("[zastava-tun2socks] warning: dropped {total} packets (channel full)");
            }
        }
    }));
}

/// Stops the tun2socks engine, joins its background thread, and frees the handle.
///
/// # Safety
/// - `handle` must be null or a live pointer returned by `zastava_tun_start`, and must not be
///   used concurrently or again after calling this function.
#[no_mangle]
pub unsafe extern "C" fn zastava_tun_stop(handle: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        let mut tun = unsafe { Box::from_raw(handle as *mut TunHandle) };
        let _ = tun.shutdown_tx.send(true);
        if let Some(thread) = tun.thread.take() {
            let _ = thread.join();
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_h3_targets() {
        assert_eq!(DEFAULT_MTU, 1400);
        assert!(PACKET_CHANNEL_CAPACITY >= 8192);
    }

    #[test]
    fn record_dropped_packet_counts_and_rate_limits_logs() {
        let dropped = AtomicU64::new(0);
        let last_log = AtomicU64::new(0);

        assert_eq!(record_dropped_packet(&dropped, &last_log, 100), (1, true));
        assert_eq!(record_dropped_packet(&dropped, &last_log, 150), (2, false));
        assert_eq!(
            record_dropped_packet(&dropped, &last_log, 5_099),
            (3, false)
        );
        assert_eq!(record_dropped_packet(&dropped, &last_log, 5_100), (4, true));
        assert_eq!(dropped.load(Ordering::Relaxed), 4);
    }
}
