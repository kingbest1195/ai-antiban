use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

struct SlowSystemDnsBackend {
    system_delay: Duration,
    system_result: io::Result<Vec<SocketAddr>>,
    fallback_delay: Duration,
    fallback_result: io::Result<Vec<SocketAddr>>,
    system_calls: AtomicUsize,
    fallback_calls: AtomicUsize,
}

impl EntryDnsBackend for SlowSystemDnsBackend {
    fn system_lookup<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
        _timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        self.system_calls.fetch_add(1, Ordering::SeqCst);
        let delay = self.system_delay;
        let res = match &self.system_result {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        };
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            res
        })
    }

    fn fallback_lookup<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send + 'a>> {
        self.fallback_calls.fetch_add(1, Ordering::SeqCst);
        let delay = self.fallback_delay;
        let res = match &self.fallback_result {
            Ok(v) => Ok(v.clone()),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        };
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            res
        })
    }
}

fn test_entry(host: &str) -> Entry {
    Entry {
        proto: super::super::EntryProto::Socks5,
        host: host.into(),
        port: 443,
        username: None,
        password: None,
        sni: None,
    }
}

#[tokio::test(start_paused = true)]
async fn hedged_dns_races_fallback_after_800ms_and_finishes_under_1500ms_when_system_hangs_8s() {
    let fallback_addr: SocketAddr = "185.10.20.88:443".parse().unwrap();
    let backend = SlowSystemDnsBackend {
        system_delay: Duration::from_secs(8),
        system_result: Ok(vec!["185.10.20.77:443".parse().unwrap()]),
        fallback_delay: Duration::from_millis(120),
        fallback_result: Ok(vec![fallback_addr]),
        system_calls: AtomicUsize::new(0),
        fallback_calls: AtomicUsize::new(0),
    };
    let cache = EntryDnsCache::default();
    let started = tokio::time::Instant::now();
    let res = resolve_entry_checked_with(
        &test_entry("hung-8s.example.test"),
        false,
        8899,
        &backend,
        &cache,
        false,
        false,
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(res, vec![fallback_addr]);
    assert_eq!(backend.system_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.fallback_calls.load(Ordering::SeqCst), 1);
    assert!(
        elapsed >= Duration::from_millis(800) && elapsed < Duration::from_millis(1500),
        "expected hedged resolution in [800ms, 1500ms), got {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn hedged_dns_returns_system_dns_if_it_finishes_before_slower_fallback() {
    let sys_addr: SocketAddr = "185.10.20.77:443".parse().unwrap();
    let backend = SlowSystemDnsBackend {
        system_delay: Duration::from_millis(850),
        system_result: Ok(vec![sys_addr]),
        fallback_delay: Duration::from_millis(400),
        fallback_result: Ok(vec!["185.10.20.88:443".parse().unwrap()]),
        system_calls: AtomicUsize::new(0),
        fallback_calls: AtomicUsize::new(0),
    };
    let cache = EntryDnsCache::default();
    let started = tokio::time::Instant::now();
    let res = resolve_entry_checked_with(
        &test_entry("sys-beats-fb.example.test"),
        false,
        8899,
        &backend,
        &cache,
        false,
        false,
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();

    assert_eq!(res, vec![sys_addr]);
    assert_eq!(backend.system_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.fallback_calls.load(Ordering::SeqCst), 1);
    assert_eq!(elapsed, Duration::from_millis(850));
}

#[tokio::test(start_paused = true)]
async fn hedged_dns_does_not_launch_fallback_when_system_dns_succeeds_within_800ms() {
    let sys_addr: SocketAddr = "185.10.20.79:443".parse().unwrap();
    let backend = SlowSystemDnsBackend {
        system_delay: Duration::from_millis(150),
        system_result: Ok(vec![sys_addr]),
        fallback_delay: Duration::from_millis(50),
        fallback_result: Ok(vec!["185.10.20.88:443".parse().unwrap()]),
        system_calls: AtomicUsize::new(0),
        fallback_calls: AtomicUsize::new(0),
    };
    let cache = EntryDnsCache::default();
    let res = resolve_entry_checked_with(
        &test_entry("fast-sys.example.test"),
        false,
        8899,
        &backend,
        &cache,
        false,
        false,
    )
    .await
    .unwrap();

    assert_eq!(res, vec![sys_addr]);
    assert_eq!(backend.system_calls.load(Ordering::SeqCst), 1);
    assert_eq!(backend.fallback_calls.load(Ordering::SeqCst), 0);
}
