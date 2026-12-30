use super::types::{Os, RealProbe, SystemProbe};

/// Asynchronously resolves process name owning `peer_port`.
pub async fn lookup_process_name_by_port(port: u16) -> Option<String> {
    tokio::task::spawn_blocking(move || lookup_process_name_by_port_sync(port))
        .await
        .ok()
        .flatten()
}

/// Synchronous OS-level process resolution for an established TCP port.
pub fn lookup_process_name_by_port_sync(port: u16) -> Option<String> {
    lookup_process_with(&RealProbe, Os::current(), port, std::process::id())
}

/// Resolves the process that owns `port` using `probe` (`lsof` on macOS, `ss` on Linux) or
/// native Win32 `GetExtendedTcpTable` + `QueryFullProcessImageNameW` on Windows.
/// `my_pid` (the gateway itself) is never returned.
pub fn lookup_process_with(
    probe: &dyn SystemProbe,
    os: Os,
    port: u16,
    my_pid: u32,
) -> Option<String> {
    #[cfg(target_os = "macos")]
    let resolver = super::running_apps::mac_pid_image_path;
    #[cfg(not(target_os = "macos"))]
    let resolver = |_pid: u32| -> Option<String> { None };
    lookup_process_with_pid_path(probe, os, port, my_pid, resolver)
}

/// Same as [`lookup_process_with`], accepting a PID-to-executable-path resolver for macOS so
/// tests can verify `proc_pidpath`-assisted classification deterministically.
pub(super) fn lookup_process_with_pid_path<F>(
    probe: &dyn SystemProbe,
    os: Os,
    port: u16,
    my_pid: u32,
    resolve_pid_path: F,
) -> Option<String>
where
    F: Fn(u32) -> Option<String>,
{
    match os {
        Os::Macos => {
            let filter = format!("-iTCP:{port}");
            let text = probe.run("lsof", &["-nP", "+c", "0", "-Fpcn", &filter])?;
            let (pid, cmd) = parse_lsof_owner_entry(&text, my_pid)?;
            let exe_path = pid.and_then(resolve_pid_path);
            Some(format_lookup_owner(&cmd, exe_path.as_deref()))
        }
        Os::Windows => {
            if !crate::sysproxy::os_effects_enabled() {
                return None;
            }
            let rows = crate::win_native::network::get_extended_tcp_table_ipv4().ok()?;
            resolve_windows_tcp_owner(&rows, port, my_pid, |pid| {
                crate::win_native::process::query_process_image_path(pid)
                    .ok()
                    .or_else(|| {
                        crate::win_native::process::list_processes()
                            .ok()?
                            .into_iter()
                            .find(|p| p.pid == pid)
                            .map(|p| p.exe_name)
                    })
            })
        }
        Os::Linux => {
            let text = probe.run("ss", &["-t", "-p", "-H"])?;
            parse_ss_owner(&text, port, my_pid)
        }
    }
}

/// Resolves the executable basename owning `port` from native Win32 `GetExtendedTcpTable` rows
/// and a PID-to-image-path resolver, skipping PID 0, `my_pid`, and `zastava*` executables.
pub fn resolve_windows_tcp_owner<F>(
    rows: &[crate::win_native::network::TcpOwnerRow],
    port: u16,
    my_pid: u32,
    resolve_image_path: F,
) -> Option<String>
where
    F: Fn(u32) -> Option<String>,
{
    for row in rows {
        if row.local_port != port && row.remote_port != port {
            continue;
        }
        let pid = row.owning_pid;
        if pid == 0 || pid == my_pid {
            continue;
        }
        let Some(image_path) = resolve_image_path(pid) else {
            continue;
        };
        let basename = crate::win_native::extract_exe_basename(&image_path).trim();
        if basename.is_empty()
            || basename.eq_ignore_ascii_case("zastava.exe")
            || basename.eq_ignore_ascii_case("zastava_lib.exe")
            || basename.eq_ignore_ascii_case("zastava")
        {
            continue;
        }
        return Some(basename.to_string());
    }
    None
}

fn unescape_lsof(s: &str) -> String {
    s.replace("\\x20", " ")
}

/// Picks the owner string returned by lookup: prefers the full executable path when it
/// resolves to a more accurate canonical app ID than the bare command name (e.g.
/// `Codex (Aperitif)` inside `/Applications/ChatGPT.app/`).
pub(super) fn format_lookup_owner(cmd: &str, exe_path: Option<&str>) -> String {
    if let Some(path) = exe_path
        && let Some(id) = super::catalog::classify_process_with_path(cmd, Some(path))
        && id != super::catalog::classify_process_name(cmd)
    {
        return path.to_string();
    }
    cmd.to_string()
}

/// `lsof -Fpcn` output -> `(pid, command)` of the first socket that is not the gateway itself.
pub fn parse_lsof_owner_entry(text: &str, my_pid: u32) -> Option<(Option<u32>, String)> {
    let mut current_pid: Option<u32> = None;
    let mut current_cmd: Option<String> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            current_pid = rest.trim().parse::<u32>().ok();
            current_cmd = None;
        } else if let Some(rest) = line.strip_prefix('c') {
            current_cmd = Some(unescape_lsof(rest.trim()));
        } else if line.starts_with('n')
            && let Some(cmd) = &current_cmd
        {
            let own =
                cmd.eq_ignore_ascii_case("zastava") || cmd.eq_ignore_ascii_case("zastava_lib");
            if current_pid != Some(my_pid) && !own && !cmd.is_empty() {
                return Some((current_pid, cmd.clone()));
            }
        }
    }
    None
}

/// `lsof -Fpcn` output -> first command that is not the gateway itself.
pub fn parse_lsof_owner(text: &str, my_pid: u32) -> Option<String> {
    parse_lsof_owner_entry(text, my_pid).map(|(_, cmd)| cmd)
}

/// Port of `host:port` / `[::1]:port`.
fn addr_port(addr: &str) -> Option<u16> {
    addr.rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
}

/// `netstat -ano -p tcp` -> PID of the process on `port`. The port must match exactly
/// (8899 is not 18899 / 88990); the gateway's own rows and PID 0 are skipped.
pub fn parse_netstat_pid(text: &str, port: u16, my_pid: u32) -> Option<u32> {
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 || !parts[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        let local = addr_port(parts[1]);
        let remote = addr_port(parts[2]);
        if local != Some(port) && remote != Some(port) {
            continue;
        }
        if let Ok(pid) = parts[parts.len() - 1].parse::<u32>()
            && pid != my_pid
            && pid != 0
        {
            return Some(pid);
        }
    }
    None
}

/// `tasklist /FO CSV /NH` -> image name.
pub fn parse_tasklist_name(text: &str) -> Option<String> {
    for line in text.lines() {
        let clean = line.trim();
        if clean.starts_with('"') {
            let name = clean.trim_start_matches('"').split('"').next()?;
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// `ss -t -p -H` -> process name of the socket on `port` (exact port, not the gateway itself).
pub fn parse_ss_owner(text: &str, port: u16, my_pid: u32) -> Option<String> {
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let (local, peer) = (addr_port(parts[3]), addr_port(parts[4]));
        if local != Some(port) && peer != Some(port) {
            continue;
        }
        let Some(after) = line.split("users:((\"").nth(1) else {
            continue;
        };
        let Some(name) = after.split('"').next() else {
            continue;
        };
        let pid = after
            .split("pid=")
            .nth(1)
            .and_then(|r| r.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|p| p.parse::<u32>().ok());
        if pid == Some(my_pid) || name.is_empty() {
            continue;
        }
        return Some(name.to_string());
    }
    None
}
