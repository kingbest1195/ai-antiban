//! Loopback-only Clean Room browser pre-flight verification tab (`/zastava-preflight`).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::clean_room::sandbox_prefs::accept_languages_for_country;
use crate::core::country::{country_name_ru, normalize_country_code};
use crate::proxy::http_forward::split_authority;
use crate::routing::{DIRECT_ROUTE_ID, RouteSelection};

use super::ProxyServer;
use super::responses::{is_absolute_http_target, send_forbidden};

const PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const COUNTRY_TZ: &[(&str, &str)] = &[
    ("US", "America/New_York"),
    ("GB", "Europe/London"),
    ("DE", "Europe/Berlin"),
    ("NL", "Europe/Amsterdam"),
    ("FR", "Europe/Paris"),
    ("FI", "Europe/Helsinki"),
    ("SE", "Europe/Stockholm"),
    ("PL", "Europe/Warsaw"),
    ("CH", "Europe/Zurich"),
    ("AT", "Europe/Vienna"),
    ("TR", "Europe/Istanbul"),
    ("SG", "Asia/Singapore"),
    ("JP", "Asia/Tokyo"),
    ("KR", "Asia/Seoul"),
    ("CA", "America/Toronto"),
    ("AU", "Australia/Sydney"),
    ("KZ", "Asia/Almaty"),
    ("AM", "Asia/Yerevan"),
    ("GE", "Asia/Tbilisi"),
];

pub(super) fn sanitize_https_target(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let host = s
        .strip_prefix("https://")?
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    (!host.is_empty() && !host.contains('@')).then(|| s.to_string())
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (percent_decode(k) == key).then(|| percent_decode(v))
    })
}

fn extract_path_and_query(server: &ProxyServer, target: &str) -> Option<String> {
    let raw = if is_absolute_http_target(target) {
        let rest = &target[7..];
        let (authority, path) = rest
            .find('/')
            .map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
        let (host, port) = split_authority(authority)?;
        if port.unwrap_or(80) != server.bound_addr.port() {
            return None;
        }
        let is_local = host == "localhost"
            || host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback() || ip == server.bound_addr.ip());
        if !is_local {
            return None;
        }
        path.to_string()
    } else {
        target.to_string()
    };
    let path_only = raw.split('?').next().unwrap_or("");
    matches!(
        path_only,
        "/zastava-preflight" | "/zastava-preflight/probe.json"
    )
    .then_some(raw)
}

fn is_valid_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && matches!(port_str.parse::<u16>(), Ok(1..=65535))
}

fn is_allowed_loopback_host_header(raw_host: &str) -> bool {
    let val = raw_host.trim();
    if val.is_empty() || val.contains('@') || val.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if let Some(rest) = val.strip_prefix("[::1]") {
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_port);
    }
    let (host, port_opt) = match val.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (val, None),
    };
    (host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost"))
        && port_opt.is_none_or(is_valid_port)
}

fn extract_single_host_header(request_str: &str) -> Option<&str> {
    let mut host: Option<&str> = None;
    for line in request_str.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("host")
        {
            if host.is_some() {
                return None;
            }
            host = Some(value.trim());
        }
    }
    host
}

pub(super) async fn maybe_handle(
    server: &ProxyServer,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    method: &str,
    target: &str,
    request_str: &str,
) -> Option<Result<(), std::io::Error>> {
    if method != "GET" {
        return None;
    }
    let rel = extract_path_and_query(server, target)?;
    if !client_addr.ip().is_loopback() {
        return Some(send_forbidden(client, "Preflight check is loopback-only.").await);
    }
    if !is_absolute_http_target(target)
        && !extract_single_host_header(request_str).is_some_and(is_allowed_loopback_host_header)
    {
        return Some(send_forbidden(client, "Invalid Host header for preflight check.").await);
    }
    let (path, query) = rel.split_once('?').unwrap_or((&rel, ""));
    let profile_id = parse_query_param(query, "profile");
    let target_url = sanitize_https_target(parse_query_param(query, "target").as_deref());
    if path == "/zastava-preflight/probe.json" {
        Some(send_probe_json(server, client, profile_id.as_deref(), target_url).await)
    } else {
        Some(send_preflight_html(client, profile_id.as_deref(), target_url.as_deref()).await)
    }
}

async fn write_http_response(
    client: &mut TcpStream,
    content_type: &str,
    body: &str,
) -> Result<(), std::io::Error> {
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(header.as_bytes()).await?;
    client.write_all(body.as_bytes()).await?;
    client.flush().await
}

async fn send_probe_json(
    server: &ProxyServer,
    client: &mut TcpStream,
    profile_id: Option<&str>,
    target_url: Option<String>,
) -> Result<(), std::io::Error> {
    let killswitch_active = server.guard.is_manual_killswitch();
    let st = server.state.get_data().await;
    let profile = profile_id.and_then(|pid| st.clean_room.profiles.iter().find(|p| p.id == pid));
    let selection = if server.is_alias {
        server.resolve_alias_selection().await
    } else {
        match profile.and_then(|p| p.bound_route_id.as_deref()) {
            Some(rid) if rid != DIRECT_ROUTE_ID => {
                Ok(st.routes.iter().find(|r| r.id == rid).map_or_else(
                    || RouteSelection::Missing(rid.to_string()),
                    |r| RouteSelection::Route(r.clone()),
                ))
            }
            _ => Ok(RouteSelection::Direct),
        }
    };
    let (route_label, route_ok, route_opt, route_country) = match selection {
        Ok(RouteSelection::Route(r)) => (r.label.clone(), true, Some(r.clone()), r.country),
        Ok(RouteSelection::Direct) => ("Через ваш VPN (без ключа)".into(), true, None, None),
        Ok(RouteSelection::Missing(id)) => (format!("Маршрут «{id}» не найден"), false, None, None),
        Ok(RouteSelection::Invalid(why)) => (format!("Ошибка маршрута: {why}"), false, None, None),
        Err((reason, _)) => (reason.message_ru().to_string(), false, None, None),
    };
    let proxy_active = route_ok && !killswitch_active;
    let live_tele = if proxy_active {
        tokio::time::timeout(
            PROBE_TIMEOUT,
            server
                .auditor
                .resolver
                .resolve_with_route(false, route_opt.as_ref()),
        )
        .await
        .ok()
        .and_then(Result::ok)
    } else {
        None
    };
    let cached_tele = if live_tele.is_none() && proxy_active {
        match route_opt.as_ref() {
            Some(r) => {
                server
                    .auditor
                    .resolver
                    .last_known_telemetry_for_route(r)
                    .await
            }
            None => server.auditor.resolver.last_known_direct_telemetry().await,
        }
    } else {
        None
    };
    let tele = live_tele.as_ref().or(cached_tele.as_ref());
    let ip = tele
        .map(|t| t.ip.clone())
        .or_else(|| profile.and_then(|p| p.last_exit_ip.clone()));
    let country_code = tele
        .map(|t| normalize_country_code(&t.country_code))
        .filter(|c| !c.is_empty())
        .or_else(|| {
            route_country
                .as_deref()
                .map(normalize_country_code)
                .filter(|c| !c.is_empty())
        })
        .or_else(|| {
            profile
                .and_then(|p| p.last_exit_country.as_deref())
                .map(normalize_country_code)
                .filter(|c| !c.is_empty())
        });
    let country_name = country_code
        .as_deref()
        .and_then(country_name_ru)
        .map(str::to_string);
    let expected_timezone = tele
        .and_then(|t| t.timezone.clone())
        .filter(|tz| !tz.trim().is_empty())
        .or_else(|| {
            country_code.as_deref().and_then(|cc| {
                COUNTRY_TZ
                    .iter()
                    .find(|(c, _)| *c == cc)
                    .map(|(_, t)| (*t).to_string())
            })
        });
    let expected_lang = accept_languages_for_country(country_code.as_deref())
        .split(',')
        .next()
        .unwrap_or("en-US")
        .to_string();
    let live_verified = live_tele.is_some();
    let payload = json!({
        "ok": proxy_active && !killswitch_active && live_verified && ip.is_some(),
        "live_verified": live_verified,
        "ip": ip, "country_code": country_code, "country_name": country_name,
        "expected_timezone": expected_timezone, "expected_lang": expected_lang,
        "route_label": route_label, "proxy_active": proxy_active, "killswitch_active": killswitch_active,
        "profile_name": profile.map(|p| p.label.clone()), "target_url": target_url,
    });
    write_http_response(
        client,
        "application/json; charset=utf-8",
        &payload.to_string(),
    )
    .await
}

async fn send_preflight_html(
    client: &mut TcpStream,
    profile_id: Option<&str>,
    target_url: Option<&str>,
) -> Result<(), std::io::Error> {
    let cfg_json = json!({ "profile": profile_id, "target": target_url })
        .to_string()
        .replace("</", "<\\/");
    write_http_response(
        client,
        "text/html; charset=utf-8",
        &PREFLIGHT_HTML.replace("__ZASTAVA_CFG__", &cfg_json),
    )
    .await
}

const PREFLIGHT_HTML: &str = include_str!("preflight_page.html");

#[cfg(test)]
#[path = "preflight_page_tests.rs"]
mod tests;
