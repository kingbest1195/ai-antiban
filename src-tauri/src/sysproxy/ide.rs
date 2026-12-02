//! VS Code / Cursor / Windsurf / VSCodium / Antigravity `settings.json` handling (JSONC-safe).
//!
//! Zastava owns individual keys of the file, nothing else: every key goes through the ownership
//! journal (baseline -> intent -> point edit), the rest of the file is never rewritten. See
//! [`apply_settings_keys`] for the shared machinery that Claude Code / Gemini CLI settings use too.

use super::fs::Fs;
use super::journal::{Journal, ReportItem, Resource, Value};
use super::jsonc;
use super::platform::Platform;
use super::{FileCtx, NO_PROXY_VALUE};
use std::path::Path;

fn is_trailing_comma(chars: &[char], idx: usize) -> bool {
    let mut k = idx + 1;
    while k < chars.len() && chars[k].is_whitespace() {
        k += 1;
    }
    k < chars.len() && matches!(chars[k], '}' | ']')
}

/// Strips `//` and `/* */` comments outside JSON string literals and removes trailing commas
/// so VS Code `settings.json` (JSONC) can be safely parsed by `serde_json`.
pub fn sanitize_jsonc(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let (mut i, mut in_str) = (0, false);
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if c == '"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
        } else if c == '/' && chars.get(i + 1) == Some(&'/') {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        } else if c == '/' && chars.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        } else {
            out.push(c);
        }
        i += 1;
    }
    let chars2: Vec<char> = out.chars().collect();
    let mut final_out = String::with_capacity(out.len());
    let (mut j, mut in_s) = (0, false);
    while j < chars2.len() {
        let c = chars2[j];
        if in_s {
            final_out.push(c);
            if c == '\\' && j + 1 < chars2.len() {
                j += 1;
                final_out.push(chars2[j]);
            } else if c == '"' {
                in_s = false;
            }
        } else if c == '"' {
            in_s = true;
            final_out.push(c);
        } else if !(c == ',' && is_trailing_comma(&chars2, j)) {
            final_out.push(c);
        }
        j += 1;
    }
    final_out
}

/// The key of the integrated terminal environment on this OS.
pub(super) fn ide_env_key() -> &'static str {
    if cfg!(target_os = "macos") {
        "terminal.integrated.env.osx"
    } else if cfg!(target_os = "windows") {
        "terminal.integrated.env.windows"
    } else {
        "terminal.integrated.env.linux"
    }
}

/// All three terminal environment keys (the file may be shared between machines).
pub(super) const IDE_ENV_KEYS: [&str; 3] = [
    "terminal.integrated.env.osx",
    "terminal.integrated.env.windows",
    "terminal.integrated.env.linux",
];

/// Names of the proxy variables Zastava writes into an `env` object.
pub(super) const PROXY_VARS: [&str; 9] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "NODE_USE_ENV_PROXY",
];

/// Loopback exclusions ensured in IDE `http.noProxy` alongside `http.proxySupport: "override"`.
pub(super) const IDE_LOOPBACK_NO_PROXY: [&str; 7] = [
    "localhost",
    "127.0.0.1",
    "127.0.0.0/8",
    "::1",
    "[::1]",
    ".localhost",
    "*.localhost",
];

/// Names of the timezone / locale variables, written only while a timezone is synced. `LC_ALL` is
/// never among them: it overrides every other `LC_*` and breaks Ruby / Homebrew.
pub(super) const TZ_VARS: [&str; 3] = ["TZ", "LANG", "LC_TIME"];

/// Leftovers that may be removed: [`TZ_VARS`] plus the `LC_ALL` that 2.0.0 (and early 2.1 builds)
/// wrote. Only ever used to give a recorded key back or to clean by signature, never to write.
pub(super) const TZ_VARS_REMOVABLE: [&str; 4] = ["TZ", "LANG", "LC_TIME", "LC_ALL"];

/// JSON text of a string value, exactly as it is written into the file.
pub(super) fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// One key Zastava owns: its path inside the file (outermost key first) and the JSON text.
pub(super) struct KeySpec {
    pub path: Vec<String>,
    pub raw: String,
}

impl KeySpec {
    pub fn new(path: &[&str], value: &str) -> Self {
        Self::raw(path, json_str(value))
    }

    pub fn raw(path: &[&str], raw: String) -> Self {
        Self {
            path: path.iter().map(|s| s.to_string()).collect(),
            raw,
        }
    }
}

/// The bare file Zastava creates when a settings file does not exist yet.
const NEW_JSON_FILE: &str = "{}\n";

fn key_res(file: &str, path: &[String]) -> Resource {
    Resource::JsonKey {
        file: file.to_string(),
        path: path.to_vec(),
    }
}

fn object_res(file: &str, path: &[String]) -> Resource {
    Resource::JsonObject {
        file: file.to_string(),
        path: path.to_vec(),
    }
}

fn read_utf8_settings(fs: &dyn Fs, file: &Path) -> Result<Option<String>, String> {
    match fs.read(file) {
        Ok(None) => Ok(None),
        Ok(Some(b)) => String::from_utf8(b)
            .map(Some)
            .map_err(|_| "settings file is not UTF-8".to_string()),
        Err(_) => Err("settings file cannot be read".to_string()),
    }
}

pub(super) fn apply_settings_keys(
    j: &mut Journal,
    p: &dyn Platform,
    fs: &dyn Fs,
    file: &Path,
    keys: &[KeySpec],
    retire: &[Vec<String>],
) -> Result<Vec<ReportItem>, String> {
    let text = if keys.is_empty() {
        None
    } else {
        read_utf8_settings(fs, file)?
    };
    apply_settings_keys_loaded(j, p, file, text.as_deref(), keys, retire)
}

fn apply_settings_keys_loaded(
    j: &mut Journal,
    p: &dyn Platform,
    file: &Path,
    text: Option<&str>,
    keys: &[KeySpec],
    retire: &[Vec<String>],
) -> Result<Vec<ReportItem>, String> {
    let name = file.to_string_lossy().into_owned();
    if keys.is_empty() {
        return Ok(retire_keys(j, p, &name, retire));
    }
    if let Some(t) = text.filter(|t| !jsonc::is_blank(t)) {
        jsonc::validate(t).map_err(|e| e.to_string())?;
        for k in keys {
            let path: Vec<&str> = k.path.iter().map(String::as_str).collect();
            jsonc::get(t, &path).map_err(|e| e.to_string())?;
            if path.len() > 1 {
                jsonc::get(t, &path[..path.len() - 1]).map_err(|e| e.to_string())?;
            }
        }
    }
    let io = |e: super::journal::JournalError| e.to_string();
    if text.is_none() {
        let res = Resource::File {
            file: name.clone(),
            skeleton: NEW_JSON_FILE.to_string(),
        };
        j.apply(p, &res, Value::Present(true)).map_err(io)?;
    }
    let mut done: Vec<&[String]> = Vec::new();
    for k in keys.iter().filter(|k| k.path.len() > 1) {
        let c = &k.path[..k.path.len() - 1];
        if !done.contains(&c) {
            done.push(c);
            j.apply(p, &object_res(&name, c), Value::Present(true))
                .map_err(io)?;
        }
    }
    for k in keys {
        j.apply(
            p,
            &key_res(&name, &k.path),
            Value::Json(Some(k.raw.clone())),
        )
        .map_err(io)?;
    }
    Ok(retire_keys(j, p, &name, retire))
}

/// Gives back the keys in `retire` that the journal records, then the objects (and the file)
/// Zastava created while nothing it owns is left in them. Returns what each step came to.
fn retire_keys(
    j: &mut Journal,
    p: &dyn Platform,
    name: &str,
    retire: &[Vec<String>],
) -> Vec<ReportItem> {
    let mut items = Vec::new();
    for path in retire {
        let res = key_res(name, path);
        if j.entry(&res).is_some() {
            items.extend(j.restore_one(p, &res));
        }
    }
    items.extend(release_unused_containers(j, p, name));
    items
}

/// A recorded object loses its record (and is removed when empty) once no recorded key is left
/// inside it; the same for a file Zastava created.
fn release_unused_containers(j: &mut Journal, p: &dyn Platform, name: &str) -> Vec<ReportItem> {
    let mut items = Vec::new();
    let objects: Vec<Resource> = j
        .entries()
        .iter()
        .filter(|e| matches!(&e.resource, Resource::JsonObject { file, .. } if file == name))
        .map(|e| e.resource.clone())
        .collect();
    for obj in objects {
        let Resource::JsonObject { path: inside, .. } = &obj else {
            continue;
        };
        let has_keys = j.entries().iter().any(|e| {
            matches!(&e.resource, Resource::JsonKey { file, path }
                if file == name && path.len() > inside.len() && path.starts_with(inside))
        });
        if !has_keys {
            items.extend(j.restore_one(p, &obj));
        }
    }
    let created: Vec<Resource> = j
        .entries()
        .iter()
        .filter(|e| matches!(&e.resource, Resource::File { file, .. } if file == name))
        .map(|e| e.resource.clone())
        .collect();
    let anything_left = j.entries().iter().any(|e| {
        matches!(&e.resource, Resource::JsonKey { file, .. } | Resource::JsonObject { file, .. }
            if file == name)
    });
    if !anything_left {
        for f in created {
            items.extend(j.restore_one(p, &f));
        }
    }
    items
}

/// Keys Zastava writes into an IDE `settings.json`, and the keys it gives back. The proxy keys
/// (`http.proxy`, `http.proxySupport`, `http.noProxy`, the proxy variables of the integrated
/// terminal) follow `proxy_url`; the time zone / locale variables follow `tz`.
pub(super) fn ide_keys(
    proxy_url: Option<&str>,
    tz: Option<&str>,
) -> (Vec<KeySpec>, Vec<Vec<String>>) {
    let env = ide_env_key();
    let mut keys = Vec::new();
    let mut retire = Vec::new();
    match proxy_url {
        Some(url) => {
            keys.push(KeySpec::new(&["http.proxy"], url));
            keys.push(KeySpec::new(&["http.proxySupport"], "override"));
            keys.extend(proxy_env_keys(env, url));
        }
        None => {
            retire.push(vec!["http.proxy".to_string()]);
            retire.push(vec!["http.proxySupport".to_string()]);
            retire.push(vec!["http.noProxy".to_string()]);
            retire.extend(
                PROXY_VARS
                    .iter()
                    .map(|v| vec![env.to_string(), v.to_string()]),
            );
        }
    }
    let (tz_keys, tz_retire) = tz_key_specs(env, tz);
    keys.extend(tz_keys);
    retire.extend(tz_retire);
    (keys, retire)
}

fn append_missing_loopback_entries(items: &mut Vec<serde_json::Value>) -> bool {
    let mut changed = false;
    for entry in IDE_LOOPBACK_NO_PROXY {
        let has = items.iter().any(|v| {
            v.as_str()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(entry))
        });
        if !has {
            items.push(serde_json::Value::String(entry.to_string()));
            changed = true;
        }
    }
    changed
}

/// Builds a `KeySpec` for `http.noProxy` ensuring `IDE_LOOPBACK_NO_PROXY` exclusions are present
/// while preserving any existing user array/string entries. Returns `Ok(None)` if all exclusions
/// are already present or the existing setting has an unexpected JSON type.
fn ide_no_proxy_spec(text: Option<&str>) -> Result<Option<KeySpec>, String> {
    let existing = match text.filter(|t| !jsonc::is_blank(t)) {
        Some(t) => jsonc::get(t, &["http.noProxy"]).map_err(|e| e.to_string())?,
        None => None,
    };
    let Some(found) = existing else {
        let raw = serde_json::to_string(&IDE_LOOPBACK_NO_PROXY).map_err(|e| e.to_string())?;
        return Ok(Some(KeySpec::raw(&["http.noProxy"], raw)));
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&sanitize_jsonc(found.raw)) else {
        return Ok(None);
    };
    let merged = match parsed {
        serde_json::Value::Array(mut items) => {
            if !append_missing_loopback_entries(&mut items) {
                return Ok(None);
            }
            items
        }
        serde_json::Value::String(s) => {
            let mut items: Vec<serde_json::Value> = s
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| serde_json::Value::String(v.to_string()))
                .collect();
            append_missing_loopback_entries(&mut items);
            items
        }
        _ => return Ok(None),
    };
    Ok(serde_json::to_string(&merged)
        .ok()
        .map(|raw| KeySpec::raw(&["http.noProxy"], raw)))
}

/// The proxy variables of one `env` object: uppercase & lowercase `HTTP_PROXY`, `HTTPS_PROXY`,
/// `ALL_PROXY`, `NO_PROXY`, and `NODE_USE_ENV_PROXY=1` (so Node 22.21+/24 `fetch` honors proxy).
pub(super) fn proxy_env_keys(container: &str, proxy_url: &str) -> Vec<KeySpec> {
    PROXY_VARS
        .iter()
        .map(|v| {
            let value = match *v {
                "NO_PROXY" | "no_proxy" => NO_PROXY_VALUE,
                "NODE_USE_ENV_PROXY" => "1",
                _ => proxy_url,
            };
            KeySpec::new(&[container, v], value)
        })
        .collect()
}

/// The time zone / locale variables of one `env` object (`TZ`, `LANG`, `LC_TIME`) when a zone is
/// given; otherwise they are all given back, `LC_ALL` of older builds included.
pub(super) fn tz_key_specs(container: &str, tz: Option<&str>) -> (Vec<KeySpec>, Vec<Vec<String>>) {
    let mut keys = Vec::new();
    let mut retire = Vec::new();
    match tz.and_then(super::shell_rc::sanitize_timezone) {
        Some(timezone) => {
            keys.push(KeySpec::new(&[container, "TZ"], &timezone));
            for v in &TZ_VARS[1..] {
                keys.push(KeySpec::new(&[container, v], super::shell_rc::SAFE_LOCALE));
            }
            retire.push(vec![container.to_string(), "LC_ALL".to_string()]);
        }
        None => retire.extend(
            TZ_VARS_REMOVABLE
                .iter()
                .map(|v| vec![container.to_string(), v.to_string()]),
        ),
    }
    (keys, retire)
}

/// Points an IDE `settings.json` at the Zastava proxy and / or syncs the time zone / locale.
pub(super) fn apply_ide_settings(
    j: &mut Journal,
    p: &dyn Platform,
    ctx: &FileCtx,
    settings_path: &Path,
    proxy_url: Option<&str>,
    tz: Option<&str>,
) -> Result<Vec<ReportItem>, String> {
    let (mut keys, retire) = ide_keys(proxy_url, tz);
    if proxy_url.is_some() {
        let text = read_utf8_settings(&*ctx.fs, settings_path)?;
        if let Some(spec) = ide_no_proxy_spec(text.as_deref())? {
            keys.push(spec);
        }
        return apply_settings_keys_loaded(j, p, settings_path, text.as_deref(), &keys, &retire);
    }
    apply_settings_keys(j, p, &*ctx.fs, settings_path, &keys, &retire)
}

/// The editors Zastava knows: label and the folder under the per-user application-data root.
pub(super) const IDES: [(&str, &str); 5] = [
    ("VS Code", "Code"),
    ("Cursor", "Cursor"),
    ("Windsurf", "Windsurf"),
    ("VSCodium", "VSCodium"),
    ("Antigravity", "Antigravity"),
];

/// Settings files of the installed editors (the `User` directory exists), under the roots of
/// the context.
pub(super) fn ide_candidates(ctx: &FileCtx) -> Vec<(&'static str, std::path::PathBuf)> {
    let mut result = Vec::new();
    for root in &ctx.ide_roots {
        for (label, folder) in IDES {
            let user_dir = root.join(folder).join("User");
            if ctx.fs.exists(&user_dir) {
                result.push((label, user_dir.join("settings.json")));
            }
        }
    }
    result
}

/// Settings files of the installed editors on this machine (real home / application data).
pub fn candidate_ide_settings_paths() -> Vec<(&'static str, std::path::PathBuf)> {
    FileCtx::real()
        .map(|c| ide_candidates(&c))
        .unwrap_or_default()
}
