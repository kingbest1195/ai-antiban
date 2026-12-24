//! Multi-subscription tunnel profile library (`<runtime_dir>/profiles_library.json`),
//! lossless one-way migration from legacy `active_profile.json`, and deterministic node merging.

use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::backend::TunnelError;
use super::parser::ParsedProxyNode;
use super::profile_store::{PersistedTunnelProfile, active_profile_path, write_atomic_json_0600};

pub const PROFILES_LIBRARY_FILE_NAME: &str = "profiles_library.json";
pub const PROFILES_LIBRARY_VERSION: u32 = 1;

fn default_library_version() -> u32 {
    PROFILES_LIBRARY_VERSION
}

fn default_profile_kind() -> String {
    "standalone".to_string()
}

pub fn now_unix_secs_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Infers whether a profile is a `"subscription"` or `"standalone"` entry.
pub fn infer_profile_kind(source_url: Option<&str>, node_count: usize) -> String {
    if source_url.is_some_and(|u| !u.trim().is_empty()) || node_count > 1 {
        "subscription".to_string()
    } else {
        "standalone".to_string()
    }
}

/// Single stored profile or subscription in `profiles_library.json`.
/// Node credentials and `source_url` stay on disk (`0600`) and are redacted in `Debug`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_profile_kind")]
    pub kind: String,
    pub nodes: Vec<ParsedProxyNode>,
    #[serde(default)]
    pub source_url: Option<String>,
    #[serde(default)]
    pub updated_at: u64,
}

impl fmt::Debug for TunnelProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelProfile")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("node_count", &self.nodes.len())
            .field(
                "source_url_present",
                &self
                    .source_url
                    .as_deref()
                    .is_some_and(|u| !u.trim().is_empty()),
            )
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl TunnelProfile {
    pub fn to_persisted_active(&self) -> PersistedTunnelProfile {
        PersistedTunnelProfile {
            id: self.id.clone(),
            name: self.name.clone(),
            nodes: self.nodes.clone(),
            source_url: self.source_url.clone(),
        }
    }

    pub fn from_legacy(legacy: PersistedTunnelProfile, updated_at: u64) -> Self {
        let kind = infer_profile_kind(legacy.source_url.as_deref(), legacy.nodes.len());
        Self {
            id: legacy.id,
            name: legacy.name,
            kind,
            nodes: legacy.nodes,
            source_url: legacy.source_url,
            updated_at,
        }
    }
}

/// Multi-profile persistent library stored in `<runtime_dir>/profiles_library.json`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct TunnelProfilesLibrary {
    #[serde(default = "default_library_version")]
    pub version: u32,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub profiles: Vec<TunnelProfile>,
}

impl Default for TunnelProfilesLibrary {
    fn default() -> Self {
        Self {
            version: PROFILES_LIBRARY_VERSION,
            active_profile_id: None,
            profiles: Vec::new(),
        }
    }
}

impl fmt::Debug for TunnelProfilesLibrary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelProfilesLibrary")
            .field("version", &self.version)
            .field("active_profile_id", &self.active_profile_id)
            .field("profiles", &self.profiles)
            .finish()
    }
}

impl TunnelProfilesLibrary {
    /// Appends a new profile, or updates an existing profile in-place ONLY when an existing
    /// profile has the exact same non-empty `source_url` (preserving its `id`).
    pub fn upsert_profile(&mut self, mut incoming: TunnelProfile) -> String {
        let incoming_url = incoming
            .source_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if let Some(ref url) = incoming_url
            && let Some(existing) = self
                .profiles
                .iter_mut()
                .find(|p| p.source_url.as_deref().map(str::trim) == Some(url.as_str()))
        {
            existing.name = incoming.name;
            existing.kind = incoming.kind;
            existing.nodes = incoming.nodes;
            existing.source_url = Some(url.clone());
            existing.updated_at = incoming.updated_at;
            let id = existing.id.clone();
            self.active_profile_id = Some(id.clone());
            return id;
        }

        incoming.source_url = incoming_url;
        let id = incoming.id.clone();
        self.profiles.push(incoming);
        self.active_profile_id = Some(id.clone());
        id
    }

    /// Removes `profile_id` from the library, updating `active_profile_id` if needed.
    pub fn remove_profile(&mut self, profile_id: &str) -> bool {
        let before = self.profiles.len();
        self.profiles.retain(|p| p.id != profile_id);
        let removed = self.profiles.len() != before;
        if removed && self.active_profile_id.as_deref() == Some(profile_id) {
            self.active_profile_id = self.profiles.first().map(|p| p.id.clone());
        }
        removed
    }

    /// Removes a single node inside `profile_id` (matching either merged unique name or raw name).
    /// Drops the profile itself if its node list becomes empty.
    pub fn remove_node(&mut self, profile_id: &str, node_name: &str) -> Result<bool, String> {
        let trimmed = node_name.trim();
        let merged = merge_library_nodes(&self.profiles);
        let mut target_idx: Option<(usize, usize)> = None;

        // Track per-profile node index in merged order
        let mut per_profile_counts: std::collections::HashMap<&str, usize> =
            std::collections::HashMap::new();
        for item in &merged {
            let local_idx = *per_profile_counts
                .get(item.profile_id.as_str())
                .unwrap_or(&0);
            per_profile_counts.insert(item.profile_id.as_str(), local_idx + 1);
            if item.profile_id == profile_id
                && item.unique_name == trimmed
                && let Some(p_idx) = self.profiles.iter().position(|p| p.id == profile_id)
            {
                target_idx = Some((p_idx, local_idx));
                break;
            }
        }

        if target_idx.is_none()
            && let Some(p_idx) = self.profiles.iter().position(|p| p.id == profile_id)
            && let Some(n_idx) = self.profiles[p_idx]
                .nodes
                .iter()
                .position(|n| n.name.trim() == trimmed)
        {
            target_idx = Some((p_idx, n_idx));
        }

        let Some((p_idx, n_idx)) = target_idx else {
            return Ok(false);
        };

        self.profiles[p_idx].nodes.remove(n_idx);
        self.profiles[p_idx].updated_at = now_unix_secs_u64();
        let emptied = self.profiles[p_idx].nodes.is_empty();
        if emptied {
            let removed_id = self.profiles[p_idx].id.clone();
            self.profiles.remove(p_idx);
            if self.active_profile_id.as_deref() == Some(removed_id.as_str()) {
                self.active_profile_id = self.profiles.first().map(|p| p.id.clone());
            }
        }
        Ok(true)
    }

    pub fn active_profile(&self) -> Option<&TunnelProfile> {
        self.active_profile_id
            .as_deref()
            .and_then(|id| self.profiles.iter().find(|p| p.id == id))
            .or_else(|| self.profiles.first())
    }
}

pub fn profiles_library_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join(PROFILES_LIBRARY_FILE_NAME)
}

/// Atomically persists `library` to `<runtime_dir>/profiles_library.json` with `0600` permissions.
pub fn save_profiles_library(
    runtime_dir: &Path,
    library: &TunnelProfilesLibrary,
) -> Result<PathBuf, TunnelError> {
    write_atomic_json_0600(
        runtime_dir,
        PROFILES_LIBRARY_FILE_NAME,
        ".profiles_library.tmp",
        library,
    )
}

/// Loads `<runtime_dir>/profiles_library.json`.
/// Performs lossless one-way migration from `active_profile.json` if `profiles_library.json` does not exist yet.
pub fn load_profiles_library(runtime_dir: &Path) -> Result<TunnelProfilesLibrary, TunnelError> {
    let lib_path = profiles_library_path(runtime_dir);
    match fs::read_to_string(&lib_path) {
        Ok(raw) => {
            let mut lib: TunnelProfilesLibrary = serde_json::from_str(&raw).map_err(|e| {
                TunnelError::InvalidConfig(format!("invalid profiles library: {e}"))
            })?;
            if lib.version == 0 {
                lib.version = PROFILES_LIBRARY_VERSION;
            }
            for prof in &mut lib.profiles {
                if prof.kind.trim().is_empty() {
                    prof.kind = infer_profile_kind(prof.source_url.as_deref(), prof.nodes.len());
                }
            }
            return Ok(lib);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(TunnelError::Io(e)),
    }

    // One-way lossless migration from legacy active_profile.json
    let legacy_path = active_profile_path(runtime_dir);
    let legacy_raw = match fs::read_to_string(&legacy_path) {
        Ok(s) => s,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(TunnelProfilesLibrary::default()),
        Err(e) => return Err(TunnelError::Io(e)),
    };
    let legacy: PersistedTunnelProfile = serde_json::from_str(&legacy_raw).map_err(|e| {
        TunnelError::InvalidConfig(format!("invalid persisted tunnel profile: {e}"))
    })?;
    if legacy.nodes.is_empty() {
        return Ok(TunnelProfilesLibrary::default());
    }
    let active_id = legacy.id.clone();
    let migrated = TunnelProfile::from_legacy(legacy, now_unix_secs_u64());
    let lib = TunnelProfilesLibrary {
        version: PROFILES_LIBRARY_VERSION,
        active_profile_id: Some(active_id),
        profiles: vec![migrated],
    };
    save_profiles_library(runtime_dir, &lib)?;
    Ok(lib)
}

/// Flattened node view across all stored profiles with deterministic disambiguated Clash proxy name.
#[derive(Clone, Debug)]
pub struct MergedLibraryNode {
    pub profile_id: String,
    pub profile_name: String,
    pub unique_name: String,
    pub display_name: String,
    pub node: ParsedProxyNode,
}

/// Merges nodes across all profiles in the library, disambiguating colliding node names cleanly
/// while preserving `display_name`. Sets `node.name = unique_name` on each returned node.
pub fn merge_library_nodes(profiles: &[TunnelProfile]) -> Vec<MergedLibraryNode> {
    let mut used_global = HashSet::new();
    let mut out = Vec::new();
    for profile in profiles {
        let mut used_in_profile = HashSet::new();
        let prof_label = profile.name.trim();
        for node in &profile.nodes {
            let trimmed = node.name.trim();
            let display_name = if trimmed.is_empty() {
                "node".to_string()
            } else {
                trimmed.to_string()
            };
            let unique_name = if used_global.insert(display_name.clone()) {
                display_name.clone()
            } else if !used_in_profile.contains(&display_name)
                && !prof_label.is_empty()
                && used_global.insert(format!("{display_name} · {prof_label}"))
            {
                format!("{display_name} · {prof_label}")
            } else {
                let mut n = 2usize;
                loop {
                    let candidate = format!("{display_name} #{n}");
                    if used_global.insert(candidate.clone()) {
                        break candidate;
                    }
                    n += 1;
                }
            };
            used_in_profile.insert(display_name.clone());
            let mut merged_node = node.clone();
            merged_node.name = unique_name.clone();
            out.push(MergedLibraryNode {
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                unique_name,
                display_name,
                node: merged_node,
            });
        }
    }
    out
}
