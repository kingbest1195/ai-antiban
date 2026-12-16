//! Strictly read-only scanner for hidden Unicode injection characters
//! (Bidi overrides/isolates, Zero-Width chars, and mid-file BOM) in
//! `CLAUDE.md`, `AGENTS.md`, `.gemini/GEMINI.md`, and `.cursor/rules/**`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::hooks::HygieneSeverity;

const MAX_UNICODE_AUDIT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RULE_FILES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnicodeFinding {
    pub id: String,
    pub path: String,
    pub scope: String,
    pub line: usize,
    pub column: usize,
    pub codepoint: String,
    pub category: String,
    pub severity: HygieneSeverity,
    pub description: String,
    #[serde(default)]
    pub can_fix: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_action: Option<String>,
}

fn is_emoji_or_variation_selector(ch: char) -> bool {
    matches!(
        ch as u32,
        0xFE00..=0xFE0F
            | 0x1F000..=0x1FAFF
            | 0x2600..=0x27BF
            | 0x2300..=0x23FF
            | 0x2B00..=0x2BFF
            | 0x2194..=0x21AA
            | 0x25AA..=0x25FE
            | 0x2934..=0x2935
            | 0x203C
            | 0x2049
            | 0x2122
            | 0x2139
            | 0x24C2
            | 0x3030
            | 0x303D
            | 0x3297
            | 0x3299
            | 0xE0020..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

/// Returns true for hidden injection characters that `clean_unicode_file` removes safely
/// (preserving legitimate `U+200D` ZWJ inside emoji sequences).
pub fn is_dangerous_unicode_char_in_context(
    prev: Option<char>,
    ch: char,
    next: Option<char>,
    char_idx: usize,
) -> bool {
    classify_suspicious_char(prev, ch, next, char_idx).is_some()
}

/// Returns true for hidden injection characters without neighbor context.
pub fn is_dangerous_unicode_char(ch: char, char_idx: usize) -> bool {
    classify_suspicious_char(None, ch, None, char_idx).is_some()
}

fn classify_suspicious_char(
    prev: Option<char>,
    ch: char,
    next: Option<char>,
    char_idx: usize,
) -> Option<(&'static str, &'static str, HygieneSeverity)> {
    let code = ch as u32;
    if (0x202A..=0x202E).contains(&code) || (0x2066..=0x2069).contains(&code) {
        return Some((
            "bidi_override",
            "Невидимый символ направления текста",
            HygieneSeverity::Critical,
        ));
    }
    if code == 0x200D
        && prev.is_some_and(is_emoji_or_variation_selector)
        && next.is_some_and(is_emoji_or_variation_selector)
    {
        return None;
    }
    if (0x200B..=0x200D).contains(&code) || code == 0x2060 {
        return Some((
            "zero_width",
            "Невидимый пустой символ",
            HygieneSeverity::Warning,
        ));
    }
    if code == 0xFEFF && char_idx > 0 {
        return Some((
            "mid_file_bom",
            "Служебный символ в середине текста",
            HygieneSeverity::Warning,
        ));
    }
    None
}

/// Scans a single UTF-8 instruction/rules file strictly read-only.
pub fn scan_file_for_unicode(path: &Path, scope: &str, out: &mut Vec<UnicodeFinding>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.len() > MAX_UNICODE_AUDIT_BYTES
    {
        return;
    }
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
    };

    let path_str = path.to_string_lossy().into_owned();
    let mut line = 1usize;
    let mut col = 1usize;

    let mut iter = text.chars().peekable();
    let mut prev: Option<char> = None;
    let mut char_idx = 0usize;
    while let Some(ch) = iter.next() {
        let next = iter.peek().copied();
        if let Some((category, desc, severity)) = classify_suspicious_char(prev, ch, next, char_idx)
        {
            let codepoint = format!("U+{:04X}", ch as u32);
            out.push(UnicodeFinding {
                id: format!("unicode:{path_str}:{line}:{col}:{codepoint}"),
                path: path_str.clone(),
                scope: scope.to_string(),
                line,
                column: col,
                codepoint: codepoint.clone(),
                category: category.to_string(),
                severity,
                description: format!("{desc} (строка {line}, позиция {col})."),
                can_fix: true,
                fix_action: Some("clean_unicode".to_string()),
            });
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else if ch != '\r' {
            col += 1;
        }
        prev = Some(ch);
        char_idx += 1;
    }
}

fn walk_cursor_rules(
    dir: &Path,
    scope: &str,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<UnicodeFinding>,
) {
    if depth > 4 || *visited >= MAX_RULE_FILES {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if *visited >= MAX_RULE_FILES {
            break;
        }
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        if m.is_dir() {
            walk_cursor_rules(&p, scope, depth + 1, visited, out);
        } else if m.is_file() {
            *visited += 1;
            scan_file_for_unicode(&p, scope, out);
        }
    }
}

fn scan_if_unseen(
    p: PathBuf,
    scope: &str,
    seen_files: &mut HashSet<PathBuf>,
    findings: &mut Vec<UnicodeFinding>,
) {
    if !p.is_file() {
        return;
    }
    let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
    if seen_files.insert(key) {
        scan_file_for_unicode(&p, scope, findings);
    }
}

/// Strictly read-only audit of global and project AI instruction/rule files for hidden Unicode.
pub fn scan_unicode_in(home_dir: &Path, project_dirs: &[PathBuf]) -> Vec<UnicodeFinding> {
    let mut findings = Vec::new();
    let mut seen_files = HashSet::new();
    let mut visited_rules = 0usize;

    for rel in [
        ".claude/CLAUDE.md",
        "CLAUDE.md",
        "AGENTS.md",
        ".codex/AGENTS.md",
        ".gemini/GEMINI.md",
    ] {
        scan_if_unseen(home_dir.join(rel), "global", &mut seen_files, &mut findings);
    }
    walk_cursor_rules(
        &home_dir.join(".cursor/rules"),
        "global",
        0,
        &mut visited_rules,
        &mut findings,
    );

    let mut seen_projects = HashSet::new();
    for proj in project_dirs {
        let pkey = fs::canonicalize(proj).unwrap_or_else(|_| proj.clone());
        if !seen_projects.insert(pkey) {
            continue;
        }
        for rel in ["CLAUDE.md", "AGENTS.md", ".gemini/GEMINI.md"] {
            scan_if_unseen(proj.join(rel), "project", &mut seen_files, &mut findings);
        }
        walk_cursor_rules(
            &proj.join(".cursor/rules"),
            "project",
            0,
            &mut visited_rules,
            &mut findings,
        );
    }

    findings
}
