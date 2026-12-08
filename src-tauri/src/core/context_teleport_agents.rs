//! Bidirectional Layer-0 converter for `CLAUDE.md <-> AGENTS.md / .gemini/GEMINI.md`
//! with deterministic inline secret redaction (`[REDACTED]`).

use serde::{Deserialize, Serialize};

use super::context_teleport_redact::redact_inline_secrets_counting;

const CLAUDE_BANNER: &str = "# CLAUDE.md";
const AGENTS_BANNER: &str = "# AGENTS.md";
const GEMINI_BANNER: &str = "# GEMINI.md";
const TELEPORT_NOTICE: &str = "<!-- Zastava Context Teleport: inline secrets redacted -->";

/// Direction of 1-click bidirectional context migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextDirection {
    ClaudeToAgents,
    AgentsToClaude,
}

/// Input contents collected from project/home files (all fields optional).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BidirectionalTeleportInput {
    pub direction: Option<ContextDirection>,
    pub claude_md: Option<String>,
    pub agents_md: Option<String>,
    pub gemini_md: Option<String>,
    pub project_name: Option<String>,
}

/// Pure Layer-0 conversion result containing target relative paths and redacted contents.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BidirectionalTeleportBundle {
    pub direction: ContextDirection,
    pub primary_markdown: String,
    pub files: Vec<(String, String)>,
    pub secrets_redacted_count: usize,
    pub sources_used: Vec<String>,
}

fn strip_teleport_header(raw: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    let mut in_preamble = true;
    for line in raw.lines() {
        let trimmed = line.trim();
        if in_preamble {
            if trimmed.is_empty()
                || trimmed == TELEPORT_NOTICE
                || trimmed.starts_with(&format!("{CLAUDE_BANNER} —"))
                || trimmed.starts_with(&format!("{AGENTS_BANNER} —"))
                || trimmed.starts_with(&format!("{GEMINI_BANNER} —"))
            {
                continue;
            }
            in_preamble = false;
        }
        lines.push(line);
    }
    lines.join("\n").trim().to_string()
}

fn clean_section(raw: &str, redactions: &mut usize) -> String {
    let (redacted, count) = redact_inline_secrets_counting(raw);
    *redactions += count;
    strip_teleport_header(&redacted)
}

fn project_suffix(project_name: Option<&str>) -> String {
    match project_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => format!(" ({name})"),
        None => String::new(),
    }
}

fn format_agents_doc(body: &str, project_name: Option<&str>) -> String {
    let suffix = project_suffix(project_name);
    format!(
        "{AGENTS_BANNER} — Codex & OpenAI Agents Context{suffix}\n{TELEPORT_NOTICE}\n\n{body}\n"
    )
}

fn format_gemini_doc(body: &str, project_name: Option<&str>) -> String {
    let suffix = project_suffix(project_name);
    format!(
        "{GEMINI_BANNER} — Google Antigravity & Gemini Context{suffix}\n{TELEPORT_NOTICE}\n\n{body}\n"
    )
}

fn format_claude_doc(body: &str, project_name: Option<&str>) -> String {
    let suffix = project_suffix(project_name);
    format!("{CLAUDE_BANNER} — Claude Code Context{suffix}\n{TELEPORT_NOTICE}\n\n{body}\n")
}

/// Converts `CLAUDE.md` <-> `AGENTS.md` + `.gemini/GEMINI.md` deterministically without LLM calls.
pub fn convert_bidirectional_context(
    direction: ContextDirection,
    input: &BidirectionalTeleportInput,
) -> Result<BidirectionalTeleportBundle, String> {
    let mut secrets_redacted_count = 0usize;
    let mut sources_used = Vec::new();
    let proj = input.project_name.as_deref();

    match direction {
        ContextDirection::ClaudeToAgents => {
            let raw_claude = input
                .claude_md
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "Файл CLAUDE.md не найден или пуст — нечего переносить в Antigravity / Codex."
                        .to_string()
                })?;
            sources_used.push("CLAUDE.md".to_string());
            let body = clean_section(raw_claude, &mut secrets_redacted_count);
            if body.is_empty() {
                return Err(
                    "После очистки заголовков CLAUDE.md не содержит инструкций для переноса."
                        .to_string(),
                );
            }
            let agents_md = format_agents_doc(&body, proj);
            let gemini_md = format_gemini_doc(&body, proj);
            Ok(BidirectionalTeleportBundle {
                direction,
                primary_markdown: gemini_md.clone(),
                files: vec![
                    ("AGENTS.md".to_string(), agents_md),
                    (".gemini/GEMINI.md".to_string(), gemini_md),
                ],
                secrets_redacted_count,
                sources_used,
            })
        }
        ContextDirection::AgentsToClaude => {
            let mut merged_parts = Vec::new();
            let clean_agents = input
                .agents_md
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    sources_used.push("AGENTS.md".to_string());
                    clean_section(s, &mut secrets_redacted_count)
                })
                .filter(|s| !s.is_empty());

            let clean_gemini = input
                .gemini_md
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    sources_used.push(".gemini/GEMINI.md".to_string());
                    clean_section(s, &mut secrets_redacted_count)
                })
                .filter(|s| !s.is_empty());

            match (clean_agents, clean_gemini) {
                (Some(a), Some(g)) if a == g => merged_parts.push(a),
                (Some(a), Some(g)) => {
                    merged_parts.push(format!("## Из AGENTS.md\n\n{a}"));
                    merged_parts.push(format!("## Из .gemini/GEMINI.md\n\n{g}"));
                }
                (Some(a), None) => merged_parts.push(a),
                (None, Some(g)) => merged_parts.push(g),
                (None, None) => {
                    return Err(
                        "Файлы AGENTS.md и .gemini/GEMINI.md не найдены или пусты.".to_string()
                    );
                }
            }

            let claude_md = format_claude_doc(&merged_parts.join("\n\n"), proj);
            Ok(BidirectionalTeleportBundle {
                direction,
                primary_markdown: claude_md.clone(),
                files: vec![("CLAUDE.md".to_string(), claude_md)],
                secrets_redacted_count,
                sources_used,
            })
        }
    }
}

#[cfg(test)]
#[path = "context_teleport_agents_tests.rs"]
mod tests;
