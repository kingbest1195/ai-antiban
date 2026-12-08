use super::*;

#[test]
fn claude_to_agents_redacts_secrets_and_targets_both_files() {
    let input = BidirectionalTeleportInput {
        direction: Some(ContextDirection::ClaudeToAgents),
        claude_md: Some(
            "# Project Rules\nANTHROPIC_API_KEY=sk-ant-secret-123456789012\nGEMINI=AIzaSyDummyKey1234567890\nKeep modules under 350L.\n"
                .to_string(),
        ),
        project_name: Some("zastava".to_string()),
        ..Default::default()
    };
    let bundle = convert_bidirectional_context(ContextDirection::ClaudeToAgents, &input).unwrap();
    assert_eq!(bundle.files.len(), 2);
    assert_eq!(bundle.files[0].0, "AGENTS.md");
    assert_eq!(bundle.files[1].0, ".gemini/GEMINI.md");
    assert!(bundle.secrets_redacted_count >= 2);
    for (_, text) in &bundle.files {
        assert!(!text.contains("sk-ant-"));
        assert!(!text.contains("AIzaSyDummyKey"));
        assert!(text.contains("[REDACTED]"));
        assert!(text.contains("Keep modules under 350L."));
    }
}

#[test]
fn agents_to_claude_deduplicates_identical_sources_and_roundtrips() {
    let input = BidirectionalTeleportInput {
        claude_md: Some("Always run cargo test before commit.\n".to_string()),
        project_name: Some("demo".to_string()),
        ..Default::default()
    };
    let to_agents =
        convert_bidirectional_context(ContextDirection::ClaudeToAgents, &input).unwrap();
    let back_input = BidirectionalTeleportInput {
        agents_md: Some(to_agents.files[0].1.clone()),
        gemini_md: Some(to_agents.files[1].1.clone()),
        project_name: Some("demo".to_string()),
        ..Default::default()
    };
    let to_claude =
        convert_bidirectional_context(ContextDirection::AgentsToClaude, &back_input).unwrap();
    assert_eq!(to_claude.files.len(), 1);
    assert_eq!(to_claude.files[0].0, "CLAUDE.md");
    assert_eq!(
        to_claude.sources_used,
        vec!["AGENTS.md", ".gemini/GEMINI.md"]
    );
    assert!(to_claude.files[0].1.contains("Always run cargo test"));
    assert!(!to_claude.files[0].1.contains("## Из AGENTS.md"));
}

#[test]
fn agents_to_claude_merges_distinct_files_and_errors_when_missing() {
    let err = convert_bidirectional_context(
        ContextDirection::AgentsToClaude,
        &BidirectionalTeleportInput::default(),
    )
    .unwrap_err();
    assert!(err.contains("AGENTS.md"));

    let distinct = BidirectionalTeleportInput {
        agents_md: Some("Codex rule: token=ghp_1234567890abcdef\n".to_string()),
        gemini_md: Some("Gemini rule: keep clean\n".to_string()),
        ..Default::default()
    };
    let res = convert_bidirectional_context(ContextDirection::AgentsToClaude, &distinct).unwrap();
    assert!(res.secrets_redacted_count >= 1);
    assert!(!res.primary_markdown.contains("ghp_1234567890"));
    assert!(res.primary_markdown.contains("## Из AGENTS.md"));
    assert!(res.primary_markdown.contains("## Из .gemini/GEMINI.md"));
}
