//! Deterministic Anthropic API pricing table for local Claude Code token-equivalent USD cost.

#[derive(Debug, Clone, Copy)]
pub struct ClaudeModelPricing {
    pub input_per_mtok: f64,
    pub output_per_mtok: f64,
    pub cache_write_5m_per_mtok: f64,
    pub cache_write_1h_per_mtok: f64,
    pub cache_read_per_mtok: f64,
}

/// Returns per-1M-token API pricing (USD) for the given Claude model name.
pub fn pricing_for_model(model: Option<&str>) -> ClaudeModelPricing {
    let lower = model.unwrap_or("").trim().to_ascii_lowercase();
    if lower.contains("haiku") {
        if lower.contains("haiku-3-5") || lower.contains("3-5-haiku") || lower.contains("3.5-haiku")
        {
            return ClaudeModelPricing {
                input_per_mtok: 0.80,
                output_per_mtok: 4.00,
                cache_write_5m_per_mtok: 1.00,
                cache_write_1h_per_mtok: 1.60,
                cache_read_per_mtok: 0.08,
            };
        }
        return ClaudeModelPricing {
            input_per_mtok: 1.00,
            output_per_mtok: 5.00,
            cache_write_5m_per_mtok: 1.25,
            cache_write_1h_per_mtok: 2.00,
            cache_read_per_mtok: 0.10,
        };
    }
    if lower.contains("opus") {
        if lower.contains("opus-4-0")
            || lower.contains("opus-4-1")
            || lower.contains("opus-4.0")
            || lower.contains("opus-4.1")
            || lower.contains("claude-3-opus")
        {
            return ClaudeModelPricing {
                input_per_mtok: 15.00,
                output_per_mtok: 75.00,
                cache_write_5m_per_mtok: 18.75,
                cache_write_1h_per_mtok: 30.00,
                cache_read_per_mtok: 1.50,
            };
        }
        // Opus 4.5 / 4.6 / 5.x standard API rates ($5 / $25 per 1M).
        return ClaudeModelPricing {
            input_per_mtok: 5.00,
            output_per_mtok: 25.00,
            cache_write_5m_per_mtok: 6.25,
            cache_write_1h_per_mtok: 10.00,
            cache_read_per_mtok: 0.50,
        };
    }
    // Sonnet (3.5 / 3.7 / 4.x / fallback)
    ClaudeModelPricing {
        input_per_mtok: 3.00,
        output_per_mtok: 15.00,
        cache_write_5m_per_mtok: 3.75,
        cache_write_1h_per_mtok: 6.00,
        cache_read_per_mtok: 0.30,
    }
}

pub fn estimate_claude_usd(
    model: Option<&str>,
    input_tokens: u64,
    output_tokens: u64,
    cache_creation_tokens: u64,
    cache_read_tokens: u64,
    cache_creation_1h_tokens: u64,
) -> f64 {
    let p = pricing_for_model(model);
    let c1h = cache_creation_1h_tokens.min(cache_creation_tokens);
    let c5m = cache_creation_tokens.saturating_sub(c1h);
    let raw = (input_tokens as f64 * p.input_per_mtok
        + output_tokens as f64 * p.output_per_mtok
        + c5m as f64 * p.cache_write_5m_per_mtok
        + c1h as f64 * p.cache_write_1h_per_mtok
        + cache_read_tokens as f64 * p.cache_read_per_mtok)
        / 1_000_000.0;
    (raw * 10_000.0).round() / 10_000.0
}
