//! Warning/lint helpers for imported external routing rules.

use crate::state::{CustomRoutingRule, RoutingRuleType};

pub(super) fn push_warn(warnings: &mut Vec<String>, msg: impl Into<String>) {
    let m = msg.into();
    if !warnings.contains(&m) {
        warnings.push(m);
    }
}

fn is_escaped_at(bytes: &[u8], idx: usize) -> bool {
    let mut backslashes = 0usize;
    let mut i = idx;
    while i > 0 && bytes[i - 1] == b'\\' {
        backslashes += 1;
        i -= 1;
    }
    backslashes % 2 == 1
}

fn has_unescaped_dot_tld_end(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut in_char_class = false;
    for (i, &b) in bytes.iter().enumerate() {
        if !is_escaped_at(bytes, i) {
            if b == b'[' && !in_char_class {
                in_char_class = true;
                continue;
            }
            if b == b']' && in_char_class {
                in_char_class = false;
                continue;
            }
        }
        if in_char_class || b != b'.' || is_escaped_at(bytes, i) {
            continue;
        }
        let rest = &bytes[i + 1..];
        let tld_len = rest
            .iter()
            .take_while(|c| c.is_ascii_alphanumeric() || **c == b'-')
            .count();
        if (2..=24).contains(&tld_len) && rest[..tld_len].iter().any(|c| c.is_ascii_alphabetic()) {
            let after = &rest[tld_len..];
            if after == b"$" || after == b")$" {
                return true;
            }
        }
    }
    false
}

pub(super) fn lint_imported_rule(rule: &CustomRoutingRule, warnings: &mut Vec<String>) {
    match rule.rule_type {
        RoutingRuleType::DomainRegex => {
            if has_unescaped_dot_tld_end(&rule.pattern) {
                push_warn(
                    warnings,
                    format!(
                        "Предупреждение: regex '{}' содержит неэкранированную точку перед TLD (используйте '\\.' вместо '.').",
                        rule.pattern
                    ),
                );
            }
        }
        RoutingRuleType::DomainKeyword => {
            let pat = rule.pattern.trim();
            if !pat.is_empty() && pat.is_ascii() && pat.len() <= 3 {
                push_warn(
                    warnings,
                    format!(
                        "Предупреждение: короткое правило keyword '{pat}' (≤3 символов) может случайно затрагивать посторонние домены."
                    ),
                );
            }
        }
        _ => {}
    }
}
