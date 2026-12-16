//! Layer 0 pure deep-link normalizer and Windows CLI argv extractor for `zastava://` URIs.

#[cfg(test)]
#[path = "deep_link_tests.rs"]
mod tests;

const ZASTAVA_SCHEME: &str = "zastava://";
const ZASTAVA_SCHEME_ENCODED: &str = "zastava%3a%2f%2f";

fn strip_outer_quotes_and_ws(mut s: &str) -> &str {
    loop {
        let next = s.trim().trim_matches('"').trim_matches('\'').trim();
        if next.len() == s.len() {
            return next;
        }
        s = next;
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX` sequences into UTF-8 without converting `+` to a space (preserving base64 `+`).
/// Invalid `%XX` sequences or non-UTF-8 byte runs are kept verbatim.
pub(crate) fn percent_decode_preserve_plus(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let mut decoded_run = Vec::new();
            let start = i;
            while i + 2 < bytes.len() && bytes[i] == b'%' {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    decoded_run.push((hi << 4) | lo);
                    i += 3;
                } else {
                    break;
                }
            }
            if decoded_run.is_empty() {
                out.push('%');
                i += 1;
            } else if let Ok(text) = std::str::from_utf8(&decoded_run) {
                out.push_str(text);
            } else {
                out.push_str(&input[start..i]);
            }
        } else {
            let ch = input[i..].chars().next().expect("valid utf-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn unwrap_import_query(scheme: &str, query: &str, depth: u8) -> Option<String> {
    let mut primary: Option<String> = None;
    let mut preset: Option<String> = None;
    let mut supporter: Option<String> = None;
    let mut setup: Option<String> = None;
    let mut pro: Option<String> = None;

    for pair in query.split('&') {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            continue;
        };
        let key = percent_decode_preserve_plus(raw_k)
            .trim()
            .to_ascii_lowercase();
        let val = strip_outer_quotes_and_ws(&percent_decode_preserve_plus(raw_v))
            .trim_end_matches('/')
            .to_string();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "key" | "k" | "url" | "data" if primary.is_none() => primary = Some(val),
            "preset" if preset.is_none() => preset = Some(val),
            "supporter" if supporter.is_none() => supporter = Some(val),
            "setup" if setup.is_none() => setup = Some(val),
            "pro" if pro.is_none() => pro = Some(val),
            _ => {}
        }
    }

    if let Some(val) = primary {
        if val
            .get(..ZASTAVA_SCHEME.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(ZASTAVA_SCHEME))
        {
            return normalize_inner(&val, depth + 1);
        }
        return normalize_inner(&format!("{scheme}{val}"), depth + 1);
    }
    if let Some(val) = preset {
        return normalize_inner(&format!("{scheme}preset/{val}"), depth + 1);
    }
    if let Some(val) = supporter {
        return normalize_inner(&format!("{scheme}supporter/{val}"), depth + 1);
    }
    if let Some(val) = setup {
        return normalize_inner(&format!("{scheme}setup/{val}"), depth + 1);
    }
    if let Some(val) = pro {
        return normalize_inner(&format!("{scheme}pro/{val}"), depth + 1);
    }
    None
}

fn normalize_inner(raw: &str, depth: u8) -> Option<String> {
    if depth > 2 {
        return None;
    }

    let trimmed = strip_outer_quotes_and_ws(raw);
    if trimmed.is_empty() {
        return None;
    }

    let owned_scheme_decoded;
    let candidate = if trimmed
        .get(..ZASTAVA_SCHEME_ENCODED.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(ZASTAVA_SCHEME_ENCODED))
    {
        owned_scheme_decoded = percent_decode_preserve_plus(trimmed);
        strip_outer_quotes_and_ws(&owned_scheme_decoded)
    } else {
        trimmed
    };

    if !candidate
        .get(..ZASTAVA_SCHEME.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(ZASTAVA_SCHEME))
    {
        return None;
    }

    let scheme = &candidate[..ZASTAVA_SCHEME.len()];
    let rest_raw = candidate[ZASTAVA_SCHEME.len()..].trim_end_matches('/');

    // Unwrap `zastava://import?...` or `zastava://import/?...`
    if let Some(after_import) = rest_raw
        .get(..6)
        .filter(|p| p.eq_ignore_ascii_case("import"))
        .map(|_| &rest_raw[6..])
    {
        if let Some(query) = after_import
            .strip_prefix("/?")
            .or_else(|| after_import.strip_prefix('?'))
        {
            return unwrap_import_query(scheme, query, depth);
        }
        if after_import.is_empty() {
            return None;
        }
    }

    // Unwrap `zastava://k/...` or `zastava://k#...` or `zastava://k/#...`
    if rest_raw.eq_ignore_ascii_case("k") {
        return None;
    }
    if rest_raw.len() >= 2
        && rest_raw.as_bytes()[0].eq_ignore_ascii_case(&b'k')
        && matches!(rest_raw.as_bytes()[1], b'/' | b'#')
    {
        let inner_raw = rest_raw[1..].trim_start_matches(['/', '#']);
        let inner_decoded = percent_decode_preserve_plus(inner_raw);
        let inner = strip_outer_quotes_and_ws(&inner_decoded).trim_end_matches('/');
        if inner.is_empty() {
            return None;
        }
        if inner
            .get(..ZASTAVA_SCHEME.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(ZASTAVA_SCHEME))
        {
            return normalize_inner(inner, depth + 1);
        }
        return normalize_inner(&format!("{scheme}{inner}"), depth + 1);
    }

    let decoded = percent_decode_preserve_plus(rest_raw);
    let clean_rest = strip_outer_quotes_and_ws(&decoded).trim_end_matches('/');
    if clean_rest.is_empty() {
        return None;
    }
    Some(format!("{scheme}{clean_rest}"))
}

/// Normalizes a raw `zastava://` deep link from Windows shell/browser/OS launch paths.
/// Returns `None` if the input is not a `zastava://` URI or has an empty payload.
pub fn normalize_deep_link_url(raw_url: &str) -> Option<String> {
    normalize_inner(raw_url, 0)
}

/// Extracts and normalizes all `zastava://` deep links from process CLI arguments.
/// Tolerates Windows registry quoting (`"%1"`), `--flag=zastava://...` forms, mixed-case
/// schemes, trailing slashes, percent-encoding, and unrelated flags before/after the URL.
pub fn extract_deep_links_from_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for arg in argv {
        let stripped = strip_outer_quotes_and_ws(arg);
        let candidate = if stripped
            .get(..ZASTAVA_SCHEME.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(ZASTAVA_SCHEME))
            || stripped
                .get(..ZASTAVA_SCHEME_ENCODED.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(ZASTAVA_SCHEME_ENCODED))
        {
            Some(stripped)
        } else if let Some((flag, val)) = stripped.split_once('=')
            && flag.starts_with('-')
        {
            Some(val)
        } else {
            None
        };

        if let Some(raw) = candidate
            && let Some(normalized) = normalize_deep_link_url(raw)
            && !out.contains(&normalized)
        {
            out.push(normalized);
        }
    }
    out
}
