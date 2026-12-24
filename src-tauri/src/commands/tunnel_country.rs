//! Safe ISO 3166-1 alpha-2 country inference from proxy node names and flag emojis.

const UNAMBIGUOUS_ISO2: &[&str] = &[
    "NL", "DE", "US", "GB", "FI", "SE", "FR", "PL", "CZ", "CH", "LV", "LT", "EE", "SG", "JP", "KR",
    "CA", "TR", "KZ", "GE", "RS", "AE", "UA", "ES", "PT", "IE", "DK", "HU", "RO", "BG", "GR", "IL",
    "AU", "HK", "TW", "BR", "MD", "SK", "SI", "HR", "LU", "CY", "MT", "AZ", "KG", "UZ", "VN", "TH",
    "MY", "NZ",
];

const EXACT_UPPER_ISO2: &[&str] = &["AT", "NO", "IT", "IN", "AM", "BE", "IS", "AL"];

const COUNTRY_NAME_NEEDLES: &[(&str, &str)] = &[
    ("netherlands", "NL"),
    ("amsterdam", "NL"),
    ("holland", "NL"),
    ("germany", "DE"),
    ("frankfurt", "DE"),
    ("berlin", "DE"),
    ("finland", "FI"),
    ("helsinki", "FI"),
    ("united kingdom", "GB"),
    ("britain", "GB"),
    ("london", "GB"),
    ("united states", "US"),
    ("new york", "US"),
    ("ashburn", "US"),
    ("virginia", "US"),
    ("france", "FR"),
    ("paris", "FR"),
    ("sweden", "SE"),
    ("stockholm", "SE"),
    ("poland", "PL"),
    ("warsaw", "PL"),
    ("singapore", "SG"),
    ("japan", "JP"),
    ("tokyo", "JP"),
    ("turkey", "TR"),
    ("istanbul", "TR"),
    ("austria", "AT"),
    ("vienna", "AT"),
    ("norway", "NO"),
    ("oslo", "NO"),
    ("italy", "IT"),
    ("milan", "IT"),
    ("latvia", "LV"),
    ("riga", "LV"),
    ("lithuania", "LT"),
    ("vilnius", "LT"),
    ("estonia", "EE"),
    ("tallinn", "EE"),
    ("switzerland", "CH"),
    ("zurich", "CH"),
    ("canada", "CA"),
    ("toronto", "CA"),
    ("kazakhstan", "KZ"),
    ("almaty", "KZ"),
    ("armenia", "AM"),
    ("yerevan", "AM"),
    ("georgia", "GE"),
    ("tbilisi", "GE"),
    ("serbia", "RS"),
    ("belgrade", "RS"),
    ("dubai", "AE"),
];

/// Safely infers a 2-letter ISO country code from flag emojis or recognizable tokens in a node name.
pub fn infer_country_code(name: &str) -> Option<String> {
    if let Some(code) = flag_emoji_country_code(name) {
        return Some(code);
    }
    for token in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        if let Some(code) = match_country_token(token) {
            return Some(code);
        }
    }
    let lower = name.to_ascii_lowercase();
    COUNTRY_NAME_NEEDLES
        .iter()
        .find(|(needle, _)| lower.contains(needle))
        .map(|(_, code)| (*code).to_string())
}

fn flag_emoji_country_code(text: &str) -> Option<String> {
    let mut prev: Option<char> = None;
    for ch in text.chars() {
        if ('\u{1F1E6}'..='\u{1F1FF}').contains(&ch) {
            if let Some(first) = prev {
                let a = (b'A' + (first as u32 - 0x1F1E6) as u8) as char;
                let b = (b'A' + (ch as u32 - 0x1F1E6) as u8) as char;
                return Some(format!("{a}{b}"));
            }
            prev = Some(ch);
        } else {
            prev = None;
        }
    }
    None
}

fn match_country_token(token: &str) -> Option<String> {
    let upper = token.to_ascii_uppercase();
    if upper == "UK" {
        return Some("GB".to_string());
    }
    if upper == "USA" {
        return Some("US".to_string());
    }
    if UNAMBIGUOUS_ISO2.contains(&upper.as_str()) {
        return Some(upper);
    }
    if EXACT_UPPER_ISO2.contains(&token) {
        return Some(token.to_string());
    }
    None
}
