use super::*;

#[test]
fn normalizes_windows_quotes_whitespace_crlf_and_uppercase_scheme() {
    assert_eq!(
        normalize_deep_link_url("  \"zastava://eyJ2IjoxfQ==\"\r\n "),
        Some("zastava://eyJ2IjoxfQ==".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("'ZASTAVA://Preset/abc123'"),
        Some("ZASTAVA://Preset/abc123".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("Zastava://Supporter/xyz.sig"),
        Some("Zastava://Supporter/xyz.sig".to_string())
    );
}

#[test]
fn strips_trailing_slash_and_decodes_percent_encoded_base64() {
    assert_eq!(
        normalize_deep_link_url("zastava://eyJ2IjoxfQ==/"),
        Some("zastava://eyJ2IjoxfQ==".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://eyJ2IjoxfQ%3D%3D/"),
        Some("zastava://eyJ2IjoxfQ==".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://abc%2Bdef%2Fghi%3D%20"),
        Some("zastava://abc+def/ghi=".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://supporter/AbCdEf_123.ZyXwVu_987/"),
        Some("zastava://supporter/AbCdEf_123.ZyXwVu_987".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://preset/eyJ2IjoxfQ/"),
        Some("zastava://preset/eyJ2IjoxfQ".to_string())
    );
    // Preserves stray invalid `%` without panicking
    assert_eq!(
        normalize_deep_link_url("zastava://bad%ZZkey"),
        Some("zastava://bad%ZZkey".to_string())
    );
}

#[test]
fn unwraps_import_and_k_wrappers_with_trailing_slashes_and_encoding() {
    assert_eq!(
        normalize_deep_link_url("zastava://import?key=eyJ2IjoxfQ%3D%3D/"),
        Some("zastava://eyJ2IjoxfQ==".to_string())
    );
    assert_eq!(
        normalize_deep_link_url(
            "zastava://import/?src=tg&key=zastava%3A%2F%2Fabc%2Bdef%2Fghi%3D%3D/"
        ),
        Some("zastava://abc+def/ghi==".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://import?preset=eyJ2IjoxfQ/"),
        Some("zastava://preset/eyJ2IjoxfQ".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://import?supporter=abc.sig/"),
        Some("zastava://supporter/abc.sig".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://import?setup=ZSTV-ABCD-2345/"),
        Some("zastava://setup/ZSTV-ABCD-2345".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("  \"ZASTAVA://setup/ZSTV-ABCD-2345/\" "),
        Some("ZASTAVA://setup/ZSTV-ABCD-2345".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://k/eyJ2IjoxfQ%3D%3D/"),
        Some("zastava://eyJ2IjoxfQ==".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://k#eyJ2IjoxfQ==/"),
        Some("zastava://eyJ2IjoxfQ==".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava://k/#preset/eyJ2IjoxfQ/"),
        Some("zastava://preset/eyJ2IjoxfQ".to_string())
    );
    assert_eq!(
        normalize_deep_link_url("zastava%3A%2F%2FeyJ2IjoxfQ%3D%3D"),
        Some("zastava://eyJ2IjoxfQ==".to_string())
    );
}

#[test]
fn rejects_non_zastava_and_empty_payloads() {
    assert_eq!(normalize_deep_link_url(""), None);
    assert_eq!(normalize_deep_link_url("zastava://"), None);
    assert_eq!(normalize_deep_link_url("zastava:///"), None);
    assert_eq!(normalize_deep_link_url("zastava://%20"), None);
    assert_eq!(normalize_deep_link_url("zastava://import?foo=bar"), None);
    assert_eq!(normalize_deep_link_url("zastava://k/"), None);
    assert_eq!(normalize_deep_link_url("zastava://k#"), None);
    assert_eq!(normalize_deep_link_url("https://example.com"), None);
}

#[test]
fn extracts_deep_links_from_multi_arg_windows_launch_argv() {
    let argv = vec![
        r"C:\Program Files\Zastava\Zastava.exe".to_string(),
        "--allow-file-access-from-files".to_string(),
        "--minimized".to_string(),
        "  \"ZASTAVA://eyJ2IjoxfQ%3D%3D/\"\r\n".to_string(),
        "--some-trailing-flag".to_string(),
    ];
    assert_eq!(
        extract_deep_links_from_argv(&argv),
        vec!["ZASTAVA://eyJ2IjoxfQ==".to_string()]
    );

    let flag_argv = vec![
        "Zastava.exe".to_string(),
        "--url=\"zastava://import?key=eyJ2IjoxfQ==/\"".to_string(),
        "--allow-file-access-from-files".to_string(),
    ];
    assert_eq!(
        extract_deep_links_from_argv(&flag_argv),
        vec!["zastava://eyJ2IjoxfQ==".to_string()]
    );
}
