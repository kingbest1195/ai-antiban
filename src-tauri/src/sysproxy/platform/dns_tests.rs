use super::*;

#[test]
fn extract_setup_dns_service_ids_parses_scutil_listing() {
    let listing = "\
  subKey [0] = Setup:/Network/Service/WIFI-UUID/DNS\n\
  subKey [1] = Setup:/Network/Service/VPN-UUID/DNS\n\
  subKey [2] = Setup:/Network/Service//DNS\n\
  subKey [3] = State:/Network/Service/OTHER/IPv4\n";
    assert_eq!(
        extract_setup_dns_service_ids(listing),
        vec!["WIFI-UUID", "VPN-UUID"]
    );
    assert!(extract_setup_dns_service_ids("  no keys.\n").is_empty());
}

#[test]
fn build_batched_scutil_dns_script_emits_markers_and_single_quit() {
    let ids = vec!["WIFI-1".to_string(), "VPN-2".to_string()];
    let script = build_batched_scutil_dns_script(&ids);
    assert!(script.contains("\"__ZASTAVA_DNS_WIFI-1__\""));
    assert!(script.contains("show \"Setup:/Network/Service/WIFI-1/DNS\""));
    assert!(script.contains("\"__ZASTAVA_SVC_WIFI-1__\""));
    assert!(script.contains("show \"Setup:/Network/Service/WIFI-1\""));
    assert!(script.contains("\"__ZASTAVA_DNS_VPN-2__\""));
    assert!(script.contains("\"__ZASTAVA_SVC_VPN-2__\""));
    assert!(script.contains("\"__ZASTAVA_ACTIVE__\""));
    assert!(script.contains("list State:/Network/Service/[^/]+/IPv[46]"));
    assert_eq!(script.matches("\nquit\n").count(), 1);
}

#[test]
fn parse_batched_scutil_dns_output_parses_multi_service_session() {
    let ids = vec![
        "WIFI-UUID".to_string(),
        "AMNEZIA-UUID".to_string(),
        "STALE-UUID".to_string(),
    ];
    let batched_output = "\
<dictionary> {
  __ZASTAVA_MARKER__ : __ZASTAVA_DNS_WIFI-UUID__
}
<dictionary> {
  InterfaceName : en0
  ServerAddresses : <array> {
    0 : 10.0.0.1
  }
  SearchDomains : <array> {
    0 : cafe.local
  }
}
<dictionary> {
  __ZASTAVA_MARKER__ : __ZASTAVA_SVC_WIFI-UUID__
}
<dictionary> {
  UserDefinedName : Wi-Fi
}
<dictionary> {
  __ZASTAVA_MARKER__ : __ZASTAVA_DNS_AMNEZIA-UUID__
}
<dictionary> {
  InterfaceName : utun4
  ServerAddresses : <array> {
    0 : 1.1.1.1
  }
}
<dictionary> {
  __ZASTAVA_MARKER__ : __ZASTAVA_SVC_AMNEZIA-UUID__
}
<dictionary> {
  UserDefinedName : AmneziaVPN
}
<dictionary> {
  __ZASTAVA_MARKER__ : __ZASTAVA_DNS_STALE-UUID__
}
  No such key
<dictionary> {
  __ZASTAVA_MARKER__ : __ZASTAVA_SVC_STALE-UUID__
}
  No such key
<dictionary> {
  __ZASTAVA_MARKER__ : __ZASTAVA_ACTIVE__
}
  subKey [0] = State:/Network/Service/WIFI-UUID/IPv4
  subKey [1] = State:/Network/Service/AMNEZIA-UUID/IPv6
";

    let (entries, active_ids) = parse_batched_scutil_dns_output(batched_output, &ids);
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].service_id, "WIFI-UUID");
    assert_eq!(entries[0].user_defined_name.as_deref(), Some("Wi-Fi"));
    assert_eq!(entries[0].dns.interface_name.as_deref(), Some("en0"));
    assert_eq!(entries[0].dns.servers, vec!["10.0.0.1"]);
    assert_eq!(entries[0].dns.search_domains, vec!["cafe.local"]);
    assert!(!entries[0].dns.unknown_fields);

    assert_eq!(entries[1].service_id, "AMNEZIA-UUID");
    assert_eq!(entries[1].user_defined_name.as_deref(), Some("AmneziaVPN"));
    assert_eq!(entries[1].dns.interface_name.as_deref(), Some("utun4"));
    assert_eq!(entries[1].dns.servers, vec!["1.1.1.1"]);
    assert!(!entries[1].dns.unknown_fields);

    assert_eq!(entries[2].service_id, "STALE-UUID");
    assert_eq!(entries[2].user_defined_name, None);
    assert!(entries[2].dns.servers.is_empty());
    assert!(!entries[2].dns.unknown_fields);

    assert!(active_ids.contains("WIFI-UUID"));
    assert!(active_ids.contains("AMNEZIA-UUID"));
    assert!(!active_ids.contains("STALE-UUID"));

    let physical = vec![ServiceId::new("en0", "Wi-Fi", "Wi-Fi")];
    let triggered =
        has_physical_temp_dns_override_active(&physical, &entries, &active_ids, |name| {
            assert_eq!(name, "Wi-Fi");
            Ok((Vec::new(), Vec::new()))
        })
        .unwrap();
    assert!(triggered);
}

#[test]
fn parse_batch_marker_rejects_bare_unprefixed_markers() {
    assert_eq!(parse_batch_marker("__ZASTAVA_DNS_WIFI-UUID__"), None);
    assert_eq!(parse_batch_marker("__ZASTAVA_SVC_WIFI-UUID__"), None);
    assert_eq!(parse_batch_marker("__ZASTAVA_ACTIVE__"), None);
    assert_eq!(
        parse_batch_marker("__ZASTAVA_MARKER__ : __ZASTAVA_DNS_WIFI-UUID__"),
        Some(BatchSection::Dns("WIFI-UUID".to_string()))
    );
    assert_eq!(
        parse_batch_marker("__ZASTAVA_MARKER__ : __ZASTAVA_ACTIVE__"),
        Some(BatchSection::Active)
    );

    let ids = vec!["WIFI-UUID".to_string()];
    let spoofed = "\
<dictionary> {
  __ZASTAVA_MARKER__ : __ZASTAVA_DNS_WIFI-UUID__
}
<dictionary> {
  ServerAddresses : <array> {
    0 : 1.1.1.1
  }
}
__ZASTAVA_ACTIVE__
  subKey [0] = State:/Network/Service/SPOOF/IPv4
";
    let (entries, active) = parse_batched_scutil_dns_output(spoofed, &ids);
    assert_eq!(entries[0].dns.servers, vec!["1.1.1.1"]);
    assert!(active.is_empty());
}
