//! Single-provider GeoIP JSON / trace fetchers used by `cascade_query`.

use super::cascade_models::{
    FreeIpApiResponse, IpInfoResponse, IpWhoIsResponse, parse_as_org, pick_freeipapi_timezone,
};
use super::exit_probe::parse_cloudflare_trace;
use super::tls_mitm::{GeoQueryError, fetch_text_with_mitm_check};
use super::{NetworkTelemetry, current_timestamp};

pub(super) const DEFAULT_CASCADE_URLS: [&str; 4] = [
    "https://ipwho.is/",
    "https://ipinfo.io/json",
    "https://freeipapi.com/api/json",
    "https://1.1.1.1/cdn-cgi/trace",
];

pub(super) async fn query_ipwhois(
    client: &reqwest::Client,
    scope: &str,
    url: &str,
) -> Result<NetworkTelemetry, GeoQueryError> {
    let body = fetch_text_with_mitm_check(client, scope, url).await?;
    let parsed: IpWhoIsResponse =
        serde_json::from_str(&body).map_err(|e| GeoQueryError::Other(e.to_string()))?;

    let ip = parsed
        .ip
        .ok_or_else(|| GeoQueryError::Other("ipwho.is missing 'ip'".into()))?;
    let country_code = parsed
        .country_code
        .ok_or_else(|| GeoQueryError::Other("ipwho.is missing 'country_code'".into()))?
        .to_uppercase();

    let (asn, org, isp, domain) = match parsed.connection {
        Some(conn) => (conn.asn, conn.org, conn.isp, conn.domain),
        None => (None, None, None, None),
    };

    let timezone = parsed.timezone.and_then(|tz| tz.id);

    Ok(NetworkTelemetry {
        ip,
        country_code,
        hostname: domain,
        asn,
        org,
        isp,
        timezone,
        resolved_at: current_timestamp(),
    })
}

pub(super) async fn query_ipinfo(
    client: &reqwest::Client,
    scope: &str,
    url: &str,
) -> Result<NetworkTelemetry, GeoQueryError> {
    let body = fetch_text_with_mitm_check(client, scope, url).await?;
    let parsed: IpInfoResponse =
        serde_json::from_str(&body).map_err(|e| GeoQueryError::Other(e.to_string()))?;

    let ip = parsed
        .ip
        .ok_or_else(|| GeoQueryError::Other("ipinfo.io missing 'ip'".into()))?;
    let country_code = parsed
        .country
        .ok_or_else(|| GeoQueryError::Other("ipinfo.io missing 'country'".into()))?
        .to_uppercase();

    let (asn, org_name) = parsed
        .org
        .as_deref()
        .map(parse_as_org)
        .unwrap_or((None, None));

    Ok(NetworkTelemetry {
        ip,
        country_code,
        hostname: parsed.hostname,
        asn,
        org: org_name.clone(),
        isp: org_name,
        timezone: parsed.timezone,
        resolved_at: current_timestamp(),
    })
}

pub(super) async fn query_freeipapi(
    client: &reqwest::Client,
    scope: &str,
    url: &str,
) -> Result<NetworkTelemetry, GeoQueryError> {
    let body = fetch_text_with_mitm_check(client, scope, url).await?;
    let parsed: FreeIpApiResponse =
        serde_json::from_str(&body).map_err(|e| GeoQueryError::Other(e.to_string()))?;

    let ip = parsed
        .ip_address
        .ok_or_else(|| GeoQueryError::Other("freeipapi.com missing 'ipAddress'".into()))?;
    let country_code = parsed
        .country_code
        .ok_or_else(|| GeoQueryError::Other("freeipapi.com missing 'countryCode'".into()))?
        .to_uppercase();

    let asn = parsed.asn.and_then(|s| parse_as_org(&s).0);
    let org = parsed.asn_organization;
    let timezone = pick_freeipapi_timezone(parsed.time_zones);

    Ok(NetworkTelemetry {
        ip,
        country_code,
        hostname: None,
        asn,
        org: org.clone(),
        isp: org,
        timezone,
        resolved_at: current_timestamp(),
    })
}

pub(super) async fn query_cloudflare_trace(
    client: &reqwest::Client,
    scope: &str,
    url: &str,
) -> Result<NetworkTelemetry, GeoQueryError> {
    let text = fetch_text_with_mitm_check(client, scope, url).await?;
    let trace = parse_cloudflare_trace(&text)
        .ok_or_else(|| GeoQueryError::Other("1.1.1.1/cdn-cgi/trace missing 'ip'".into()))?;
    let country_code = trace
        .loc
        .ok_or_else(|| GeoQueryError::Other("1.1.1.1/cdn-cgi/trace missing 'loc'".into()))?;

    Ok(NetworkTelemetry {
        ip: trace.ip,
        country_code,
        hostname: None,
        asn: None,
        org: None,
        isp: None,
        timezone: None,
        resolved_at: current_timestamp(),
    })
}
