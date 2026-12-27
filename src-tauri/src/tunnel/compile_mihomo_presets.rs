//! Curated offline routing presets (`ru_direct`, `social_proxy`, `ads_reject`) and
//! validated custom-rule compiler for `compile_mihomo_rules`.

use std::net::IpAddr;

use super::geo_assets::GeoAssetsAvailability;
use crate::state::{
    CustomRoutingRule, RoutingPresets, RoutingRuleAction, RoutingRuleType,
    parse_network_port_pattern, validate_custom_rule,
};

pub(super) const RU_DIRECT_DOMAIN_SUFFIXES: &[&str] = &[
    "ru",
    "su",
    "xn--p1ai",
    "sberbank.ru",
    "sber.ru",
    "tbank.ru",
    "tinkoff.ru",
    "vtb.ru",
    "alfabank.ru",
    "gazprombank.ru",
    "raiffeisen.ru",
    "sovcombank.ru",
    "psbank.ru",
    "gosuslugi.ru",
    "nalog.ru",
    "mos.ru",
    "gov.ru",
    "yandex.ru",
    "ya.ru",
    "yandex.net",
    "yastatic.net",
    "vk.com",
    "vk.ru",
    "vkvideo.ru",
    "userapi.com",
    "ozon.ru",
    "ozone.ru",
    "wildberries.ru",
    "wb.ru",
    "avito.ru",
    "mts.ru",
    "megafon.ru",
    "beeline.ru",
    "tele2.ru",
    "t2.ru",
    "mail.ru",
    "imgsmail.ru",
    "ok.ru",
    "dzen.ru",
    "kinopoisk.ru",
    "rutube.ru",
];

const SOCIAL_PROXY_DOMAIN_SUFFIXES: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "instagram.com",
    "cdninstagram.com",
    "threads.net",
    "threads.com",
    "facebook.com",
    "fbcdn.net",
    "meta.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "x.com",
    "twitter.com",
    "twimg.com",
    "t.co",
    "linkedin.com",
    "licdn.com",
    "notion.so",
    "notion.site",
    "medium.com",
    "spotify.com",
    "scdn.co",
];

const ADS_REJECT_DOMAIN_SUFFIXES: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "mc.yandex.ru",
    "an.yandex.ru",
    "ad.mail.ru",
    "top-fwz1.mail.ru",
    "ads.tiktok.com",
    "analytics.tiktok.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "adnxs.com",
    "scorecardresearch.com",
];

pub(super) fn push_custom_rules(
    rules: &mut Vec<String>,
    custom_rules: &[CustomRoutingRule],
    geo: GeoAssetsAvailability,
) {
    for rule in custom_rules {
        if !rule.enabled || validate_custom_rule(rule).is_err() {
            continue;
        }
        let target = match rule.action {
            RoutingRuleAction::Direct => "DIRECT",
            RoutingRuleAction::Proxy => "ZASTAVA_PROXY",
            RoutingRuleAction::Reject => "REJECT",
        };
        let pattern = rule.pattern.trim();
        let line = match rule.rule_type {
            RoutingRuleType::DomainSuffix => {
                format!("DOMAIN-SUFFIX,{},{target}", pattern.to_ascii_lowercase())
            }
            RoutingRuleType::Domain => format!("DOMAIN,{},{target}", pattern.to_ascii_lowercase()),
            RoutingRuleType::DomainKeyword => {
                format!("DOMAIN-KEYWORD,{},{target}", pattern.to_ascii_lowercase())
            }
            RoutingRuleType::DomainRegex => format!("DOMAIN-REGEX,{pattern},{target}"),
            RoutingRuleType::IpCidr => {
                let is_v6 = pattern
                    .split_once('/')
                    .and_then(|(ip, _)| ip.parse::<IpAddr>().ok())
                    .is_some_and(|ip| ip.is_ipv6());
                let kind = if is_v6 { "IP-CIDR6" } else { "IP-CIDR" };
                format!("{kind},{pattern},{target},no-resolve")
            }
            RoutingRuleType::NetworkPort => {
                let Ok((proto, port_spec)) = parse_network_port_pattern(pattern) else {
                    continue;
                };
                if proto == "any" {
                    format!("DST-PORT,{port_spec},{target}")
                } else {
                    format!(
                        "AND,((NETWORK,{}),(DST-PORT,{port_spec})),{target}",
                        proto.to_ascii_uppercase()
                    )
                }
            }
            RoutingRuleType::ProcessName => format!("PROCESS-NAME,{pattern},{target}"),
            RoutingRuleType::GeoSite => {
                if !geo.geosite_available {
                    continue;
                }
                format!("GEOSITE,{},{target}", pattern.to_ascii_lowercase())
            }
            RoutingRuleType::GeoIp => {
                if !geo.geoip_available {
                    continue;
                }
                format!("GEOIP,{},{target},no-resolve", pattern.to_ascii_uppercase())
            }
        };
        rules.push(line);
    }
}

pub(super) fn push_preset_rules(
    rules: &mut Vec<String>,
    presets: &RoutingPresets,
    geo: GeoAssetsAvailability,
) {
    if presets.ru_direct {
        for suffix in RU_DIRECT_DOMAIN_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},DIRECT"));
        }
        if geo.geosite_available {
            rules.push("GEOSITE,category-ru,DIRECT".to_string());
        }
        if geo.geoip_available {
            rules.push("GEOIP,RU,DIRECT,no-resolve".to_string());
        }
    }
    if presets.social_proxy {
        for suffix in SOCIAL_PROXY_DOMAIN_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},ZASTAVA_PROXY"));
        }
    }
    if presets.ads_reject {
        for suffix in ADS_REJECT_DOMAIN_SUFFIXES {
            rules.push(format!("DOMAIN-SUFFIX,{suffix},REJECT"));
        }
        if geo.geosite_available {
            rules.push("GEOSITE,category-ads-all,REJECT".to_string());
        }
    }
}
