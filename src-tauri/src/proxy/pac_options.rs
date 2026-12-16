//! Optional PAC domain routing flags and domain normalization helpers.

use crate::auditor::geo_matrix::{
    CREATOR_PRESET_DOMAINS, GITHUB_OAUTH_DOMAINS, PAYMENT_AND_KYC_DOMAINS, PERPLEXITY_DOMAINS,
    X_OAUTH_DOMAINS,
};
use crate::auditor::rules::ProviderMatrix;

/// Opt-in domain groups for PAC script generation and gateway CONNECT routing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacFilterOptions {
    pub proxy_github_oauth: bool,
    pub proxy_x_oauth: bool,
    pub proxy_perplexity: bool,
    pub creator_preset_enabled: bool,
}

pub(super) fn normalize_matrix_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub(super) fn append_unique_domains<'a>(
    domains: &mut Vec<String>,
    extra: impl IntoIterator<Item = &'a str>,
) {
    if domains.is_empty() {
        return;
    }
    for raw in extra {
        let d = normalize_matrix_domain(raw);
        if !d.is_empty()
            && !domains
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&d))
        {
            domains.push(d);
        }
    }
}

pub(super) fn append_payment_and_kyc_domains(domains: &mut Vec<String>) {
    let used_runtime = crate::auditor::rules::with_runtime_provider_matrix(|matrix| {
        if let Some(m) = matrix
            && !m.payment_kyc_domains.is_empty()
        {
            append_unique_domains(domains, m.payment_kyc_domains.iter().map(String::as_str));
            true
        } else {
            false
        }
    });
    if !used_runtime {
        append_unique_domains(domains, PAYMENT_AND_KYC_DOMAINS.iter().copied());
    }
}

pub(super) fn append_matrix_payment_and_kyc_domains(
    matrix: &ProviderMatrix,
    domains: &mut Vec<String>,
) {
    append_unique_domains(
        domains,
        matrix.payment_kyc_domains.iter().map(String::as_str),
    );
    if matrix.payment_kyc_domains.is_empty() {
        append_payment_and_kyc_domains(domains);
    }
}

pub(super) fn append_optional_pac_domains(domains: &mut Vec<String>, opts: PacFilterOptions) {
    if opts.proxy_github_oauth {
        append_unique_domains(domains, GITHUB_OAUTH_DOMAINS.iter().copied());
    }
    if opts.proxy_x_oauth {
        append_unique_domains(domains, X_OAUTH_DOMAINS.iter().copied());
    }
    if opts.proxy_perplexity {
        append_unique_domains(domains, PERPLEXITY_DOMAINS.iter().copied());
    }
    if opts.creator_preset_enabled {
        for raw in CREATOR_PRESET_DOMAINS {
            let d = normalize_matrix_domain(raw);
            if !d.is_empty()
                && !domains
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&d))
            {
                domains.push(d);
            }
        }
    }
}
