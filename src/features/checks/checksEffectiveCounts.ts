import type { CheckResult, RiskReport } from "../../types";

export const EXEMPT_DNS_CODES: ReadonlySet<string> = new Set([
  "DNS_WHOAMI_TIMEOUT",
  "DNS_WHOAMI_UNREACHABLE",
  "DNS_WHOAMI_UNSUPPORTED",
  "DNS_WHOAMI_EMPTY",
  "DNS_WHOAMI_SINGLE_SOURCE",
  "DNS_WHOAMI_DISAGREE",
  "DNS_RESOLVER_GEO_UNAVAILABLE",
  "DNS_COUNTRY_NO_EXIT",
  "DNS_UNSUPPORTED_OS",
  "DNS_RESOLVERS_UNREADABLE",
  "DNS_RESOLVERS_EMPTY",
  "CHECK_TIMEOUT",
  "CHECK_INTERNAL_ERROR",
]);

function isUnknownStatus(status: CheckResult["status"]): boolean {
  return status !== "ok" && status !== "green" && status !== "warning" && status !== "yellow" && status !== "critical" && status !== "red";
}

/** Соответствует `scoring::is_exempt_dns_unknown`: временная недоступность DNS-пробы (не fake-IP). */
export function isExemptDnsUnknown(idOrIndex: string | number, result: CheckResult): boolean {
  const isDnsProbe = idOrIndex === "dns" || idOrIndex === "dns_country" || idOrIndex === 6 || idOrIndex === 10;
  return isDnsProbe && isUnknownStatus(result.status) && result.reason !== "not_applicable" && EXEMPT_DNS_CODES.has(result.code);
}

export interface EffectiveCheckCounts {
  effectivePassed: number;
  effectiveTotal: number;
  dnsProbeExemptCount: number;
  dnsProbeExempt: boolean;
  nonExemptUnknown: number;
}

/** Синхронный подсчёт готовности (например, 12 из 12 при освобождённых DNS_WHOAMI_*). */
export function resolveEffectiveCheckCounts(
  report: RiskReport | null | undefined,
  checks: CheckResult[],
  rawCounts: { ok: number; unknown: number; applicable: number },
  rawTotal?: number,
): EffectiveCheckCounts {
  const total = rawTotal ?? Math.max(rawCounts.applicable, report?.applicable_count ?? 0);
  const hasIndexedChecks = Boolean(report?.checks && report.checks.length > 0);
  const derivedExempt = hasIndexedChecks
    ? checks.filter((res, idx) => isExemptDnsUnknown(idx, res)).length
    : 0;
  const dnsProbeExemptCount =
    typeof report?.dns_probe_exempt_count === "number" ? report.dns_probe_exempt_count : derivedExempt;
  const dnsProbeExempt = Boolean(report?.dns_probe_exempt) || dnsProbeExemptCount > 0;
  const effectiveTotal =
    typeof report?.effective_total_count === "number" && report.effective_total_count > 0
      ? report.effective_total_count
      : Math.max(0, total - dnsProbeExemptCount);
  const effectivePassed =
    typeof report?.effective_passed_count === "number" && (report.effective_total_count ?? 0) > 0
      ? report.effective_passed_count
      : rawCounts.ok;
  const nonExemptUnknown = Math.max(0, rawCounts.unknown - dnsProbeExemptCount);
  return {
    effectivePassed,
    effectiveTotal,
    dnsProbeExemptCount,
    dnsProbeExempt,
    nonExemptUnknown,
  };
}
