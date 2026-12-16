import type { AppStateData, CheckResult, IpType, NetworkTelemetry, PartialAudit, RiskReport } from "../../types";
import { checks as copy } from "../../shared/copy/ru";
import type { CheckGroupId, CheckId } from "../../shared/copy/ru";
import { formatCountryWithCode } from "../../shared/lib/country";
import { resolvePinnedIp } from "../../shared/lib/format";
import {
  EXEMPT_DNS_CODES,
  isExemptDnsUnknown,
  resolveEffectiveCheckCounts,
  type EffectiveCheckCounts,
} from "./checksEffectiveCounts";

export {
  EXEMPT_DNS_CODES,
  isExemptDnsUnknown,
  resolveEffectiveCheckCounts,
  type EffectiveCheckCounts,
};

/** Что можно сделать с непройденной проверкой. */
export type CheckAction = "pin" | "sync-timezone" | "guide";

/** Пара «название — значение» второго уровня. mono — только для IP, доменов и кодов. */
export interface CheckDatum {
  label: string;
  value: string;
  mono: boolean;
}

export interface CheckItem {
  /** Известный id или `extra_<позиция>` для проверки сверх известных. */
  id: string;
  group: CheckGroupId;
  title: string;
  what: string;
  result: CheckResult;
  cls: CheckClass;
  ok: boolean;
  /** Проверки нет в отчёте: строка показывает «Нет данных». */
  missing: boolean;
  data: CheckDatum[];
  /** Главное действие непройденной проверки. */
  action: CheckAction | null;
  /** «Что делать» при замечании или «не удалось проверить»; у проверок без такого текста null. */
  advice: string | null;
  /** Результата ещё нет: проверка идёт. Это не «не удалось проверить» и не «нет данных». */
  pending: boolean;
  /** Пояснение и шаги, когда проверку нельзя довести до вывода (расхождение источников DNS и т. п.). */
  help: CheckHelp | null;
}

/** Почему так бывает и что сделать (тексты — в copy/ru/checks.ts). */
export interface CheckHelp {
  intro?: string | null;
  why: string;
  steps: string[];
  /** Есть надёжная ссылка на настройки сети ОС: можно показать «Открыть настройки DNS». */
  canOpenNetworkSettings: boolean;
  /** Активен системный VPN (TUN / fake-IP): DNS управляется VPN, кнопку ОС скрываем. */
  vpnManagedDns?: boolean;
}

export interface CheckGroup {
  id: CheckGroupId;
  title: string;
  items: CheckItem[];
}

/**
 * ok — пройдена; warn/crit — замечание; unknown — не удалось проверить; na — не применима (вне счёта);
 * pending — проверка ещё идёт (результата нет; в счёт «хорошо» и «плохо» не входит).
 */
export type CheckClass = "ok" | "warn" | "crit" | "unknown" | "na" | "pending";

/** Единственное место, где статус превращается в класс. Всё незнакомое — unknown, никогда не ok. */
export function classify(c: CheckResult): CheckClass {
  switch (c.status) {
    case "ok":
    case "green":
      return "ok";
    case "warning":
    case "yellow":
      return "warn";
    case "critical":
    case "red":
      return "crit";
    default:
      return c.reason === "not_applicable" ? "na" : "unknown";
  }
}

export const isOkStatus = (c: CheckResult) => classify(c) === "ok";
export const isCriticalStatus = (c: CheckResult) => classify(c) === "crit";

/** Отчёт «жёлтый» только из-за непроверенного: замечаний (warn/crit) в нём нет. */
export function isYellowOnlyUnknown(report: RiskReport | null | undefined, results: CheckResult[]): boolean {
  if (!report || report.overall_status !== "yellow") return false;
  const c = countChecks(results);
  return c.unknown > 0 && c.warn === 0 && c.crit === 0;
}

export interface CheckCounts {
  ok: number;
  warn: number;
  crit: number;
  unknown: number;
  na: number;
  /** Проверки без результата: не хорошие и не плохие. */
  pending: number;
  /** M в «N из M»: все проверки, кроме «не применимо». */
  applicable: number;
}

export function countChecks(results: CheckResult[]): CheckCounts {
  const n: CheckCounts = { ok: 0, warn: 0, crit: 0, unknown: 0, na: 0, pending: 0, applicable: 0 };
  for (const r of results) n[classify(r)] += 1;
  n.applicable = n.ok + n.warn + n.crit + n.unknown;
  return n;
}

/** Счётчики по строкам экрана: строка без результата считается ожиданием, а не неизвестным. */
function countItems(items: CheckItem[]): CheckCounts {
  const done = items.filter((i) => !i.pending);
  const n = countChecks(done.map((i) => i.result));
  n.pending = items.length - done.length;
  return n;
}

/** Порядок задан шлюзом: report.checks содержит эти проверки на этих местах; всё, что дальше, показываем обобщённой строкой. */
const ORDER: { id: CheckId; group: CheckGroupId; index: number }[] = [
  { id: "geo_matrix", group: "address", index: 0 },
  { id: "claude_exit", group: "address", index: 13 },
  { id: "asn", group: "address", index: 4 },
  { id: "dnsbl", group: "address", index: 3 },
  { id: "reverse_dns", group: "address", index: 9 },
  { id: "pinning", group: "stability", index: 1 },
  { id: "travel", group: "stability", index: 2 },
  { id: "ipv6", group: "leaks", index: 5 },
  { id: "dns", group: "leaks", index: 6 },
  { id: "dns_country", group: "leaks", index: 10 },
  { id: "wifi_geo", group: "leaks", index: 8 },
  { id: "timezone", group: "environment", index: 7 },
  { id: "locale_hygiene", group: "environment", index: 11 },
  { id: "udp_stun", group: "leaks", index: 12 },
];

const GROUP_ORDER: CheckGroupId[] = ["address", "stability", "leaks", "environment"];

/** Результат по месту в report.checks; для первых проверок страхуемся именованными полями отчёта. */
function resultAt(report: RiskReport, id: CheckId, index: number): CheckResult | null {
  const named: Partial<Record<CheckId, CheckResult>> = {
    geo_matrix: report.geo_result,
    pinning: report.pinning_result,
    travel: report.travel_result,
    dnsbl: report.dnsbl_result,
    asn: report.asn_result,
    ipv6: report.ipv6_result,
    timezone: report.timezone_result,
  };
  return named[id] ?? report.checks?.[index] ?? null;
}

/** «ответили N из M» из текста проверки: число зон берём из данных, а не из константы. */
function answeredZones(report: RiskReport): string | null {
  const m = /ответили\s+(\d+)\s+из\s+(\d+)/i.exec(report.dnsbl_result?.message ?? "");
  return m ? `${m[1]} из ${m[2]}` : null;
}

function dataFor(id: CheckId, report: RiskReport, state: AppStateData | null): CheckDatum[] {
  const t = report.telemetry;
  const d = copy.data;
  const out: CheckDatum[] = [];
  const add = (label: string, value: string | null | undefined, mono: boolean) => {
    if (value) out.push({ label, value, mono });
  };
  switch (id) {
    case "geo_matrix":
      add(d.country, formatCountryWithCode(t.country_code) || t.country_code, false);
      add(d.ip, t.ip, true);
      break;
    case "asn": {
      const type = ipTypeOf(report.asn_result);
      add(d.ipType, type ? copy.ipType.names[type] : null, false);
      add(d.asn, t.asn ? `AS${t.asn}` : null, true);
      add(d.provider, t.isp || t.org, false);
      break;
    }
    case "dnsbl":
      add(d.result, report.dnsbl_clean_count, false);
      add(d.answeredZones, answeredZones(report), false);
      break;
    case "reverse_dns":
      add(d.ip, t.ip, true);
      break;
    case "pinning": {
      const pinnedIp = resolvePinnedIp(state, report.provider);
      add(d.pinnedIp, pinnedIp, true);
      if (!pinnedIp) out.push({ label: d.pinnedIp, value: d.notPinned, mono: false });
      add(d.mode, state?.strict_pinning_enabled ? d.strict : d.notify, false);
      break;
    }
    case "travel":
      add(d.country, formatCountryWithCode(t.country_code) || t.country_code, false);
      break;
    case "timezone":
      add(d.zoneIp, t.timezone, true);
      add(d.zoneAi, state?.synced_ai_timezone, true);
      break;
    case "locale_hygiene":
      add(d.zoneAi, state?.synced_ai_timezone, true);
      break;
    default:
      break;
  }
  return out;
}

function actionFor(id: string, result: CheckResult, cls: CheckClass): CheckAction | null {
  if (cls === "ok" || cls === "unknown" || cls === "na") return null;
  if (id === "pinning") return "pin";
  if (id === "timezone" || id === "locale_hygiene") return "sync-timezone";
  return result.guide_ref ? "guide" : null;
}

/** Тип адреса из проверки репутации адреса (структурное поле, а не разбор текста). */
export function ipTypeOf(result: CheckResult | null | undefined): IpType | null {
  const t = result?.detail?.ip_type;
  return t && t in copy.ipType.names ? t : null;
}

/** Подпись под названием проверки: у «Провайдера адреса» добавляется тип, если он известен. */
function whatFor(id: string, base: string, result: CheckResult, missing: boolean): string {
  if (id !== "asn" || missing) return base;
  const type = ipTypeOf(result);
  return type && type !== "unknown" ? `${base} ${copy.ipType.line(copy.ipType.short[type])}` : base;
}

function adviceFor(id: CheckId, cls: CheckClass, result: CheckResult): string | null {
  if (id === "asn") {
    if (cls === "warn" || cls === "crit") {
      const type = ipTypeOf(result);
      return type === "tor" ? copy.advice.asn.tor : type === "vpn" ? copy.advice.asn.vpn : null;
    }
    return cls === "unknown" && result.code === "TOR_LIST_UNAVAILABLE" ? copy.advice.asn.listUnavailable : null;
  }
  const text = (copy.advice as Partial<Record<Exclude<CheckId, "asn">, { warn: string; unknown: string }>>)[id];
  if (!text) return null;
  if (cls === "warn" || cls === "crit") return text.warn;
  if (cls === "unknown") return text.unknown;
  return null;
}

/** Коды проверки DNS, для которых показываем разбор: источники не дали вывода. */
const DNS_UNRESOLVED = /^DNS_(WHOAMI_|RESOLVER_GEO_)/;

/** Пояснение и шаги для «DNS-серверов», когда резолвер определить не удалось, и для «Выхода к ИИ». */
function helpFor(
  id: string,
  result: CheckResult,
  cls: CheckClass,
  systemVpnActive = false,
): CheckHelp | null {
  if (id === "claude_exit" && (cls === "warn" || cls === "crit")) {
    if (result.code === "PROVIDER_EXIT_SPLIT_MISMATCH") {
      return {
        why: copy.claudeExitHelp.splitMismatch.why,
        steps: [...copy.claudeExitHelp.splitMismatch.steps],
        canOpenNetworkSettings: false,
      };
    }
    if (result.code === "PROVIDER_EXIT_BLOCKED_COUNTRY") {
      return {
        why: copy.claudeExitHelp.blockedCountry.why,
        steps: [...copy.claudeExitHelp.blockedCountry.steps],
        canOpenNetworkSettings: false,
      };
    }
  }
  if (cls !== "unknown" || (id !== "dns" && id !== "dns_country")) return null;
  if (!DNS_UNRESOLVED.test(result.code)) return null;
  const by = copy.dnsHelp.byCode as Record<string, { why: string; steps: readonly string[] } | undefined>;
  const entry = by[result.code] ?? copy.dnsHelp.fallback;
  const vpnManagedDns = Boolean(systemVpnActive || result.code === "DNS_WHOAMI_FAKE_IP");
  const steps = vpnManagedDns
    ? entry.steps.filter((s) => !/откройте настройки (?:dns|сети)/i.test(s))
    : [...entry.steps];
  return {
    intro: copy.dnsHelp.intro,
    why: entry.why,
    steps,
    canOpenNetworkSettings: !vpnManagedDns,
    vpnManagedDns,
  };
}

/** Заглушка для проверки, которой нет в отчёте: не пропадает из счёта, а считается «не удалось проверить». */
function missingResult(): CheckResult {
  return { status: "unknown", code: "CHECK_MISSING", message: copy.missingMessage, reason: "no_data" };
}

export interface BuiltChecks {
  groups: CheckGroup[];
  items: CheckItem[];
  counts: CheckCounts;
  /** M в «N из M»: из отчёта (applicable_count) или из числа проверок; берётся большее. */
  total: number;
  effectivePassed: number;
  effectiveTotal: number;
  dnsProbeExemptCount: number;
  dnsProbeExempt: boolean;
  nonExemptUnknown: number;
}

/** Проверки отчёта, сгруппированные по смыслу. Без побочных эффектов. */
export function buildChecks(
  report: RiskReport,
  state: AppStateData | null,
  opts?: { systemVpnActive?: boolean },
): BuiltChecks {
  const systemVpnActive = Boolean(opts?.systemVpnActive);
  const items: CheckItem[] = [];
  const push = (id: string, group: CheckGroupId, result: CheckResult, missing: boolean) => {
    const known = id in copy.items;
    const cls = classify(result);
    items.push({
      id,
      group,
      title: known ? copy.items[id as CheckId].title : copy.extra.title,
      what: known ? whatFor(id, copy.items[id as CheckId].what, result, missing) : copy.extra.what,
      result,
      cls,
      ok: cls === "ok",
      missing,
      data: known ? dataFor(id as CheckId, report, state) : [],
      action: actionFor(id, result, cls),
      advice: known ? adviceFor(id as CheckId, cls, result) : null,
      pending: false,
      help: known ? helpFor(id, result, cls, systemVpnActive) : null,
    });
  };
  for (const spec of ORDER) {
    const found = resultAt(report, spec.id, spec.index);
    push(spec.id, spec.group, found ?? missingResult(), !found);
  }
  // Проверки сверх известных мест не теряем.
  const known = Math.max(...ORDER.map((o) => o.index)) + 1;
  (report.checks ?? []).slice(known).forEach((result, i) => push(`extra_${known + i}`, "leaks", result, false));

  const groups = GROUP_ORDER.map((id) => ({
    id,
    title: copy.groups[id],
    items: items.filter((i) => i.group === id),
  })).filter((g) => g.items.length > 0);
  const counts = countChecks(items.map((i) => i.result));
  const total = Math.max(counts.applicable, report.applicable_count ?? 0);
  const exemptFromItems = items.filter((item) => isExemptDnsUnknown(item.id, item.result)).length;
  const dnsProbeExemptCount =
    typeof report.dns_probe_exempt_count === "number" ? report.dns_probe_exempt_count : exemptFromItems;
  const dnsProbeExempt = Boolean(report.dns_probe_exempt) || dnsProbeExemptCount > 0;
  const effectiveTotal =
    typeof report.effective_total_count === "number" && report.effective_total_count > 0
      ? report.effective_total_count
      : Math.max(0, total - dnsProbeExemptCount);
  const effectivePassed =
    typeof report.effective_passed_count === "number" && (report.effective_total_count ?? 0) > 0
      ? report.effective_passed_count
      : counts.ok;
  const nonExemptUnknown = Math.max(0, counts.unknown - dnsProbeExemptCount);
  return {
    groups,
    items,
    counts,
    total,
    effectivePassed,
    effectiveTotal,
    dnsProbeExemptCount,
    dnsProbeExempt,
    nonExemptUnknown,
  };
}

/** Заглушка, пока результата нет: в счёт не попадает (см. `pending`). */
const PENDING_RESULT: CheckResult = { status: "unknown", code: "CHECK_PENDING", message: "", reason: "no_data" };

/** Пустая телеметрия: нужна только для разбора, пока адрес выхода ещё не пришёл. */
const NO_TELEMETRY: NetworkTelemetry = { ip: "", country_code: "", resolved_at: 0 };

/**
 * Строки экрана, пока отчёта ещё нет: готовые проверки (по событиям аудита) рисуются как обычно,
 * остальные — «Проверяем…». Всё, чего нет, не считается ни пройденным, ни непройденным.
 */
export function buildPendingChecks(partial: PartialAudit | null, state: AppStateData | null): BuiltChecks {
  const checks = partial?.checks ?? [];
  // Синтетический отчёт нужен только для общей сборки строк; наружу он не уходит.
  const stub = (i: number) => checks[i] ?? PENDING_RESULT;
  const synthetic = {
    provider: partial?.provider ?? "anthropic",
    overall_status: "yellow",
    trust_score: 0,
    telemetry: partial?.telemetry ?? NO_TELEMETRY,
    geo_result: stub(0),
    pinning_result: stub(1),
    travel_result: stub(2),
    dnsbl_result: stub(3),
    dnsbl_clean_count: "",
    asn_result: stub(4),
    ipv6_result: stub(5),
    timezone_result: stub(7),
    checks: ORDER.reduce<CheckResult[]>((acc, o) => {
      acc[o.index] = stub(o.index);
      return acc;
    }, []),
  } satisfies RiskReport;
  const built = buildChecks(synthetic, state);
  const items = built.items.map((item): CheckItem => {
    const index = ORDER.find((o) => o.id === item.id)?.index;
    if (index === undefined || checks[index]) return item;
    return { ...item, cls: "pending", pending: true, ok: false, missing: false, data: [], action: null, advice: null, help: null };
  });
  const groups = built.groups.map((g) => ({ ...g, items: items.filter((i) => i.group === g.id) }));
  const counts = countItems(items);
  return {
    groups,
    items,
    counts,
    total: items.length,
    effectivePassed: counts.ok,
    effectiveTotal: items.length,
    dnsProbeExemptCount: 0,
    dnsProbeExempt: false,
    nonExemptUnknown: counts.unknown,
  };
}

/** Сколько проверок уже дало результат из скольких всего (для «Проверено N из M»). */
export function progressOf(built: BuiltChecks): { done: number; total: number } {
  return { done: built.items.length - built.counts.pending, total: built.items.length };
}

export {
  PROVIDER_CHECK_MATRIX,
  PROVIDER_ORDER,
  partitionChecksForProvider,
  pickWorstProvider,
  pickWorstReport,
  priorityOfCheck,
  type CheckPriorityInfo,
  type CheckPriorityTier,
  type PrioritizedCheckItem,
  type ProviderPrioritySpec,
} from "./checksPriority";

/** Непройденные проверки отчёта (замечание, критично, не удалось проверить; «не применимо» не считается). Берётся из того же кода, что строит экран. */
export function failedChecks(report: RiskReport, state: AppStateData | null): CheckItem[] {
  return buildChecks(report, state).items.filter((i) => i.cls === "warn" || i.cls === "crit" || i.cls === "unknown");
}
