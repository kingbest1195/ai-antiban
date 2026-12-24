import type { ProviderId, RiskReport } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { countryName, normalizeCountryCode } from "../../shared/lib/country";
import { countChecks, resolveEffectiveCheckCounts } from "../checks/checksModel";
import { isTunnelSystemDegraded } from "../tunnel/tunnelHelpers";
import { formatTzCity, type TrayPopoverState } from "../../utils/api/trayPopover";
import type { QuotaDisplayMode } from "../../utils/api/quotaCockpit";
export {
  buildTrayQuotaItems,
  resolveTrayConnectionMeta,
  type TrayConnectionMeta,
  type TrayQuotaItem,
} from "./trayQuotaModel";

export const TRAY_CLOSE_HINT = "Крестик ✕ сворачивает в трей";
export const TRAY_QUIT_LABEL = "Выйти и отключить защиту";

export const DEFAULT_TRAY_STATE: TrayPopoverState = {
  protection_active: true,
  manual_killswitch: false,
  paused: false,
  gate: "open",
  gate_reason: null,
  tz_synced: false,
  home_tz: null,
  home_tz_label: null,
  synced_target_tz: null,
  current_os_tz: null,
  tz_matches_exit: false,
  tz_exit_pending: false,
  real_time: null,
  hour: null,
  keep_system_tz_on_exit: false,
  claude_telemetry_active: false,
  protected_requests: 0,
  intercepted_leaks: 0,
  direct_bypassed_requests: 0,
  popover_visible: true,
  clean_room_profile_id: null,
  clean_room_profile_label: null,
  clean_room_route_label: null,
  clean_room_profile_status: null,
  clean_room_sandbox_running: false,
  ai_exit_label: null,
  ai_exit_country: null,
  ai_exit_tz: null,
  direct_exit_label: null,
  direct_exit_tz: null,
  is_selective_ai_route: false,
  third_party_vpn_conflict: null,
  quota_summary: null,
  vpn_connected: false,
  default_route_is_direct: true,
  key_routed_providers: [],
};

export function resolvePrimaryProvider(raw?: string | null): ProviderId {
  if (raw === "anthropic" || raw === "openai" || raw === "gemini" || raw === "antigravity") {
    return raw;
  }
  return "anthropic";
}

export function countsFromReport(report: RiskReport): { passed: number; total: number } {
  const counts = countChecks(report.checks ?? []);
  const effective = resolveEffectiveCheckCounts(report, report.checks ?? [], counts);
  return { passed: effective.effectivePassed, total: effective.effectiveTotal };
}

export function formatTimeParts(timeZone: string | null | undefined, nowMs: number): { hh: string; mm: string } {
  try {
    const parts = new Intl.DateTimeFormat("ru-RU", {
      ...(timeZone ? { timeZone } : {}),
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).formatToParts(new Date(nowMs));
    const hh = parts.find((p) => p.type === "hour")?.value ?? "00";
    const mm = parts.find((p) => p.type === "minute")?.value ?? "00";
    return { hh, mm };
  } catch {
    return { hh: "00", mm: "00" };
  }
}

function formatTrayCountryLabel(code?: string | null): string {
  const norm = normalizeCountryCode(code);
  if (!norm) return "";
  if (norm === "US") return "США";
  if (norm === "GB") return "Великобритания";
  return countryName(norm) || norm;
}

export function resolveTrayStatusMeta(
  statusKind: "off" | "alert" | "ok",
  stateOrTz: string | TrayPopoverState | null,
  tunnelStatus?: TunnelStatusDto | null,
) {
  const trayState = typeof stateOrTz === "object" && stateOrTz !== null ? stateOrTz : null;
  const vpnConnected = Boolean(trayState?.vpn_connected);

  if (statusKind === "off") {
    return {
      title: "Защита выключена",
      sub: vpnConnected ? "Трафик идёт через ваш VPN" : "Запросы к ИИ идут напрямую",
      mascot: "sleep" as const,
      titleColor: "var(--danger-text)",
      stopLabel: "Включить защиту",
      stopVariant: "primary" as const,
    };
  }
  if (statusKind === "alert") {
    return {
      title: "Трафик к ИИ остановлен",
      sub: "Обычные сайты работают",
      mascot: "alert" as const,
      titleColor: "var(--danger-text)",
      stopLabel: "Возобновить",
      stopVariant: "primary" as const,
    };
  }

  const keyProviders = (trayState?.key_routed_providers ?? []).map((s) => s.trim()).filter(Boolean);
  const isDirectDefault = trayState?.default_route_is_direct ?? !trayState?.is_selective_ai_route;
  const aiPart =
    trayState?.ai_exit_label?.trim() ||
    formatTrayCountryLabel(trayState?.ai_exit_country) ||
    "ключ Заставы";
  const otherPart =
    vpnConnected ||
    trayState?.direct_exit_label === "Ваш VPN" ||
    trayState?.direct_exit_label === "Через ваш VPN"
      ? "через ваш VPN"
      : "напрямую";

  let sub = "Шлюз контролирует запросы к ИИ";
  const isV50TunnelActive =
    tunnelStatus?.state === "running" ||
    (tunnelStatus?.state as string | undefined) === "degraded_to_mixed_port";
  if (isV50TunnelActive) {
    sub = isTunnelSystemDegraded(tunnelStatus)
      ? "Защита ИИ работает"
      : tunnelStatus?.tunnel_mode === "full_vpn_except_ru"
        ? "Весь интернет: через выбранный сервер"
        : "ИИ-трафик: через выбранный сервер";
  } else if (keyProviders.length > 0) {
    sub = `${keyProviders.join(", ")}: ${aiPart} · Остальное: ${otherPart}`;
  } else if (trayState?.is_selective_ai_route || !isDirectDefault) {
    sub = `ИИ: ${aiPart} · Остальное: ${otherPart}`;
  } else if (
    vpnConnected ||
    trayState?.ai_exit_label === "Ваш VPN" ||
    trayState?.ai_exit_label === "Через ваш VPN" ||
    trayState?.direct_exit_label === "Ваш VPN" ||
    trayState?.direct_exit_label === "Через ваш VPN"
  ) {
    sub = "Весь трафик: через ваш VPN";
  } else if (trayState?.default_route_is_direct) {
    sub = "Весь трафик: напрямую";
  } else {
    const syncedTargetTz = typeof stateOrTz === "string" ? stateOrTz : trayState?.synced_target_tz ?? null;
    if (syncedTargetTz) {
      sub = `Выход: ${syncedTargetTz}`;
    }
  }
  return {
    title: "Защита активна",
    sub,
    mascot: "protected" as const,
    titleColor: "var(--ink)",
    stopLabel: "Остановить ИИ",
    stopVariant: "danger" as const,
  };
}

export function resolveTelegramRadioMeta(connected: boolean) {
  return {
    title: "Рация в Telegram",
    statusText: connected ? "На связи" : "Выключена",
    connected,
  };
}

/**
 * Адаптивно форматирует сводку квот для поповера трея (до 3 провайдеров в 1 строку).
 * При длинной строке сначала сжимает разделители (` · ` → `·`), чтобы не провоцировать перенос.
 */
export function formatTrayQuotaSummary(raw?: string | null, maxChars = 52): string | null {
  const clean = raw?.trim();
  if (!clean) return null;
  const parts = clean
    .split(/[·|]/)
    .map((part) => part.trim())
    .filter(Boolean)
    .slice(0, 3);
  if (parts.length === 0) return null;

  const wide = parts.join(" · ");
  if (wide.length <= maxChars) return wide;

  const compact = parts.join("·");
  if (compact.length <= maxChars) return compact;

  const tight = parts.map((p) => p.replace(/\s+/g, " ")).join("/");
  if (tight.length <= maxChars) return tight;

  return `${tight.slice(0, Math.max(1, maxChars - 1)).trimEnd()}…`;
}

export function formatTrayQuotaForMode(
  raw?: string | null,
  mode: QuotaDisplayMode = "used",
  maxChars = 52,
): string | null {
  const clean = raw?.trim();
  if (!clean) return null;
  const converted = clean
    .split(/[·|]/)
    .map((part) => convertTrayQuotaPart(part.trim(), mode))
    .filter(Boolean)
    .join(" · ");
  return formatTrayQuotaSummary(converted, maxChars);
}

function convertTrayQuotaPart(part: string, mode: QuotaDisplayMode): string {
  const remMatch = part.match(/^([A-Za-zА-Яа-я0-9/_-]+):?\s+ост\.\s*(\d{1,3})%$/i);
  if (remMatch) {
    const rem = Math.max(0, Math.min(100, Number(remMatch[2])));
    return mode === "used" ? `${remMatch[1]} ${100 - rem}%` : part;
  }
  const bareMatch = part.match(/^([A-Za-zА-Яа-я0-9/_-]+):?\s+(\d{1,3})%$/);
  if (bareMatch && mode === "remaining") {
    const used = Math.max(0, Math.min(100, Number(bareMatch[2])));
    return `${bareMatch[1]}: ост. ${100 - used}%`;
  }
  return part;
}

export function resolveTrayDisplayLabels(
  state: TrayPopoverState,
  statusKind: "off" | "alert" | "ok",
  checksPassed: number | null,
  checksTotal: number | null,
  quotaMode: QuotaDisplayMode = "used",
) {
  const checksSummary =
    checksPassed !== null && checksTotal !== null ? `${checksPassed} из ${checksTotal}` : "Нет данных";
  const hasRealHome = Boolean(state.home_tz_label || state.home_tz || state.current_os_tz);
  const homeLabel = state.home_tz_label || state.current_os_tz || state.home_tz || "Исходный пояс";
  const effectiveTargetTz = state.is_selective_ai_route
    ? (state.ai_exit_tz || state.synced_target_tz)
    : state.synced_target_tz;
  const targetLabel = effectiveTargetTz || "пояс выхода";
  const matchedCityLabel = formatTzCity(state.current_os_tz || effectiveTargetTz);
  const tzMatched = !state.tz_synced && state.tz_matches_exit === true;
  const tzPending = !state.tz_synced && !tzMatched && state.tz_exit_pending === true;
  const tzMismatchText =
    hasRealHome && effectiveTargetTz
      ? `${homeLabel} вместо ${effectiveTargetTz}`
      : hasRealHome
        ? `${homeLabel} (не синхронизирован с выходом)`
        : "Пояс ОС не синхронизирован с выходом";
  const feedText =
    statusKind === "ok"
      ? `${state.protected_requests} защищено · ${state.intercepted_leaks} сбоев · ${state.direct_bypassed_requests} напрямую`
      : "Запросы к ИИ ждут";
  const quotaSummaryText = formatTrayQuotaForMode(state.quota_summary, quotaMode);
  return {
    checksSummary,
    homeLabel,
    targetLabel,
    matchedCityLabel,
    tzMatched,
    tzPending,
    tzMismatchText,
    feedText,
    quotaSummaryText,
  };
}
