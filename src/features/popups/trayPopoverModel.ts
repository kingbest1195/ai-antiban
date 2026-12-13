import type { ProviderId, RiskReport } from "../../types";
import { countChecks } from "../checks/checksModel";
import { formatTzCity, type TrayPopoverState } from "../../utils/api/trayPopover";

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
};

export function resolvePrimaryProvider(raw?: string | null): ProviderId {
  if (raw === "anthropic" || raw === "openai" || raw === "gemini" || raw === "antigravity") {
    return raw;
  }
  return "anthropic";
}

export function countsFromReport(report: RiskReport): { passed: number; total: number } {
  const counts = countChecks(report.checks ?? []);
  const total = Math.max(counts.applicable, report.applicable_count ?? 0);
  return { passed: counts.ok, total };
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

export function resolveTrayStatusMeta(statusKind: "off" | "alert" | "ok", syncedTargetTz: string | null) {
  if (statusKind === "off") {
    return {
      title: "Защита выключена",
      sub: "Запросы к ИИ идут напрямую",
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
  return {
    title: "Защита активна",
    sub: syncedTargetTz ? `Выход: ${syncedTargetTz}` : "Шлюз контролирует запросы к ИИ",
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

export function resolveTrayDisplayLabels(
  state: TrayPopoverState,
  statusKind: "off" | "alert" | "ok",
  checksPassed: number | null,
  checksTotal: number | null,
) {
  const checksSummary =
    checksPassed !== null && checksTotal !== null ? `${checksPassed} из ${checksTotal}` : "Нет данных";
  const hasRealHome = Boolean(state.home_tz_label || state.home_tz || state.current_os_tz);
  const homeLabel = state.home_tz_label || state.current_os_tz || state.home_tz || "Исходный пояс";
  const targetLabel = state.synced_target_tz || "пояс выхода";
  const matchedCityLabel = formatTzCity(state.current_os_tz || state.synced_target_tz);
  const tzMatched = !state.tz_synced && Boolean(state.tz_matches_exit);
  const tzMismatchText =
    hasRealHome && state.synced_target_tz
      ? `${homeLabel} вместо ${state.synced_target_tz}`
      : hasRealHome
        ? `${homeLabel} (не синхронизирован с выходом)`
        : "Пояс ОС не синхронизирован с выходом";
  const feedText =
    statusKind === "ok"
      ? `${state.protected_requests} защищено · ${state.intercepted_leaks} сбоев · ${state.direct_bypassed_requests} напрямую`
      : "Запросы к ИИ ждут";
  return { checksSummary, homeLabel, targetLabel, matchedCityLabel, tzMatched, tzMismatchText, feedText };
}
