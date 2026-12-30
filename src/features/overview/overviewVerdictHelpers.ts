import type { AppStateData, RiskReport } from "../../types";
import { resolvePinnedIp } from "../../shared/lib/format";

/** Список санкционных и гео-заблокированных стран (как в `src-tauri/src/core/sanctions.rs`). */
export const SANCTIONED_OR_BLOCKED_COUNTRIES: ReadonlySet<string> = new Set([
  "RU",
  "BY",
  "IR",
  "KP",
  "SY",
  "CU",
  "HK",
  "CN",
  "MO",
]);

/** Точный allowlist legacy-кодов без поля `reason`, не блокирующих вердикт. */
const NON_BLOCKING_LEGACY_INCOMPLETE_CODES: ReadonlySet<string> = new Set([
  "os_location_not_applicable",
]);

/** Проверяет, входит ли 2-буквенный ISO-код страны в санкционный/заблокированный список. */
export function isSanctionedOrBlockedCountry(code?: string | null): boolean {
  if (!code) return false;
  const normalized = code.trim().toUpperCase();
  return SANCTIONED_OR_BLOCKED_COUNTRIES.has(normalized);
}

export function normalizeIsoCountry(code?: string | null): string | null {
  if (!code) return null;
  const trimmed = code.trim().toUpperCase();
  if (!trimmed || trimmed === "--" || trimmed === "—") return null;
  return /^[A-Z]{2}$/.test(trimmed) ? trimmed : null;
}

/** Определяет, совпадает ли текущий IP с закреплённым IP для активного провайдера/профиля. */
export function resolveIsPinnedIpMatch(
  state: AppStateData | null | undefined,
  activeReport: RiskReport | null | undefined,
  currentIp?: string | null,
): boolean {
  const pinnedIp = (
    resolvePinnedIp(state, activeReport?.provider) ??
    resolvePinnedIp(state) ??
    ""
  ).trim();
  const actualIp = (activeReport?.telemetry?.ip || currentIp || "").trim();
  if (!pinnedIp || pinnedIp === "--" || pinnedIp === "—") return false;
  if (!actualIp || actualIp === "--" || actualIp === "—") return false;
  return pinnedIp === actualIp;
}

/** Компактный русский формат оставшегося времени охлаждения (`3 ч 42 мин`, `18 мин`, `45 с`). */
export function formatCooldownRemaining(totalSeconds: number): string {
  if (!Number.isFinite(totalSeconds) || totalSeconds <= 0) return "";
  const sec = Math.floor(totalSeconds);
  const hours = Math.floor(sec / 3600);
  const minutes = Math.floor((sec % 3600) / 60);
  if (hours > 0) {
    return minutes > 0 ? `${hours} ч ${minutes} мин` : `${hours} ч`;
  }
  if (minutes > 0) {
    return `${minutes} мин`;
  }
  return `${sec} с`;
}

/**
 * Определяет, является ли incomplete/unknown проверка неблокирующей.
 * Строго `reason === "not_applicable"`, либо для legacy-пейлоадов без `reason` —
 * точный allowlist `os_location_not_applicable` (без substring match).
 */
export function isNonBlockingIncompleteCheck(code: string, reason?: string | null): boolean {
  if (reason === "not_applicable") return true;
  if (!reason) {
    return NON_BLOCKING_LEGACY_INCOMPLETE_CODES.has(code.trim().toLowerCase());
  }
  return false;
}

/** Проверяет, содержит ли неполный отчёт хотя бы одну блокирующую проверку. */
export function hasBlockingIncompleteCheck(report: RiskReport | null): boolean {
  if (!report?.incomplete) return false;
  const checks = report.checks;
  if (!Array.isArray(checks) || checks.length === 0) return true;
  let sawNonBlockingInfo = false;
  for (const c of checks) {
    if (c.status === "critical" || c.status === "red") return true;
    if (c.status === "unknown") {
      if (isNonBlockingIncompleteCheck(c.code, c.reason)) {
        sawNonBlockingInfo = true;
      } else {
        return true;
      }
    } else if (c.reason === "not_applicable") {
      sawNonBlockingInfo = true;
    }
  }
  return !sawNonBlockingInfo;
}
