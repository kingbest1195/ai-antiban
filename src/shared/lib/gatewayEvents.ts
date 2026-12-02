import type { GatewayStatsSnapshot, RecentGatewayEvent } from "../../types";
import { status as statusWords } from "../copy/ru";
import { formatCountryWithCode, isBlockedGeoCode } from "./country";
import { formatClock, maskIpsInText } from "./format";

export type GatewayEventFilter = "all" | "failures" | "protected" | "direct";
export type GatewayEventCategory = "direct" | "manualAllow" | "protected" | "failure";

export interface ClassifiedGatewayEvent {
  category: GatewayEventCategory;
  action: string;
  countryLabel: string;
  statusLabel: string;
}

const FAILURE_ACTIONS = new Set(["BLOCKED", "ROUTE_DOWN", "HELD", "INTERCEPTED"]);

/** Фильтрует служебный псевдохост `"all"` и возвращает события от новых к старым. */
export function visibleGatewayEvents(events: RecentGatewayEvent[] | null | undefined): RecentGatewayEvent[] {
  return (events ?? [])
    .filter((ev) => ev.host?.trim().toLowerCase() !== "all")
    .slice()
    .reverse();
}

/** Классифицирует событие шлюза по категории отображения и подписи статуса. */
export function classifyGatewayEvent(ev: RecentGatewayEvent): ClassifiedGatewayEvent {
  const action = ev.action?.trim().toUpperCase() ?? "";
  const isDirect =
    action === "DIRECT" ||
    ev.kind === "direct" ||
    ev.provider?.toLowerCase() === "non-ai" ||
    ev.country === "DIRECT";
  const isManualAllow =
    action === "MANUAL_ALLOW" || (action === "PROTECTED" && isBlockedGeoCode(ev.country));
  const isProtected = action === "PROTECTED" && !isManualAllow;
  const countryLabel = ev.country ? formatCountryWithCode(ev.country) || ev.country : "";

  if (isDirect) {
    return { category: "direct", action, countryLabel, statusLabel: statusWords.direct };
  }
  if (isManualAllow) {
    return {
      category: "manualAllow",
      action,
      countryLabel,
      statusLabel: countryLabel ? `${statusWords.manualAllow} · ${countryLabel}` : statusWords.manualAllow,
    };
  }
  if (isProtected) {
    return {
      category: "protected",
      action,
      countryLabel,
      statusLabel: countryLabel ? `${statusWords.protected} · ${countryLabel}` : statusWords.protected,
    };
  }
  return { category: "failure", action, countryLabel, statusLabel: statusWords.blocked };
}

/** Проверяет, попадает ли событие под выбранный чип-фильтр ленты. */
export function matchesGatewayEventFilter(ev: RecentGatewayEvent, filter: GatewayEventFilter): boolean {
  if (filter === "all") return true;
  const { category, action } = classifyGatewayEvent(ev);
  if (filter === "direct") return category === "direct";
  if (filter === "protected") {
    return (action === "PROTECTED" || action === "MANUAL_ALLOW") && category !== "direct";
  }
  if (filter === "failures") {
    return FAILURE_ACTIONS.has(action) || category === "failure";
  }
  return true;
}

/** Удаляет PII, IP-адреса, ключи доступа и локальные пути из текста диагностического лога. */
export function sanitizeGatewayLogText(raw: string): string {
  if (!raw) return "";
  let cleaned = raw
    .replace(/zastava:\/\/[^\s,;<>"]+/gi, "zastava://[REDACTED]")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^@\s/]+)@/gi, "$1[REDACTED]@")
    .replace(/\b(Bearer)\s+[A-Za-z0-9._~+/-]+=*/gi, "$1 [REDACTED]")
    .replace(
      /\b(token|password|passwd|secret|api_key|apikey|session_key|auth)\s*[:=]\s*[^\s,;]+/gi,
      "$1=[REDACTED]",
    )
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[EMAIL]")
    .replace(/\/Users\/[^/\s]+/g, "/Users/[USER]")
    .replace(/[A-Za-z]:\\Users\\[^\\\s]+/g, "C:\\Users\\[USER]");
  cleaned = maskIpsInText(cleaned, true);
  return cleaned;
}

/** Форматирует обезличенный текстовый лог событий шлюза для копирования в буфер обмена. */
export function formatGatewayEventsLog(
  events: RecentGatewayEvent[],
  stats: GatewayStatsSnapshot | null,
  filter: GatewayEventFilter = "all",
): string {
  const header = [
    "Zastava — Лента событий шлюза",
    `Фильтр: ${filter} | Записей: ${events.length}`,
    stats
      ? `Итого: защищено=${stats.protected_ai_requests}, сбоев=${stats.intercepted_leaks}, напрямую=${stats.direct_bypassed_requests}`
      : null,
  ]
    .filter(Boolean)
    .join("\n");

  if (events.length === 0) {
    return `${header}\n(Событий нет)`;
  }

  const lines = events.map((ev) => {
    const { statusLabel, action } = classifyGatewayEvent(ev);
    const time = formatClock(ev.timestamp) || "--:--:--";
    const host = sanitizeGatewayLogText(ev.host || "unknown");
    const provider = sanitizeGatewayLogText(ev.provider || "unknown");
    const actionTag = action || "UNKNOWN";
    return `[${time}] [${actionTag}] ${statusLabel} — ${host} (${provider})`;
  });

  return sanitizeGatewayLogText(`${header}\n${lines.join("\n")}`);
}
