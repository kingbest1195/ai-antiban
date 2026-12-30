import { providers as providerCopy } from "../../shared/copy/ru";
import type { AppCoverageItem, AppStateData, CoverageSnapshot, ProviderId } from "../../types";
import { isDirectByMode, isSystemVpnAdvisoryApp } from "../coverage/coverageModel";
import type { ActiveAppPillStatus } from "../mascot";

export type ActiveAppPillTone = "ok" | "warn" | "danger" | "neutral";

export interface ActiveAppPillItem {
  app: AppCoverageItem;
  pillStatus: ActiveAppPillStatus;
  tone: ActiveAppPillTone;
  rank: number;
  statusLabel: string;
  hintText: string | null;
  title: string;
}

export interface ActiveAppsStripModel {
  totalRunning: number;
  visible: ActiveAppPillItem[];
  overflowCount: number;
  protectionOn: boolean;
}

export interface ManualOverrideSummary {
  providerIds: string[];
  providerNames: string[];
  hasSessionAllow: boolean;
  persistedIpCount: number;
  summaryText: string;
}

function classifyRunningApp(
  app: AppCoverageItem,
  snapshot: CoverageSnapshot | null | undefined,
  protectionOn: boolean,
): ActiveAppPillItem {
  const reopenHint = app.needs_reopen_hint?.trim() || null;
  const directByMode = isDirectByMode(app, snapshot?.cli_mode);
  const systemVpnAdvisory = isSystemVpnAdvisoryApp(app);
  const ownFullVpnActive = snapshot?.own_full_vpn_active === true;

  let pillStatus: ActiveAppPillStatus;
  let tone: ActiveAppPillTone;
  let rank: number;
  let statusLabel: string;

  if (app.bypass_suspected && !ownFullVpnActive) {
    pillStatus = "bypass_suspected";
    tone = "danger";
    rank = 0;
    statusLabel = "Возможен обход";
  } else if (ownFullVpnActive && !directByMode && !systemVpnAdvisory && app.status !== "off") {
    pillStatus = "protected";
    tone = "ok";
    rank = 5;
    statusLabel = app.status === "confirmed" ? "Под защитой" : "Через туннель";
  } else if (reopenHint) {
    pillStatus = "needs_reopen";
    tone = "warn";
    rank = 1;
    statusLabel = "Нужен перезапуск";
  } else if (app.status === "off" && !directByMode && !systemVpnAdvisory) {
    pillStatus = "bypass_suspected";
    tone = "danger";
    rank = 2;
    statusLabel = "Не настроено";
  } else if (!protectionOn && !directByMode && !systemVpnAdvisory) {
    pillStatus = "bypass_suspected";
    tone = "warn";
    rank = 3;
    statusLabel = "Защита выключена";
  } else if (app.status === "configured" || app.status === "unknown") {
    pillStatus = "needs_reopen";
    tone = "warn";
    rank = 4;
    statusLabel = app.status === "configured" ? "Ждём запрос" : "Неизвестно";
  } else if (app.status === "confirmed") {
    pillStatus = "protected";
    tone = "ok";
    rank = 5;
    statusLabel = "Под защитой";
  } else {
    pillStatus = "needs_reopen";
    tone = "neutral";
    rank = 6;
    statusLabel = systemVpnAdvisory ? "Нужен системный VPN" : "Напрямую";
  }

  const titleDetail = reopenHint || app.detail || statusLabel;
  return {
    app,
    pillStatus,
    tone,
    rank,
    statusLabel,
    hintText: reopenHint,
    title: `${app.name} — ${titleDetail}`,
  };
}

/**
 * Готовит отсортированный (проблемы первыми) и ограниченный по ширине список запущенных приложений
 * для компактной полосы `ActiveAppsStrip` под Hero на экране «Обзор».
 */
export function buildActiveAppsStripModel({
  coverageSnapshot,
  protectionOn,
  compact = false,
}: {
  coverageSnapshot?: CoverageSnapshot | null;
  protectionOn: boolean;
  compact?: boolean;
}): ActiveAppsStripModel {
  const running = (coverageSnapshot?.apps ?? []).filter((app) => app.running === true);
  const sorted = running
    .map((app) => classifyRunningApp(app, coverageSnapshot, protectionOn))
    .sort((a, b) => a.rank - b.rank);
  const maxVisible = compact ? 3 : 4;
  const visible = sorted.slice(0, maxVisible);
  return {
    totalRunning: sorted.length,
    visible,
    overflowCount: Math.max(0, sorted.length - visible.length),
    protectionOn,
  };
}

/**
 * Возвращает сводку по активным принудительным пропускам (`session_allowed_providers` и `trusted_exceptions`),
 * если пользователь разрешал сервисы кнопкой «Разрешить принудительно».
 */
export function buildManualOverrideSummary(state: AppStateData | null | undefined): ManualOverrideSummary | null {
  if (!state) return null;
  const disabled = new Set(
    (state.disabled_providers ?? []).map((p) => p.trim().toLowerCase()).filter(Boolean),
  );
  const seen = new Set<string>();
  const providerIds: string[] = [];
  const pushProvider = (raw: string) => {
    const clean = raw.trim().toLowerCase();
    if (!clean || disabled.has(clean) || seen.has(clean)) return;
    seen.add(clean);
    providerIds.push(clean);
  };

  let hasSessionAllow = false;
  for (const p of state.session_allowed_providers ?? []) {
    const clean = p.trim().toLowerCase();
    if (!clean || disabled.has(clean)) continue;
    hasSessionAllow = true;
    pushProvider(clean);
  }
  let persistedIpCount = 0;
  for (const [p, ips] of Object.entries(state.trusted_exceptions ?? {})) {
    const clean = p.trim().toLowerCase();
    if (!clean || disabled.has(clean)) continue;
    const valid = (ips ?? []).map((ip) => ip.trim()).filter(Boolean);
    if (valid.length > 0) {
      pushProvider(clean);
      persistedIpCount += valid.length;
    }
  }

  if (providerIds.length === 0) return null;
  const providerNames = providerIds.map((id) => {
    const key = id as ProviderId;
    return key in providerCopy ? providerCopy[key].name : id;
  });

  const names = providerNames.join(", ");
  let scopeLabel: string;
  if (hasSessionAllow && persistedIpCount > 0) {
    scopeLabel = `сессия + ${persistedIpCount} IP`;
  } else if (hasSessionAllow) {
    scopeLabel = "сессия";
  } else {
    scopeLabel = `${persistedIpCount} сохр. IP`;
  }

  return {
    providerIds,
    providerNames,
    hasSessionAllow,
    persistedIpCount,
    summaryText: `Пропуск (${names}): ${scopeLabel} — проверки ослаблены`,
  };
}
