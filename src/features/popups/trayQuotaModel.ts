import { normalizeCountryCode, splitLeadingCountryFlag, stripLeadingCountryFlag } from "../../shared/lib/country";
import type { CoreTunnelMode, TunnelStatusDto } from "../../types/tunnel";
import type { QuotaCockpitSnapshot } from "../../utils/api/quotaCockpit";
import type { TrayPopoverState } from "../../utils/api/trayPopover";
import { formatResetDuration, resolveRemainingSecs } from "../overview/quotaCockpitModel";
import { isTunnelSystemDegraded } from "../tunnel/tunnelHelpers";

export interface TrayConnectionMeta {
  hasProfile: boolean;
  title: string;
  countryCode: string | null;
  statusText: string;
  dotTone: "ok" | "warn" | "danger" | "muted";
  pulse: boolean;
  isRunning: boolean;
  isStarting: boolean;
  actionLabel: string;
  mode: CoreTunnelMode;
  fallbackLabel: string;
}

/** Определяет состояние мини-карточки «Подключение» в поповере трея. */
export function resolveTrayConnectionMeta(
  tunnelStatus: TunnelStatusDto | null | undefined,
  state: TrayPopoverState,
): TrayConnectionMeta {
  const hasProfile = Boolean(
    tunnelStatus &&
      (tunnelStatus.profile_id ||
        tunnelStatus.profile_name ||
        tunnelStatus.state === "running" ||
        tunnelStatus.state === "starting"),
  );

  if (hasProfile && tunnelStatus) {
    const isRunning = tunnelStatus.state === "running";
    const isStarting = tunnelStatus.state === "starting";
    const isDegraded = isTunnelSystemDegraded(tunnelStatus);
    const isError = tunnelStatus.state === "error" || tunnelStatus.state === "quarantined";
    const statusText = isDegraded
      ? "Только ИИ · системный туннель не активен"
      : isRunning
        ? tunnelStatus.channel_status === "backup_stable"
          ? "Запасной сервер"
          : tunnelStatus.channel_status === "manual"
            ? "Выбран вручную"
            : "Основной сервер"
        : isStarting
          ? "Подключаем…"
          : isError
            ? "Нужна проверка"
            : "Отключено";

    const rawTitle = tunnelStatus.active_node?.trim() || tunnelStatus.profile_name?.trim() || "Подключение";
    const split = splitLeadingCountryFlag(rawTitle);
    const activeNodeObj = tunnelStatus.nodes?.find((n) => n.name === tunnelStatus.active_node) ??
      tunnelStatus.profiles?.flatMap((p) => p.nodes).find((n) => n.name === tunnelStatus.active_node || n.display_name === tunnelStatus.active_node);
    const countryCode = normalizeCountryCode(activeNodeObj?.country_code) || split.code || null;
    const cleanTitle = stripLeadingCountryFlag(rawTitle) || rawTitle;

    return {
      hasProfile: true,
      title: cleanTitle,
      countryCode,
      statusText,
      dotTone: isDegraded ? "warn" : isRunning ? "ok" : isStarting || isError ? "warn" : "muted",
      pulse: isRunning && !isDegraded,
      isRunning,
      isStarting,
      actionLabel: isRunning || isStarting ? "Отключить" : "Подключить",
      mode: tunnelStatus.tunnel_mode,
      fallbackLabel: "",
    };
  }

  const hasKeyRoute = Boolean(
    state.is_selective_ai_route || (state.key_routed_providers && state.key_routed_providers.length > 0),
  );
  const stoppedOrPaused = state.manual_killswitch || state.paused;
  const dotTone = !state.protection_active ? "muted" : stoppedOrPaused ? "danger" : "ok";

  return {
    hasProfile: false,
    title: "Подключение",
    countryCode: null,
    statusText: "",
    dotTone,
    pulse: state.protection_active && !stoppedOrPaused,
    isRunning: false,
    isStarting: false,
    actionLabel: "Настроить",
    mode: "smart_ai_tunnel",
    fallbackLabel: hasKeyRoute ? "VPN Заставы" : "Поверх вашего VPN",
  };
}

export interface TrayQuotaItem {
  id: string;
  name: string;
  remainingPct: number | null;
  valueText: string;
  tone: "ok" | "warn" | "bad";
}

function clampPct(v: number): number {
  return Math.max(0, Math.min(100, Math.round(v)));
}

function quotaRemainingTone(rem: number | null): "ok" | "warn" | "bad" {
  if (rem === null) return "ok";
  if (rem <= 15) return "bad";
  if (rem <= 35) return "warn";
  return "ok";
}

function formatPctAndReset(rem: number, resetSecs: number | null): string {
  const dur = formatResetDuration(resetSecs);
  return dur && dur !== "сброшен" ? `${rem}% · ${dur}` : `${rem}%`;
}

function normalizeTrayQuotaName(rawName: string): string {
  const trimmed = rawName.trim();
  if (/^ag$/i.test(trimmed)) return "Gemini";
  return trimmed;
}

function parseSummaryPart(part: string): TrayQuotaItem | null {
  const remMatch = part.match(/^([A-Za-zА-Яа-я0-9/_ -]+?):?\s+ост\.\s*(\d{1,3})%(?:\s*[·(]\s*([^)]+)\)?)?$/i);
  if (remMatch) {
    const name = normalizeTrayQuotaName(remMatch[1]);
    const rem = clampPct(Number(remMatch[2]));
    const resetPart = remMatch[3]?.trim();
    return {
      id: name.toLowerCase(),
      name,
      remainingPct: rem,
      valueText: resetPart ? `${rem}% · ${resetPart}` : `${rem}%`,
      tone: quotaRemainingTone(rem),
    };
  }

  const pctMatch = part.match(/^([A-Za-zА-Яа-я0-9/_ -]+?):?\s+(\d{1,3})%(?:\s*[·(]\s*([^)]+)\)?)?$/);
  if (pctMatch) {
    const name = normalizeTrayQuotaName(pctMatch[1]);
    const rem = clampPct(Number(pctMatch[2]));
    const resetPart = pctMatch[3]?.trim();
    return {
      id: name.toLowerCase(),
      name,
      remainingPct: rem,
      valueText: resetPart ? `${rem}% · ${resetPart}` : `${rem}%`,
      tone: quotaRemainingTone(rem),
    };
  }

  const textMatch = part.match(/^([A-Za-zА-Яа-я0-9/_-]+):\s*(.+)$/);
  if (textMatch) {
    const name = normalizeTrayQuotaName(textMatch[1]);
    const status = textMatch[2].trim();
    const isWarn = /429|лимит|ошиб/i.test(status);
    return {
      id: name.toLowerCase(),
      name,
      remainingPct: null,
      valueText: status,
      tone: isWarn ? "warn" : "ok",
    };
  }

  return null;
}

/** Собирает до 3 компактных визуальных строк квот для мини-виджета в трее. */
export function buildTrayQuotaItems(
  snapshot: QuotaCockpitSnapshot | null | undefined,
  summaryRaw: string | null | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): TrayQuotaItem[] {
  if (snapshot) {
    const items: TrayQuotaItem[] = [];
    if (snapshot.claude.installedOrSeen) {
      const used = snapshot.claude.orca5hUsedPct ?? snapshot.claude.orca7dUsedPct ?? null;
      const resetSecs = resolveRemainingSecs(
        snapshot.claude.orca5hResetsAt ?? snapshot.claude.window5hResetsAt ?? snapshot.claude.orca7dResetsAt,
        snapshot.claude.window5hResetInSecs,
        nowSec,
      );
      if (used !== null && used !== undefined) {
        const rem = clampPct(100 - used);
        items.push({
          id: "claude",
          name: "Claude",
          remainingPct: rem,
          valueText: formatPctAndReset(rem, resetSecs),
          tone: quotaRemainingTone(rem),
        });
      } else if (snapshot.claude.window5hActive) {
        const dur = formatResetDuration(resetSecs);
        items.push({
          id: "claude",
          name: "Claude",
          remainingPct: null,
          valueText: dur && dur !== "сброшен" ? `активен · ${dur}` : "активен",
          tone: "ok",
        });
      }
    }

    if (snapshot.codex.installedOrSeen) {
      const remRaw =
        snapshot.codex.primaryRemainingPct ??
        (snapshot.codex.primaryUsedPercent !== null && snapshot.codex.primaryUsedPercent !== undefined
          ? 100 - snapshot.codex.primaryUsedPercent
          : null);
      if (remRaw !== null && remRaw !== undefined) {
        const rem = clampPct(remRaw);
        const resetSecs = resolveRemainingSecs(
          snapshot.codex.primaryResetsAt ?? snapshot.codex.secondaryResetsAt,
          snapshot.codex.primaryResetInSecs ?? snapshot.codex.secondaryResetInSecs,
          nowSec,
        );
        items.push({
          id: "codex",
          name: "Codex",
          remainingPct: rem,
          valueText: formatPctAndReset(rem, resetSecs),
          tone: quotaRemainingTone(rem),
        });
      }
    }

    if (snapshot.antigravity.installedOrSeen) {
      if (snapshot.antigravity.rateLimited) {
        const resetSecs = resolveRemainingSecs(
          snapshot.antigravity.recoveryResetsAt,
          snapshot.antigravity.recoveryRemainingSecs,
          nowSec,
        );
        items.push({
          id: "gemini",
          name: "Gemini",
          remainingPct: 0,
          valueText: formatPctAndReset(0, resetSecs),
          tone: "bad",
        });
      } else if (snapshot.antigravity.orcaGemini5h) {
        const rem = clampPct(100 - snapshot.antigravity.orcaGemini5h.usedPct);
        const resetSecs = resolveRemainingSecs(snapshot.antigravity.orcaGemini5h.resetsAt, null, nowSec);
        items.push({
          id: "gemini",
          name: "Gemini",
          remainingPct: rem,
          valueText: formatPctAndReset(rem, resetSecs),
          tone: quotaRemainingTone(rem),
        });
      } else if (snapshot.antigravity.oauthTokenPresent) {
        items.push({
          id: "gemini",
          name: "Gemini",
          remainingPct: null,
          valueText: "готов",
          tone: "ok",
        });
      }
    }

    if (items.length > 0) return items.slice(0, 3);
  }

  const clean = summaryRaw?.trim();
  if (!clean) return [];
  return clean
    .split(/[·|]/)
    .map((part) => parseSummaryPart(part.trim()))
    .filter((item): item is TrayQuotaItem => item !== null)
    .slice(0, 3);
}
