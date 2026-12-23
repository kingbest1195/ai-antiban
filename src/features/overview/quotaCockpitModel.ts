import type {
  AntigravityQuotaStatus,
  ApiBalanceStatus,
  ClaudeQuotaStatus,
  ClaudeTokenTotals,
  CodexQuotaStatus,
  OrcaQuotaWindow,
  QuotaCockpitSnapshot,
  QuotaDisplayMode,
} from "../../utils/api/quotaCockpit";

export type QuotaBadgeTone = "ok" | "warn" | "danger" | "neutral" | "info";

export interface QuotaBarWindow {
  id: string;
  shortLabel: string;
  detailLabel: string;
  displayPct: number;
  usedPct: number;
  tone: "brand" | "warn" | "danger";
  resetLabel?: string | null;
  pairGroup: number;
}

export interface QuotaToolItem {
  id: "codex" | "claude" | "antigravity" | "deepseek" | "openrouter";
  name: string;
  planLabel?: string | null;
  resetSummary?: string | null;
  statusBadge?: string | null;
  badgeTone: QuotaBadgeTone;
  windows: QuotaBarWindow[];
  fallbackLine?: string | null;
  secondaryLine?: string | null;
  expandedDetail?: string | null;
  supportsManualProbe?: boolean;
}

export interface QuotaCockpitViewModel {
  items: QuotaToolItem[];
  notFoundTools: string[];
  hasNextResetTimer: boolean;
  networkPaused: boolean;
  mode: QuotaDisplayMode;
}

/** Форматирует секунды до сброса квоты в компактную строку (`1ч 25м`, `45м`, `< 1м`). */
export function formatResetDuration(secs: number | null | undefined): string | null {
  if (secs === null || secs === undefined || !Number.isFinite(secs)) return null;
  if (secs <= 0) return "сброшен";
  if (secs < 60) return "< 1м";
  const totalMins = Math.floor(secs / 60);
  if (totalMins < 60) return `${totalMins}м`;
  const hours = Math.floor(totalMins / 60);
  const mins = totalMins % 60;
  if (hours < 24) return mins > 0 ? `${hours}ч ${mins}м` : `${hours}ч`;
  const days = Math.floor(hours / 24);
  const remHours = hours % 24;
  return remHours > 0 ? `${days}д ${remHours}ч` : `${days}д`;
}

/** Вычисляет оставшиеся секунды с учётом живого времени `nowSec`. */
export function resolveRemainingSecs(
  resetsAt: number | null | undefined,
  fallbackSecs: number | null | undefined,
  nowSec: number,
): number | null {
  if (typeof resetsAt === "number" && Number.isFinite(resetsAt) && resetsAt > 0) {
    return Math.max(0, resetsAt - nowSec);
  }
  if (typeof fallbackSecs === "number" && Number.isFinite(fallbackSecs)) {
    return Math.max(0, fallbackSecs);
  }
  return null;
}

/** Выбирает ближайший будущий сброс (`resetsAt > nowSec`) среди всех окон провайдера. */
function pickNearestFutureResetSecs(
  resets: Array<number | null | undefined>,
  fallbackSecs: Array<number | null | undefined>,
  nowSec: number,
): number | null {
  let best: number | null = null;
  for (const r of resets) {
    if (typeof r === "number" && Number.isFinite(r) && r > nowSec) {
      const diff = r - nowSec;
      if (best === null || diff < best) best = diff;
    }
  }
  if (best !== null) return best;
  for (const fb of fallbackSecs) {
    if (typeof fb === "number" && Number.isFinite(fb) && fb > 0) {
      if (best === null || fb < best) best = fb;
    }
  }
  return best;
}

/** Форматирует число токенов компактно (`24.6k`, `1.25M`, `850`). */
export function formatCompactCount(total: number): string {
  if (!Number.isFinite(total) || total <= 0) return "0";
  if (total >= 1_000_000) return `${(total / 1_000_000).toFixed(2)}M`;
  if (total >= 1_000) return `${(total / 1_000).toFixed(1)}k`;
  return String(Math.round(total));
}

/** Суммирует токены Claude (включая кэш) и форматирует компактно (`261.6k`, `1.98M`). */
export function formatCompactTokens(tokens: ClaudeTokenTotals): string {
  const total =
    (tokens.inputTokens || 0) +
    (tokens.outputTokens || 0) +
    (tokens.cacheCreationInputTokens || 0) +
    (tokens.cacheReadInputTokens || 0);
  return formatCompactCount(total);
}

function sessionsWord(count: number): string {
  const mod100 = count % 100;
  const mod10 = count % 10;
  if (mod10 === 1 && mod100 !== 11) return "сессия";
  if (mod10 >= 2 && mod10 <= 4 && (mod100 < 10 || mod100 >= 20)) return "сессии";
  return "сессий";
}

/** Форматирует USD-сумму аккуратно (`$1.42`, `<$0.01`). */
export function formatUsd(amount: number | null | undefined): string | null {
  if (amount === null || amount === undefined || !Number.isFinite(amount)) return null;
  if (amount > 0 && amount < 0.01) return "<$0.01";
  return `$${amount.toFixed(2)}`;
}

function clampPct(v: number): number {
  return Math.max(0, Math.min(100, Math.round(v)));
}

function usageTone(usedPct: number): "brand" | "warn" | "danger" {
  if (usedPct >= 85) return "danger";
  if (usedPct >= 65) return "warn";
  return "brand";
}

function makeWindow(
  id: string,
  shortLabel: string,
  detailLabel: string,
  usedPctRaw: number,
  mode: QuotaDisplayMode,
  resetsAt: number | null | undefined,
  fallbackResetSecs: number | null | undefined,
  nowSec: number,
  pairGroup = 0,
): QuotaBarWindow {
  const usedPct = clampPct(usedPctRaw);
  const displayPct = mode === "used" ? usedPct : clampPct(100 - usedPct);
  const remSecs = resolveRemainingSecs(resetsAt, fallbackResetSecs, nowSec);
  const dur = formatResetDuration(remSecs);
  const resetLabel = dur ? (dur === "сброшен" ? "Окно сброшено" : `Сброс через ${dur}`) : null;
  return {
    id,
    shortLabel,
    detailLabel,
    displayPct,
    usedPct,
    tone: usageTone(usedPct),
    resetLabel,
    pairGroup,
  };
}

function formatPlanLabel(raw: string | null | undefined): string | null {
  const t = raw?.trim();
  if (!t) return null;
  return t.charAt(0).toUpperCase() + t.slice(1);
}

function buildCodexRow(
  codex: CodexQuotaStatus,
  nowSec: number,
  mode: QuotaDisplayMode,
): QuotaToolItem {
  const used5h =
    codex.primaryUsedPercent ??
    (codex.primaryRemainingPct !== null && codex.primaryRemainingPct !== undefined
      ? 100 - codex.primaryRemainingPct
      : null);
  const used7d =
    codex.secondaryUsedPercent ??
    (codex.secondaryRemainingPct !== null && codex.secondaryRemainingPct !== undefined
      ? 100 - codex.secondaryRemainingPct
      : null);

  const windows: QuotaBarWindow[] = [];
  if (used5h !== null) {
    windows.push(
      makeWindow("codex-5h", "5ч", "5ч", used5h, mode, codex.primaryResetsAt, codex.primaryResetInSecs, nowSec),
    );
  }
  if (used7d !== null) {
    windows.push(
      makeWindow("codex-7d", "Нед", "Неделя", used7d, mode, codex.secondaryResetsAt, codex.secondaryResetInSecs, nowSec),
    );
  }

  const resetSecs = pickNearestFutureResetSecs(
    [codex.primaryResetsAt, codex.secondaryResetsAt],
    [codex.primaryResetInSecs, codex.secondaryResetInSecs],
    nowSec,
  );
  const resetDur = formatResetDuration(resetSecs);
  const hasFutureReset = Boolean(resetDur && resetDur !== "сброшен");
  const resetSummary = hasFutureReset
    ? `Сброс через ${resetDur}`
    : codex.windowExpired
      ? "Окно сброшено"
      : "Активен";

  const secParts: string[] = [];
  if (codex.planType) secParts.push(`План ${formatPlanLabel(codex.planType)}`);
  if (codex.creditsUnlimited) {
    secParts.push("Кредиты: безлимит");
  } else if (codex.creditsBalance !== null && codex.creditsBalance !== undefined) {
    secParts.push(`Кредиты: ${formatUsd(codex.creditsBalance) ?? "$0.00"}`);
  }

  return {
    id: "codex",
    name: "Codex",
    planLabel: formatPlanLabel(codex.planType),
    resetSummary,
    statusBadge: codex.windowExpired && !hasFutureReset ? "Сброшено" : null,
    badgeTone: used5h === null ? "neutral" : usageTone(used5h) === "danger" ? "danger" : usageTone(used5h) === "warn" ? "warn" : "ok",
    windows,
    fallbackLine: windows.length === 0 ? "Сессия обнаружена" : null,
    secondaryLine: secParts.join(" · ") || null,
  };
}

function buildClaudeRow(
  claude: ClaudeQuotaStatus,
  nowSec: number,
  mode: QuotaDisplayMode,
): QuotaToolItem {
  const active5h =
    claude.activeTokens5h ?? (claude.tokens5h.inputTokens || 0) + (claude.tokens5h.outputTokens || 0);
  const active7d =
    claude.activeTokens7d ?? (claude.tokens7d.inputTokens || 0) + (claude.tokens7d.outputTokens || 0);
  const active5hStr = formatCompactCount(active5h);
  const active7dStr = formatCompactCount(active7d);
  const tok5hAll = formatCompactTokens(claude.tokens5h);
  const tok7dAll = formatCompactTokens(claude.tokens7d);
  const usd5h = formatUsd(claude.usd5h) ?? "$0.00";
  const usd7d = formatUsd(claude.usd7d) ?? "$0.00";

  const hasOrca =
    (claude.orca5hUsedPct !== null && claude.orca5hUsedPct !== undefined) ||
    (claude.orca7dUsedPct !== null && claude.orca7dUsedPct !== undefined);

  const windows: QuotaBarWindow[] = [];
  if (claude.orca5hUsedPct !== null && claude.orca5hUsedPct !== undefined) {
    windows.push(
      makeWindow("claude-5h", "5ч", "5ч", claude.orca5hUsedPct, mode, claude.orca5hResetsAt ?? claude.window5hResetsAt, claude.window5hResetInSecs, nowSec),
    );
  }
  if (claude.orca7dUsedPct !== null && claude.orca7dUsedPct !== undefined) {
    windows.push(
      makeWindow("claude-7d", "Нед", "Неделя", claude.orca7dUsedPct, mode, claude.orca7dResetsAt, null, nowSec),
    );
  }

  const resetSecs = pickNearestFutureResetSecs(
    [claude.orca5hResetsAt, claude.window5hResetsAt, claude.orca7dResetsAt],
    [claude.window5hResetInSecs],
    nowSec,
  );
  const resetDur = formatResetDuration(resetSecs);
  const resetSummary =
    resetDur && resetDur !== "сброшен"
      ? `Сброс через ${resetDur}`
      : claude.window5hActive
        ? "Активен"
        : "Ожидает";

  const modelPart = claude.activeModel ? `Модель: ${claude.activeModel} · ` : "";
  const tokensText = `${modelPart}5ч: ${active5hStr} (${claude.sessionsCount} ${sessionsWord(claude.sessionsCount)}) · Нед: ${active7dStr}`;
  const fallbackLine = hasOrca
    ? null
    : `${claude.window5hActive ? "5ч: активен" : "5ч: ожидает"} · ${active5hStr}   Нед: ${active7dStr}`;

  return {
    id: "claude",
    name: "Claude",
    planLabel: hasOrca ? "Pro" : null,
    resetSummary,
    badgeTone: claude.window5hActive || hasOrca ? "info" : "neutral",
    windows,
    fallbackLine,
    secondaryLine: tokensText,
    expandedDetail: `С учётом кэша и API-экв.: 5ч ${tok5hAll} (${usd5h}) · 7д ${tok7dAll} (${usd7d})`,
  };
}

function pushOrcaAgWindow(
  windows: QuotaBarWindow[],
  w: OrcaQuotaWindow | null | undefined,
  id: string,
  shortLabel: string,
  detailLabel: string,
  mode: QuotaDisplayMode,
  nowSec: number,
  pairGroup: number,
) {
  if (!w) return;
  windows.push(makeWindow(id, shortLabel, detailLabel, w.usedPct, mode, w.resetsAt, null, nowSec, pairGroup));
}

function buildAntigravityRow(
  ag: AntigravityQuotaStatus,
  nowSec: number,
  mode: QuotaDisplayMode,
): QuotaToolItem {
  const recoverySecs = resolveRemainingSecs(ag.recoveryResetsAt, ag.recoveryRemainingSecs, nowSec);
  const recoveryLabel = formatResetDuration(recoverySecs);

  const windows: QuotaBarWindow[] = [];
  pushOrcaAgWindow(windows, ag.orcaGemini5h, "ag-gem-5h", "Gemini 5ч", "Gemini · 5ч", mode, nowSec, 0);
  pushOrcaAgWindow(windows, ag.orcaGemini7d, "ag-gem-7d", "Gemini · Нед", "Gemini · Нед", mode, nowSec, 0);
  pushOrcaAgWindow(windows, ag.orcaThirdParty5h, "ag-3p-5h", "Claude/GPT 5ч", "Claude/GPT · 5ч", mode, nowSec, 1);
  pushOrcaAgWindow(windows, ag.orcaThirdParty7d, "ag-3p-7d", "Claude/GPT · Нед", "Claude/GPT · Нед", mode, nowSec, 1);

  let statusBadge: string | null = null;
  let badgeTone: QuotaBadgeTone = "ok";
  if (ag.failedPrecondition) {
    statusBadge = "Ошибка региона (400)";
    badgeTone = "danger";
  } else if (ag.rateLimited) {
    statusBadge = "Лимит 429";
    badgeTone = "warn";
  } else if (!ag.oauthTokenPresent && windows.length === 0) {
    statusBadge = "Нет входа";
    badgeTone = "neutral";
  }

  const nextResetSecs = pickNearestFutureResetSecs(
    [
      ag.orcaGemini5h?.resetsAt,
      ag.orcaGemini7d?.resetsAt,
      ag.orcaThirdParty5h?.resetsAt,
      ag.orcaThirdParty7d?.resetsAt,
    ],
    [],
    nowSec,
  );
  const nextResetDur = formatResetDuration(nextResetSecs);
  const resetSummary = ag.failedPrecondition
    ? "Проверьте регион"
    : ag.rateLimited
      ? recoveryLabel
        ? `Сброс через ${recoveryLabel}`
        : "Пауза 429"
      : nextResetDur && nextResetDur !== "сброшен"
        ? `Сброс через ${nextResetDur}`
        : ag.oauthTokenPresent || windows.length > 0
          ? "Готов"
          : "Нет входа";

  const secParts: string[] = [];
  if (ag.activeModel) secParts.push(`Модель: ${ag.activeModel}`);
  if (ag.healthProbes.length > 0) {
    const okCount = ag.healthProbes.filter((p) => p.reachable).length;
    secParts.push(`шлюз: ${okCount}/${ag.healthProbes.length}`);
  }
  if (secParts.length === 0) {
    secParts.push(ag.sourceLabel || "Готов к работе");
  }

  let fallbackLine: string | null = null;
  if (windows.length === 0) {
    const parts: string[] = [];
    if (ag.activeModel) parts.push(`Модель: ${ag.activeModel}`);
    if (ag.failedPrecondition) parts.push("проверьте регион выхода");
    else if (ag.rateLimited) {
      parts.push(
        recoveryLabel && recoveryLabel !== "сброшен"
          ? `Сброс через ${recoveryLabel} · по логам`
          : "по логам · лимит 429",
      );
    } else if (ag.oauthTokenPresent) parts.push("готов к работе");
    else parts.push("нужен вход в аккаунт");
    fallbackLine = parts.join(" · ");
  }

  return {
    id: "antigravity",
    name: "Antigravity",
    resetSummary,
    statusBadge,
    badgeTone,
    windows,
    fallbackLine,
    secondaryLine: secParts.join(" · "),
    supportsManualProbe: true,
  };
}

function buildApiBalanceRow(id: "deepseek" | "openrouter", name: string, api: ApiBalanceStatus): QuotaToolItem {
  const mainAmount =
    id === "openrouter" ? (api.limitRemainingUsd ?? api.balanceUsd) : (api.balanceUsd ?? api.limitRemainingUsd);
  const formattedBalance = formatUsd(mainAmount);
  const isStaleOffline = api.stale || api.offline;

  let statusBadge = formattedBalance ?? "Нет данных";
  let badgeTone: QuotaBadgeTone = formattedBalance ? "ok" : "neutral";
  if (api.status === "error" || (api.error && api.status !== "stale_offline")) {
    statusBadge = formattedBalance ? `${formattedBalance} · кэш` : "Ошибка запроса";
    badgeTone = "warn";
  } else if (isStaleOffline) {
    statusBadge = formattedBalance ? `${formattedBalance} · кэш` : "кэш/офлайн";
    badgeTone = "neutral";
  }

  const parts: string[] = [];
  if (api.keyHint) parts.push(`ключ ${api.keyHint}`);
  if (api.usageDailyUsd !== null && api.usageDailyUsd !== undefined) {
    parts.push(`сегодня: ${formatUsd(api.usageDailyUsd) ?? "$0.00"}`);
  }
  if (isStaleOffline) parts.push("кэш/офлайн");

  return {
    id,
    name,
    statusBadge,
    badgeTone,
    windows: [],
    fallbackLine: parts.join(" · ") || api.error || "Баланс обновлён",
  };
}

/** Собирает модель строк «Пульта квот» в стиле Orca Usage с поддержкой режима used/remaining. */
export function buildQuotaCockpitViewModel(
  snapshot: QuotaCockpitSnapshot,
  nowSec = Math.floor(Date.now() / 1000),
  mode: QuotaDisplayMode = "used",
): QuotaCockpitViewModel {
  const items: QuotaToolItem[] = [];
  const notFoundTools: string[] = [];

  if (snapshot.codex.installedOrSeen) items.push(buildCodexRow(snapshot.codex, nowSec, mode));
  else notFoundTools.push("Codex");

  if (snapshot.claude.installedOrSeen) items.push(buildClaudeRow(snapshot.claude, nowSec, mode));
  else notFoundTools.push("Claude");

  if (snapshot.antigravity.installedOrSeen) items.push(buildAntigravityRow(snapshot.antigravity, nowSec, mode));
  else notFoundTools.push("Antigravity");

  if (snapshot.proAllowed) {
    if (snapshot.deepseek.configured) items.push(buildApiBalanceRow("deepseek", "DeepSeek", snapshot.deepseek));
    if (snapshot.openrouter.configured) items.push(buildApiBalanceRow("openrouter", "OpenRouter", snapshot.openrouter));
  }

  const hasNextResetTimer = Boolean(
    snapshot.claude.window5hActive ||
      snapshot.claude.orca5hResetsAt ||
      snapshot.claude.orca7dResetsAt ||
      snapshot.antigravity.rateLimited ||
      snapshot.antigravity.orcaGemini5h?.resetsAt ||
      snapshot.antigravity.orcaGemini7d?.resetsAt ||
      snapshot.antigravity.orcaThirdParty5h?.resetsAt ||
      snapshot.antigravity.orcaThirdParty7d?.resetsAt ||
      snapshot.codex.primaryResetsAt ||
      snapshot.codex.secondaryResetsAt ||
      (snapshot.codex.installedOrSeen && !snapshot.codex.windowExpired && snapshot.codex.primaryResetInSecs),
  );

  return {
    items,
    notFoundTools,
    hasNextResetTimer,
    networkPaused: Boolean(snapshot.networkPaused),
    mode,
  };
}
