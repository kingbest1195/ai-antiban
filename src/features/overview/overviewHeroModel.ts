import type {
  AppStateData,
  CoverageSnapshot,
  GuardPauseStatus,
  ProviderId,
  RiskReport,
  RouteUnavailablePayload,
  RouteView,
  RoutesSnapshot,
} from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { findTunnelNodeDetails, isTunnelStatusActive } from "../../app/shellV4RouteGroups";
import { isTunnelSystemDegraded } from "../tunnel/tunnelHelpers";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp, resolvePinnedIp } from "../../shared/lib/format";
import type { FloodTone, MascotMoodV51, OverviewHeroState, ShellV4Status } from "../shell-v4/types";
import type { MascotState } from "../mascot";
import type { OverviewHeroSelectiveRoute } from "./OverviewHeroV4";
import type { OverviewModel } from "./useOverviewModel";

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

/** Проверяет, входит ли 2-буквенный ISO-код страны в санкционный/заблокированный список. */
export function isSanctionedOrBlockedCountry(code?: string | null): boolean {
  if (!code) return false;
  const normalized = code.trim().toUpperCase();
  return SANCTIONED_OR_BLOCKED_COUNTRIES.has(normalized);
}

function normalizeIsoCountry(code?: string | null): string | null {
  if (!code) return null;
  const trimmed = code.trim().toUpperCase();
  if (!trimmed || trimmed === "--" || trimmed === "—") return null;
  return /^[A-Z]{2}$/.test(trimmed) ? trimmed : null;
}

export type UnifiedVerdictKind =
  | "stopped"
  | "drop"
  | "off"
  | "wait"
  | "force"
  | "sanctioned"
  | "blocked"
  | "paused"
  | "cool"
  | "partial"
  | "on";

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

export interface UnifiedVerdictInput {
  sysproxyActive: boolean;
  killswitchFrozen: boolean;
  manualKillswitch?: boolean;
  routeUnavailableBanner?: RouteUnavailablePayload | null;
  startupPending?: boolean;
  refreshing?: boolean;
  activeReport: RiskReport | null;
  reports?: Partial<Record<ProviderId, RiskReport>>;
  state?: AppStateData | null;
  guardPauseStatus?: GuardPauseStatus | null;
  overrideSummary?: boolean | string | object | null;
  countryCode?: string | null;
  trustScore?: number | null;
  blockedProviders?: readonly string[];
  cooldownActive?: boolean;
  isPinnedIpMatch?: boolean;
  auditError?: string | null;
  staleOnError?: Partial<Record<ProviderId, string>>;
  modelTone?: "ok" | "warn" | "danger" | "neutral";
  modelHasRealIssues?: boolean;
  modelDnsProbeExempt?: boolean;
  incomplete?: boolean;
  tunnelDegraded?: boolean;
  vpnConnected?: boolean;
}

export interface UnifiedVerdict {
  kind: UnifiedVerdictKind;
  heroState: OverviewHeroState;
  tone: FloodTone;
  mood: MascotMoodV51;
  mascotState: MascotState;
  title: string;
  capsuleTitle: string;
  capsuleSub: string;
  topbarText: string;
  topbarTone: "ok" | "warn" | "danger" | "quiet";
  routeState: "ok" | "warn" | "danger" | "muted";
  sanctionedCountry: boolean;
  effectiveCountryCode: string | null;
  effectiveTrustScore: number | null;
  blockedProviders: string[];
  riskTone: "ok" | "warn" | "danger" | "neutral";
  riskLabel: string;
  switchToServerCta: boolean;
}

/**
 * Единый pure-резолвер статуса/тона для всех 6 поверхностей DS v4:
 * `OverviewV4Screen`, `OverviewHeroV4`, `buildShellV4Status`, `Sidebar`, `Topbar`, `ShellV4Layout`, `OverviewRouteDiagram`.
 *
 * Строгий приоритет состояний:
 * 1) stopped (ручной киллсвитч) → quiet / m-off
 * 2) drop (routeUnavailableBanner) → danger / m-bad
 * 3) off (!sysproxyActive) → quiet / m-off
 * 4) wait (startupPending || (refreshing && !activeReport)) → quiet / m-scan
 * 5) force (overrideSummary) → warn / m-bad
 * 6) sanctioned / blocked → danger / m-bad (КАТЕГОРИЧЕСКИ НЕ зелёный)
 * 7) paused (guardPauseStatus.paused || blockedProviders.length > 0) → warn / m-cool
 * 8) cool (cooldownActive) → warn / m-cool
 * 9) partial / degraded → warn / m-ask
 * 10) on (ТОЛЬКО при чистом green-отчёте без тревог и деградаций) → ok / m-on
 */
export function resolveUnifiedVerdict(input: UnifiedVerdictInput): UnifiedVerdict {
  const {
    sysproxyActive,
    killswitchFrozen,
    manualKillswitch = false,
    routeUnavailableBanner = null,
    startupPending = false,
    refreshing = false,
    activeReport,
    state = null,
    guardPauseStatus = null,
    overrideSummary = null,
    countryCode = null,
    trustScore = null,
    blockedProviders: explicitBlocked,
    cooldownActive = false,
    isPinnedIpMatch = false,
    auditError = null,
    staleOnError,
    modelTone,
    modelHasRealIssues = false,
    modelDnsProbeExempt = false,
    incomplete,
    tunnelDegraded = false,
    vpnConnected = false,
  } = input;

  const disabledSet = new Set((state?.disabled_providers ?? []).map((p) => p.toLowerCase()));
  const blockedProviders = Array.from(
    new Set([
      ...(explicitBlocked ?? []),
      ...(state?.blocked_providers ?? []),
      ...(guardPauseStatus?.blocked_providers ?? []),
    ]),
  ).filter((p) => !disabledSet.has(p.toLowerCase()));

  const effectiveCountryCode =
    normalizeIsoCountry(countryCode) ?? normalizeIsoCountry(activeReport?.telemetry?.country_code);
  const sanctionedCountry = isSanctionedOrBlockedCountry(effectiveCountryCode);

  const effectiveTrustScore =
    typeof trustScore === "number" && Number.isFinite(trustScore)
      ? trustScore
      : activeReport && typeof activeReport.trust_score === "number" && Number.isFinite(activeReport.trust_score)
        ? activeReport.trust_score
        : null;

  const hasStaleError = Boolean(
    !refreshing &&
      staleOnError &&
      Object.entries(staleOnError).some(([provider, err]) => Boolean(err) && !disabledSet.has(provider.toLowerCase())),
  );

  const isReportIncomplete = Boolean((incomplete ?? activeReport?.incomplete) && !modelDnsProbeExempt);

  const base = {
    sanctionedCountry,
    effectiveCountryCode,
    effectiveTrustScore,
    blockedProviders,
    switchToServerCta: false,
  };

  // 1) stopped — ручной киллсвитч
  if (killswitchFrozen || manualKillswitch || guardPauseStatus?.manual_killswitch) {
    return {
      ...base,
      kind: "stopped",
      heroState: "stopped",
      tone: "quiet",
      mood: "m-off",
      mascotState: "sleep",
      title: "ИИ\nна паузе",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Остановили вы",
      topbarText: "ИИ на паузе",
      topbarTone: "quiet",
      routeState: "muted",
      riskTone: "neutral",
      riskLabel: "ИИ на паузе",
    };
  }

  // 2) drop — обрыв выбранного маршрута
  if (routeUnavailableBanner) {
    return {
      ...base,
      kind: "drop",
      heroState: "drop",
      tone: "danger",
      mood: "m-bad",
      mascotState: "alert",
      title: "Связь упала.\nИИ на паузе",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Связь упала",
      topbarText: "Связь упала",
      topbarTone: "danger",
      routeState: "danger",
      riskTone: "danger",
      riskLabel: "Связь упала",
      switchToServerCta: true,
    };
  }

  // 3) off — защита выключена
  if (!sysproxyActive) {
    return {
      ...base,
      kind: "off",
      heroState: "off",
      tone: "quiet",
      mood: "m-off",
      mascotState: "sleep",
      title: "Защита\nвыключена",
      capsuleTitle: "Защита выключена",
      capsuleSub: vpnConnected ? "Через ваш VPN" : "ИИ видят ваш IP",
      topbarText: "Защита выключена",
      topbarTone: "quiet",
      routeState: "muted",
      riskTone: "neutral",
      riskLabel: "Защита выключена",
    };
  }

  // 4) wait — первичный запуск или ожидание первого отчёта
  if (startupPending || (refreshing && !activeReport)) {
    return {
      ...base,
      kind: "wait",
      heroState: "wait",
      tone: "quiet",
      mood: "m-scan",
      mascotState: "scanning",
      title: "Включаем\nзащиту",
      capsuleTitle: "Включаем…",
      capsuleSub: "Проверяем сервер",
      topbarText: "Проверяем…",
      topbarTone: "quiet",
      routeState: "muted",
      riskTone: "neutral",
      riskLabel: "Проверяем сервер",
    };
  }

  // 5) force — ручной пропуск без защиты
  if (overrideSummary) {
    return {
      ...base,
      kind: "force",
      heroState: "force",
      tone: "warn",
      mood: "m-bad",
      mascotState: "alert",
      title: "ИИ работают\nбез защиты",
      capsuleTitle: "Без защиты",
      capsuleSub: "Вы разрешили сами",
      topbarText: "Без защиты",
      topbarTone: "warn",
      routeState: "warn",
      riskTone: "warn",
      riskLabel: "Вы разрешили пропуск",
    };
  }

  // 6) sanctioned / blocked — КРАСНЫЙ, никогда не зелёный
  const reportRed = activeReport?.overall_status === "red";
  const zeroTrustWithReport = activeReport != null && effectiveTrustScore === 0;
  const blockedWithLowTrust =
    blockedProviders.length > 0 && effectiveTrustScore !== null && effectiveTrustScore < 70;

  if (sanctionedCountry || reportRed || zeroTrustWithReport || blockedWithLowTrust) {
    if (sanctionedCountry) {
      const codeSuffix = effectiveCountryCode ? `${effectiveCountryCode} · ` : "";
      return {
        ...base,
        kind: "sanctioned",
        heroState: "drop",
        tone: "danger",
        mood: "m-bad",
        mascotState: "alert",
        title: "Неподдерживаемая страна.\nИИ на паузе",
        capsuleTitle: "Регион запрещён",
        capsuleSub: `${codeSuffix}ИИ на паузе`,
        topbarText: effectiveCountryCode ? `${effectiveCountryCode} · Опасно` : "Опасная страна",
        topbarTone: "danger",
        routeState: "danger",
        riskTone: "danger",
        riskLabel: "Неподдерживаемая страна",
        switchToServerCta: true,
      };
    }
    return {
      ...base,
      kind: "blocked",
      heroState: "drop",
      tone: "danger",
      mood: "m-bad",
      mascotState: "alert",
      title: "Опасный адрес.\nИИ на паузе",
      capsuleTitle: "Опасный адрес",
      capsuleSub: "ИИ на паузе",
      topbarText: "Опасный адрес",
      topbarTone: "danger",
      routeState: "danger",
      riskTone: "danger",
      riskLabel: "Опасный адрес",
      switchToServerCta: true,
    };
  }

  // 7) paused — пауза NetworkGuard или заблокированные провайдеры без санкций/красного риска
  if (guardPauseStatus?.paused || blockedProviders.length > 0) {
    return {
      ...base,
      kind: "paused",
      heroState: "cool",
      tone: "warn",
      mood: "m-cool",
      mascotState: "warmup",
      title: "ИИ\nна паузе",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Нужна проверка",
      topbarText: "ИИ на паузе",
      topbarTone: "warn",
      routeState: "warn",
      riskTone: "warn",
      riskLabel: "ИИ на паузе",
      switchToServerCta: true,
    };
  }

  // 8) cool — окно охлаждения после смены IP (НЕ показываем при возврате на закреплённый зелёный IP)
  const pinnedIpGreenBypass =
    Boolean(isPinnedIpMatch) &&
    activeReport?.overall_status === "green" &&
    !sanctionedCountry &&
    (effectiveTrustScore === null || effectiveTrustScore > 0) &&
    !guardPauseStatus?.paused &&
    blockedProviders.length === 0 &&
    !auditError &&
    !hasStaleError &&
    !isReportIncomplete;
  if (cooldownActive && !pinnedIpGreenBypass) {
    return {
      ...base,
      kind: "cool",
      heroState: "cool",
      tone: "warn",
      mood: "m-cool",
      mascotState: "warmup",
      title: "Пока не входите\nи не платите",
      capsuleTitle: "Подождите",
      capsuleSub: "Не входите и не платите",
      topbarText: "Подождите",
      topbarTone: "warn",
      routeState: "warn",
      riskTone: "warn",
      riskLabel: "Идёт охлаждение",
    };
  }

  // 9) partial / degraded — замечания, ошибка аудита, неполный отчёт, деградация туннеля или отсутствие отчёта
  const hasRealYellowIssues =
    activeReport?.overall_status === "yellow" && !modelDnsProbeExempt
      ? true
      : modelTone === "warn" && modelHasRealIssues;
  const hasWarnTone =
    hasRealYellowIssues ||
    (modelTone === "warn" && !modelDnsProbeExempt) ||
    Boolean(auditError) ||
    hasStaleError ||
    isReportIncomplete ||
    tunnelDegraded ||
    !activeReport;

  if (hasWarnTone) {
    const isIssues = hasRealYellowIssues;
    const capsuleSub = auditError
      ? "Ошибка проверки"
      : tunnelDegraded
        ? "Туннель ограничен"
        : !activeReport
          ? "Нет свежего отчёта"
          : "Проверьте детали";
    return {
      ...base,
      kind: "partial",
      heroState: "on",
      tone: "warn",
      mood: "m-ask",
      mascotState: "warmup",
      title: isIssues ? "Есть\nзамечания" : "Проверено\nчастично",
      capsuleTitle: isIssues ? "Есть замечания" : "Частично",
      capsuleSub,
      topbarText: isIssues ? "Есть замечания" : "Проверено частично",
      topbarTone: "warn",
      routeState: "warn",
      riskTone: "warn",
      riskLabel: isIssues ? "Риск: есть замечания" : "Проверено частично",
    };
  }

  // 10) on — ТОЛЬКО когда всё чисто и зелено
  const isDnsExempt = Boolean(modelDnsProbeExempt);
  return {
    ...base,
    kind: "on",
    heroState: "on",
    tone: "ok",
    mood: "m-on",
    mascotState: "protected",
    title: "Можно\nработать",
    capsuleTitle: "ИИ под защитой",
    capsuleSub: "Всё в порядке",
    topbarText: "Защита активна",
    topbarTone: "ok",
    routeState: "ok",
    riskTone: isDnsExempt ? "neutral" : "ok",
    riskLabel: isDnsExempt
      ? "Защита активна · часть проверок DNS недоступна"
      : "Риск блокировки: низкий",
  };
}

export interface ShellVerdictCopy {
  kind: UnifiedVerdictKind | "ask";
  tone: FloodTone;
  mood: MascotMoodV51;
  capsuleTitle: string;
  capsuleSub: string;
  topbarText: string;
  topbarTone: "ok" | "warn" | "danger" | "quiet";
  showFlag: boolean;
  countryCode?: string;
}

/** Восстанавливает согласованный текст и тон для `Sidebar` и `Topbar` из `ShellV4Status`. */
export function deriveShellVerdictCopy(status: ShellV4Status, isCompact = false): ShellVerdictCopy {
  const h = status.heroState;
  const cc =
    normalizeIsoCountry(status.compactLocationLabel) ??
    normalizeIsoCountry(status.countryCode) ??
    undefined;
  const loc = isCompact
    ? (status.compactLocationLabel || status.locationLabel || "")
    : (status.locationLabel || status.compactLocationLabel || "");
  const lat = status.latencyMs !== undefined ? `, ${status.latencyMs} мс` : "";
  const topLat = status.latencyMs !== undefined ? ` · ${status.latencyMs} мс` : "";

  if (h === "stopped" || (status.protectionOn && status.aiPaused)) {
    return {
      kind: "stopped",
      tone: "quiet",
      mood: "m-off",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Остановили вы",
      topbarText: "ИИ на паузе",
      topbarTone: "quiet",
      showFlag: false,
    };
  }
  if ((h === "drop" && status.vpnDropped) || (status.protectionOn && status.vpnDropped)) {
    return {
      kind: "drop",
      tone: "danger",
      mood: "m-bad",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Связь упала",
      topbarText: "Связь упала",
      topbarTone: "danger",
      showFlag: false,
    };
  }
  if (h === "off" || !status.protectionOn) {
    return {
      kind: "off",
      tone: "quiet",
      mood: "m-off",
      capsuleTitle: "Защита выключена",
      capsuleSub: "ИИ видят ваш IP",
      topbarText: "Защита выключена",
      topbarTone: "quiet",
      showFlag: false,
    };
  }
  if (h === "wait") {
    return {
      kind: "wait",
      tone: "quiet",
      mood: "m-scan",
      capsuleTitle: "Включаем…",
      capsuleSub: "Проверяем сервер",
      topbarText: "Проверяем…",
      topbarTone: "quiet",
      showFlag: false,
    };
  }
  if (h === "ask") {
    return {
      kind: "ask",
      tone: "warn",
      mood: "m-ask",
      capsuleTitle: "Точно выключить?",
      capsuleSub: "Нажмите ещё раз",
      topbarText: "Выключение…",
      topbarTone: "warn",
      showFlag: false,
    };
  }
  if (h === "force" || status.forceOverrideActive) {
    return {
      kind: "force",
      tone: "warn",
      mood: "m-bad",
      capsuleTitle: "Без защиты",
      capsuleSub: "Вы разрешили сами",
      topbarText: "Без защиты",
      topbarTone: "warn",
      showFlag: false,
    };
  }
  if (status.floodTone === "danger" || isSanctionedOrBlockedCountry(cc)) {
    if (isSanctionedOrBlockedCountry(cc)) {
      return {
        kind: "sanctioned",
        tone: "danger",
        mood: "m-bad",
        capsuleTitle: "Регион запрещён",
        capsuleSub: cc ? `${cc} · ИИ на паузе` : "ИИ на паузе",
        topbarText: cc ? `${cc} · Опасно` : "Опасная страна",
        topbarTone: "danger",
        showFlag: false,
      };
    }
    return {
      kind: "blocked",
      tone: "danger",
      mood: "m-bad",
      capsuleTitle: "Опасный адрес",
      capsuleSub: "ИИ на паузе",
      topbarText: "Опасный адрес",
      topbarTone: "danger",
      showFlag: false,
    };
  }
  if (status.guardPaused || (h === "cool" && !status.cooldownActive && status.floodTone === "warn")) {
    return {
      kind: "paused",
      tone: "warn",
      mood: status.mascotMood ?? "m-cool",
      capsuleTitle: "ИИ на паузе",
      capsuleSub: "Нужна проверка",
      topbarText: "ИИ на паузе",
      topbarTone: "warn",
      showFlag: false,
    };
  }
  if (h === "cool" || status.cooldownActive) {
    return {
      kind: "cool",
      tone: "warn",
      mood: "m-cool",
      capsuleTitle: "Подождите",
      capsuleSub: "Не входите и не платите",
      topbarText: "Подождите",
      topbarTone: "warn",
      showFlag: false,
    };
  }
  if (status.floodTone === "warn") {
    const isIssues = (status.attentionCount ?? 0) > 0;
    const capsuleTitle = isIssues ? "Есть замечания" : "Частично";
    const partialLabel = isIssues ? "Есть замечания" : "Проверено частично";
    const topbarText = loc
      ? `${loc}${topLat} · ${isIssues ? "Замечания" : "Частично"}`
      : partialLabel;
    return {
      kind: "partial",
      tone: "warn",
      mood: status.mascotMood ?? "m-ask",
      capsuleTitle,
      capsuleSub: loc ? `${loc}${lat}` : "Проверьте детали",
      topbarText,
      topbarTone: "warn",
      showFlag: false,
    };
  }
  return {
    kind: "on",
    tone: status.floodTone ?? "ok",
    mood: status.mascotMood ?? "m-on",
    capsuleTitle: "ИИ под защитой",
    capsuleSub: loc ? `${loc}${lat}` : "Всё в порядке",
    topbarText: loc ? `${loc}${topLat}` : "Защита активна",
    topbarTone: "ok",
    showFlag: Boolean(cc),
    countryCode: cc,
  };
}

export interface OverviewHeroPresentation {
  riskTone: "ok" | "warn" | "danger" | "neutral";
  riskLabel: string;
  dnsExemptNote: string | null;
  selectiveRoute: OverviewHeroSelectiveRoute | null;
  isSelectiveRouteActive: boolean;
  vpnConnected: boolean;
  defaultRouteIsDirect: boolean;
  keyRoutedProviders: string[];
}

const HERO_PROVIDERS: readonly ProviderId[] = ["anthropic", "openai", "gemini", "antigravity"];

function heroProviderShortName(provider: ProviderId): string {
  switch (provider) {
    case "anthropic":
      return "Claude";
    case "openai":
      return "ChatGPT";
    case "gemini":
      return "Gemini";
    case "antigravity":
      return "Antigravity";
  }
}

export interface BuildOverviewHeroModelParams {
  model: OverviewModel;
  isPausedHero: boolean;
  sysproxyActive: boolean;
  state: AppStateData | null;
  activeReport: RiskReport | null;
  reports?: Partial<Record<ProviderId, RiskReport>>;
  routesSnapshot?: RoutesSnapshot | null;
  coverageSnapshot?: CoverageSnapshot | null;
  vpnConnected?: boolean;
  defaultRouteIsDirect?: boolean;
  keyRoutedProviders?: string[];
  currentIp: string;
  countryName?: string | null;
  hideIpMode: boolean;
  tunnelStatus?: TunnelStatusDto | null;
}

/** Определяет честный маршрут выхода (через ваш VPN / гибрид / ключ Заставы) и разделение рисков для Hero. */
export function buildOverviewHeroModel(params: BuildOverviewHeroModelParams): OverviewHeroPresentation {
  const {
    model,
    isPausedHero,
    sysproxyActive,
    state,
    activeReport,
    reports,
    routesSnapshot,
    coverageSnapshot,
    vpnConnected: explicitVpnConnected,
    defaultRouteIsDirect: explicitDefaultDirect,
    keyRoutedProviders: explicitKeyProviders,
    currentIp,
    countryName,
    hideIpMode,
    tunnelStatus,
  } = params;

  const vpnConnected =
    explicitVpnConnected ??
    Boolean(
      (coverageSnapshot?.vpn_connected?.length ?? 0) > 0 ||
        coverageSnapshot?.third_party_vpn_conflict,
    );

  let riskTone: OverviewHeroPresentation["riskTone"] = model.tone;
  let riskLabel: string;
  let dnsExemptNote: string | null = null;

  if (isPausedHero) {
    riskTone = "warn";
    riskLabel = "ИИ на паузе";
  } else if (model.tone === "ok") {
    if (model.dnsProbeExempt) {
      riskTone = "neutral";
      riskLabel = "Защита активна · часть проверок DNS недоступна";
      dnsExemptNote = "Проверка DNS ограничена сетью, утечек нет";
    } else {
      riskTone = "ok";
      riskLabel = "Риск блокировки: низкий";
    }
  } else if (model.tone === "warn") {
    if (!model.hasRealIssues && sysproxyActive) {
      riskTone = "neutral";
      riskLabel = "Защита активна · часть проверок DNS недоступна";
      if (model.dnsProbeExempt) {
        dnsExemptNote = "Проверка DNS ограничена сетью, утечек нет";
      }
    } else {
      riskTone = "warn";
      riskLabel = "Риск: есть замечания";
    }
  } else {
    riskTone = "danger";
    riskLabel = "Высокий риск";
  }

  const disabledSet = new Set((state?.disabled_providers ?? []).map((p) => p.toLowerCase()));
  const enabledProviders = HERO_PROVIDERS.filter((p) => !disabledSet.has(p));
  const effectiveMap = routesSnapshot?.effective ?? {};
  const defaultRouteId = routesSnapshot?.default_route_id ?? state?.default_route_id ?? null;
  const activeDefaultRoute =
    defaultRouteId && defaultRouteId !== "__direct__"
      ? routesSnapshot?.routes.find((r) => r.id === defaultRouteId && r.enabled) ?? null
      : null;
  const hasUpstream = Boolean(state?.upstream_proxy?.enabled);
  const defaultRouteIsDirect = explicitDefaultDirect ?? (!hasUpstream && !activeDefaultRoute);

  const routedEntries: Array<{ provider: ProviderId; route: RouteView | null }> = [];
  for (const p of enabledProviders) {
    const rid =
      effectiveMap[p] ??
      routesSnapshot?.provider_routes?.[p] ??
      state?.provider_routes?.[p] ??
      defaultRouteId;
    if (rid && rid !== "__direct__") {
      const found = routesSnapshot?.routes.find((r) => r.id === rid && r.enabled) ?? null;
      if (found || !routesSnapshot) {
        routedEntries.push({ provider: p, route: found });
      }
    }
  }

  const keyRoutedProviders =
    explicitKeyProviders ??
    (defaultRouteIsDirect
      ? routedEntries.map((entry) => heroProviderShortName(entry.provider))
      : []);

  const primaryProvider: ProviderId | undefined = activeReport?.provider;
  const primaryCandidateId =
    (primaryProvider ? effectiveMap[primaryProvider] : null) ??
    defaultRouteId ??
    Object.values(effectiveMap).find((id) => Boolean(id) && id !== "__direct__") ??
    null;
  const primaryActiveRoute =
    primaryCandidateId && primaryCandidateId !== "__direct__"
      ? routesSnapshot?.routes.find((r) => r.id === primaryCandidateId && r.enabled) ?? null
      : null;

  const tunnelActive = isTunnelStatusActive(tunnelStatus);
  const activeTunnelNode = tunnelActive ? findTunnelNodeDetails(tunnelStatus) : null;

  const isHybrid = !tunnelActive && defaultRouteIsDirect && keyRoutedProviders.length > 0;
  const isFullKey = !tunnelActive && (!defaultRouteIsDirect || hasUpstream);
  const isSelectiveRouteActive = tunnelActive || isHybrid || isFullKey;

  let selectiveRoute: OverviewHeroSelectiveRoute;
  if (tunnelActive) {
    const isFullInternet =
      tunnelStatus?.tunnel_mode === "full_vpn_except_ru" &&
      !isTunnelSystemDegraded(tunnelStatus);
    const serverLabel =
      activeTunnelNode?.displayName ||
      tunnelStatus?.active_node?.trim() ||
      tunnelStatus?.profile_name?.trim() ||
      "Подключение";
    const resolvedCountry =
      (activeTunnelNode?.countryCode ? formatCountryWithCode(activeTunnelNode.countryCode) : "") ||
      (activeReport?.telemetry?.country_code
        ? formatCountryWithCode(activeReport.telemetry.country_code)
        : "") ||
      countryName?.trim() ||
      "Сервер подключения";
    const rawIp =
      activeTunnelNode?.exitIp ||
      activeReport?.telemetry?.ip ||
      (currentIp && currentIp !== "--" && currentIp !== "—" ? currentIp : "") ||
      "";
    selectiveRoute = {
      mode: "full_key",
      primaryTargetLabel: isFullInternet ? "Весь интернет" : "ИИ-трафик",
      countryLabel: resolvedCountry,
      ip: rawIp ? formatIp(rawIp, hideIpMode) : "",
      routeLabel: serverLabel,
      secondaryTargetLabel: isFullInternet ? "РФ-сайты и банки" : "РФ-сайты и остальные программы",
      secondaryExitLabel: isFullInternet ? "Напрямую" : vpnConnected ? "Ваш VPN" : "Напрямую",
    };
  } else if (isHybrid) {
    const firstRouted = routedEntries[0];
    const keyRoute = firstRouted?.route ?? primaryActiveRoute;
    const keyReport = firstRouted ? reports?.[firstRouted.provider] : null;
    const resolvedCountry =
      (keyReport?.telemetry?.country_code
        ? formatCountryWithCode(keyReport.telemetry.country_code)
        : "") ||
      (keyRoute?.country ? formatCountryWithCode(keyRoute.country) : "") ||
      countryName?.trim() ||
      "Шлюз Заставы";
    const rawIp =
      keyReport?.telemetry?.ip ||
      keyRoute?.exit_ip ||
      keyRoute?.health?.observed_exit_ip ||
      (currentIp && currentIp !== "--" && currentIp !== "—" ? currentIp : "");
    selectiveRoute = {
      mode: "hybrid",
      primaryTargetLabel: keyRoutedProviders.join(", "),
      countryLabel: resolvedCountry,
      ip: rawIp ? formatIp(rawIp, hideIpMode) : "",
      routeLabel: "VPN Заставы",
      secondaryTargetLabel: "Остальной интернет и другие ИИ",
      secondaryExitLabel: vpnConnected ? "Ваш VPN" : "Напрямую",
    };
  } else if (isFullKey) {
    const keyRoute = activeDefaultRoute ?? primaryActiveRoute ?? routedEntries[0]?.route ?? null;
    const resolvedCountry =
      countryName?.trim() ||
      (keyRoute?.country ? formatCountryWithCode(keyRoute.country) : "") ||
      "Шлюз Заставы";
    const rawIp =
      (currentIp && currentIp !== "--" && currentIp !== "—" ? currentIp : "") ||
      keyRoute?.exit_ip ||
      keyRoute?.health?.observed_exit_ip ||
      "";
    selectiveRoute = {
      mode: "full_key",
      primaryTargetLabel: "ИИ-трафик",
      countryLabel: resolvedCountry,
      ip: rawIp ? formatIp(rawIp, hideIpMode) : "",
      routeLabel: "VPN Заставы",
      secondaryTargetLabel: "РФ-сайты и остальные программы",
      secondaryExitLabel: vpnConnected ? "Ваш VPN" : "Напрямую",
    };
  } else {
    selectiveRoute = {
      mode: "user_vpn",
      primaryTargetLabel: "Весь трафик",
      primaryExitLabel: "Ваш VPN",
      note: "Застава страхует ИИ-приложения поверх вашего VPN",
    };
  }

  return {
    riskTone,
    riskLabel,
    dnsExemptNote,
    selectiveRoute,
    isSelectiveRouteActive,
    vpnConnected,
    defaultRouteIsDirect: tunnelActive ? false : defaultRouteIsDirect,
    keyRoutedProviders,
  };
}

export const resolveOverviewHeroPresentation = buildOverviewHeroModel;
