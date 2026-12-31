import { countActionableHygieneIssues } from "../features/checks/agentHygieneModel";
import { buildChecks, buildPendingChecks, progressOf } from "../features/checks/checksModel";
import { uncoveredAiApps } from "../features/coverage/coverageModel";
import { buildManualOverrideSummary } from "../features/overview/activeAppsModel";
import { resolveIsPinnedIpMatch, resolveUnifiedVerdict } from "../features/overview/overviewHeroModel";
import { PALETTE_INTENT_META_MAP } from "../features/shell-v4/searchIntents";
import type { ShellV4QuickAction, ShellV4SectionId, ShellV4Status } from "../features/shell-v4";
import { isTunnelSystemDegraded } from "../features/tunnel/tunnelHelpers";
import { formatCountryWithCode } from "../shared/lib/country";
import type { AgentHygieneReport } from "../utils/api/agentHygiene";
import type {
  AppStateData,
  CoverageSnapshot,
  GuardPauseStatus,
  PartialAudit,
  PersonaRiskFixTarget,
  ProviderId,
  RiskReport,
  RouteUnavailablePayload,
  RoutesSnapshot,
  UpdateCheckResult,
} from "../types";
import type { TunnelStatusDto } from "../types/tunnel";
import { buildRouteGroups, isTunnelStatusActive } from "./shellV4RouteGroups";

const V4_SECTIONS: ReadonlySet<string> = new Set<ShellV4SectionId>([
  "overview",
  "apps",
  "claude",
  "antigravity",
  "connect",
  "cleanroom",
  "accounts",
  "bunker",
  "checks",
  "settings",
  "guides",
  "sos",
]);

/** Проверяет, является ли строка валидным идентификатором раздела DS v4. */
export function isValidV4Section(value: string): value is ShellV4SectionId {
  return V4_SECTIONS.has(value);
}

/** Определяет стартовый раздел v4 из `?section=` или устаревшего `?tab=`. */
export function readInitialV4Section(): ShellV4SectionId {
  if (typeof window === "undefined") return "overview";
  const params = new URLSearchParams(window.location.search);
  const sec = params.get("section");
  if (sec && V4_SECTIONS.has(sec)) return sec as ShellV4SectionId;

  const tab = params.get("tab");
  switch (tab) {
    case "connect":
    case "clean-ip":
      return "connect";
    case "checks":
    case "audit":
      return "checks";
    case "backup":
    case "claude_vault":
      return "bunker";
    case "guides":
    case "guide":
      return "guides";
    case "clean-room":
    case "bin":
    case "subscription":
      return "cleanroom";
    case "services":
      return "apps";
    default:
      return "overview";
  }
}

export interface BuildShellV4StatusInput {
  sysproxyActive: boolean;
  routeUnavailableBanner: RouteUnavailablePayload | null;
  killswitchFrozen: boolean;
  refreshing: boolean;
  activeReport: RiskReport | null;
  partialAudit: PartialAudit | null;
  state: AppStateData | null;
  isGuardian: boolean;
  proActive?: boolean;
  version: string;
  updateInfo?: UpdateCheckResult | null;
  currentIp?: string | null;
  currentCountry: string;
  scanLatencyMs: number | null;
  claudeSilenceOn?: boolean;
  antigravityConfigured?: boolean;
  coverageSnapshot?: CoverageSnapshot | null;
  bunkerLastBackupAt?: number | null;
  routesSnapshot?: RoutesSnapshot | null;
  reports?: Partial<Record<ProviderId, RiskReport>>;
  tunnelStatus?: TunnelStatusDto | null;
  agentHygieneReport?: AgentHygieneReport | null;
  guardPauseStatus?: GuardPauseStatus | null;
  auditError?: string | null;
  staleOnError?: Partial<Record<ProviderId, string>>;
  startupPending?: boolean;
  trustScore?: number | null;
}

/** Собирает сводный статус для `Sidebar` (бейдж маскота, индикаторы) и `Topbar`. */
export function buildShellV4Status(input: BuildShellV4StatusInput): ShellV4Status {
  const {
    sysproxyActive,
    routeUnavailableBanner,
    killswitchFrozen,
    refreshing,
    activeReport,
    partialAudit,
    state,
    isGuardian,
    proActive = false,
    version,
    updateInfo,
    currentIp = null,
    currentCountry,
    scanLatencyMs,
    claudeSilenceOn,
    antigravityConfigured,
    coverageSnapshot,
    bunkerLastBackupAt,
    routesSnapshot,
    reports,
    tunnelStatus,
    agentHygieneReport,
    guardPauseStatus = null,
    auditError = null,
    staleOnError,
    startupPending = false,
    trustScore = null,
  } = input;

  let checksDone: number | undefined;
  let checksPassed: number | undefined;
  let checksTotal: number | undefined;
  let attentionCount: number | undefined;

  if (activeReport?.checks && activeReport.checks.length > 0) {
    const built = buildChecks(activeReport, state);
    checksTotal = built.effectiveTotal;
    checksPassed = built.effectivePassed;
    attentionCount = Math.max(0, built.effectiveTotal - built.effectivePassed);
  } else if (partialAudit) {
    const prog = progressOf(buildPendingChecks(partialAudit, state));
    checksDone = prog.done;
    checksTotal = prog.total;
  }

  const hygieneCounts = countActionableHygieneIssues(agentHygieneReport);
  if (hygieneCounts.total > 0) {
    attentionCount = (attentionCount ?? 0) + hygieneCounts.total;
  }

  const hasCountry = Boolean(currentCountry && currentCountry !== "--" && currentCountry !== "—");
  const uncoveredAppsCount = coverageSnapshot ? uncoveredAiApps(coverageSnapshot).length : 0;
  const bunkerTs = bunkerLastBackupAt ?? state?.bunker?.last_backup_at ?? null;
  const bunkerLastTime =
    bunkerTs && bunkerTs > 0
      ? new Date(bunkerTs * 1000).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })
      : undefined;

  const groups = buildRouteGroups(routesSnapshot, reports, activeReport, currentCountry, scanLatencyMs, tunnelStatus);
  const singleCustomGroup = groups && groups.length === 1 && !groups[0].isDirect ? groups[0] : null;
  const locationLabel = singleCustomGroup
    ? singleCustomGroup.countryLabel || singleCustomGroup.routeLabel || (hasCountry ? formatCountryWithCode(currentCountry) : undefined)
    : hasCountry
      ? formatCountryWithCode(currentCountry)
      : undefined;
  const compactLocationLabel = singleCustomGroup
    ? singleCustomGroup.countryCode || (hasCountry ? currentCountry : undefined)
    : hasCountry
      ? currentCountry
      : undefined;
  const latencyMs = singleCustomGroup
    ? singleCustomGroup.latencyMs ?? (activeReport && scanLatencyMs !== null ? scanLatencyMs : undefined)
    : activeReport && scanLatencyMs !== null
      ? scanLatencyMs
      : undefined;

  const tunnelActive = isTunnelStatusActive(tunnelStatus);
  const tunnelDegraded = isTunnelSystemDegraded(tunnelStatus);
  const hasLegacyDefaultRoute = Boolean(
    routesSnapshot?.default_route_id && routesSnapshot.default_route_id !== "__direct__",
  );
  const connectHint = tunnelActive
    ? (compactLocationLabel || "Вкл")
    : tunnelStatus?.state === "starting"
      ? "Запуск…"
      : hasLegacyDefaultRoute
        ? "Ключ"
        : undefined;
  const connectDot = tunnelDegraded
    ? ("warn" as const)
    : tunnelActive
      ? ("ok" as const)
      : tunnelStatus?.state === "starting"
        ? ("warn" as const)
        : undefined;
  const connectDotLive = tunnelActive && !tunnelDegraded;
  const overrideSummary = !killswitchFrozen ? buildManualOverrideSummary(state) : null;
  const forceOverrideActive = sysproxyActive && Boolean(overrideSummary);
  const cooldownUntil = state?.ip_change_cooldown_until;
  const cooldownActive =
    typeof cooldownUntil === "number" && Number.isFinite(cooldownUntil) && cooldownUntil > Math.floor(Date.now() / 1000);
  const isPinnedIpMatch = resolveIsPinnedIpMatch(state, activeReport, currentIp);
  const compactIso =
    compactLocationLabel && /^[A-Za-z]{2}$/.test(compactLocationLabel.trim())
      ? compactLocationLabel.trim().toUpperCase()
      : undefined;
  const resolvedCountryCode =
    compactIso ?? (hasCountry ? currentCountry : activeReport?.telemetry?.country_code ?? undefined);

  const verdict = resolveUnifiedVerdict({
    sysproxyActive,
    killswitchFrozen,
    routeUnavailableBanner,
    startupPending,
    refreshing,
    activeReport,
    reports,
    state,
    guardPauseStatus,
    overrideSummary: forceOverrideActive ? overrideSummary : null,
    countryCode: resolvedCountryCode,
    trustScore,
    cooldownActive,
    isPinnedIpMatch,
    auditError,
    staleOnError,
    incomplete: activeReport?.incomplete,
    tunnelDegraded,
    vpnConnected: Boolean(
      (coverageSnapshot?.vpn_connected?.length ?? 0) > 0 || coverageSnapshot?.third_party_vpn_conflict,
    ),
  });

  const heroSnapshot = {
    heroState: verdict.heroState,
    floodTone: verdict.tone,
    mascotMood: verdict.mood,
  };

  return {
    ...heroSnapshot,
    forceOverrideActive,
    cooldownActive: verdict.kind === "cool" || (verdict.kind === "paused" && cooldownActive),
    guardPaused: verdict.kind === "paused",
    countryCode: verdict.effectiveCountryCode ?? resolvedCountryCode,
    protectionOn: sysproxyActive,
    vpnDropped: Boolean(routeUnavailableBanner),
    aiPaused: Boolean(killswitchFrozen || guardPauseStatus?.manual_killswitch),
    checksRunning: refreshing,
    checksDone,
    checksPassed,
    checksTotal,
    attentionCount,
    hygieneIssueCount: hygieneCounts.total,
    hygieneCriticalCount: hygieneCounts.critical,
    guardian: isGuardian,
    proActive,
    version,
    updateAvailable: Boolean(updateInfo?.update_available),
    updateVersion: updateInfo?.update_available ? updateInfo.latest_version : undefined,
    locationLabel,
    compactLocationLabel,
    latencyMs,
    routeGroups: groups && groups.length > 1 ? groups : undefined,
    connectHint,
    connectDot,
    connectDotLive,
    claudeSilenceOn,
    antigravityConfigured,
    uncoveredAppsCount,
    bunkerLastTime,
  };
}

export interface PersonaFixActions {
  currentIp: string;
  openCleanRoom: () => void;
  openConnect: () => void;
  openChecks: () => void;
  openClaude?: () => void;
  openBunker?: () => void;
  pinIp: (ip: string) => void;
  openTimezone: () => void;
  scrollToElement?: (...ids: string[]) => void;
}

/** Маршрутизирует все 6 значений `fix_target` из `persona_risk.rs` к разделам и действиям v4. */
export function routePersonaFixTarget(target: PersonaRiskFixTarget, actions: PersonaFixActions): void {
  switch (target) {
    case "open_clean_room":
      actions.openCleanRoom();
      return;
    case "switch_route":
      actions.openConnect();
      return;
    case "pin_ip":
      if (actions.currentIp && actions.currentIp !== "--") actions.pinIp(actions.currentIp);
      else actions.openChecks();
      return;
    case "sync_os_tz":
      actions.openTimezone();
      return;
    case "clean_cache":
      if (actions.openClaude) actions.openClaude();
      else actions.scrollToElement?.("claude-cache-section", "claude-profiles-section");
      return;
    case "open_bunker":
      if (actions.openBunker) actions.openBunker();
      else actions.scrollToElement?.("bunker-section");
      return;
  }
}

export interface QuickActionsInput {
  hideIpMode: boolean;
  onToggleHideIp: () => void;
  onOpenTimezone: () => void;
  onOpenCrashTest: () => void;
  onOpenWeekInAi: () => void;
  onOpenAbout: () => void;
}

function enrichQuickAction(action: ShellV4QuickAction): ShellV4QuickAction {
  const meta = PALETTE_INTENT_META_MAP.get(action.id);
  if (!meta) return action;
  return {
    ...action,
    keywords: [action.keywords, meta.keywords].filter(Boolean).join(" "),
    phrases: meta.phrases,
    matchHint: meta.hint,
    intentBoost: meta.boost,
  };
}

/** Дополнительные быстрые команды для палитры `⌘K`, обогащённые намерениями. */
export function buildShellQuickActions(input: QuickActionsInput): ShellV4QuickAction[] {
  return [
    {
      id: "quick:hide-ip",
      label: input.hideIpMode ? "Показать IP в интерфейсе" : "Скрыть IP (режим стрима)",
      where: "Вид",
      keywords: "ip адрес скрыть стрим",
      onSelect: input.onToggleHideIp,
    },
    {
      id: "quick:timezone",
      label: "Сверить часовой пояс",
      where: "Защита",
      keywords: "часовой пояс время timezone",
      onSelect: input.onOpenTimezone,
    },
    {
      id: "quick:week-ai",
      label: "Ваша неделя в ИИ",
      where: "Статистика",
      keywords: "неделя ритм статистика png",
      onSelect: input.onOpenWeekInAi,
    },
    {
      id: "quick:crash-test",
      label: "Тест обрыва VPN",
      where: "Проверки",
      keywords: "обрыв тест симуляция блокировка сети",
      onSelect: input.onOpenCrashTest,
    },
    {
      id: "quick:about",
      label: "О программе Застава",
      where: "Справка",
      keywords: "версия о программе github",
      onSelect: input.onOpenAbout,
    },
  ].map(enrichQuickAction);
}
