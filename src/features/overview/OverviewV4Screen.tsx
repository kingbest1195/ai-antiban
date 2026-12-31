import { useEffect, useRef, useState } from "react";
import { AlertTriangle, Eye, Globe } from "lucide-react";
import "../../styles/za-v51-overview.css";
import { overview as overviewCopy, providers as providerCopy } from "../../shared/copy/ru";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { humanizeErrorText } from "../../shared/errors";
import { useOsTimezoneSync } from "../../shared/hooks/useTimezoneSync";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp, resolvePinnedIp } from "../../shared/lib/format";
import type { ProviderId, VpnConflictInfo } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import {
  clearIpChangeCooldown, clearTrustedExceptions, disableClaudeAutostart, getAutostartStatus,
  getClaudeAutostartStatus, getThirdPartyVpnConflict, openOsLoginItemsSettings,
  setGuardPauseMode, type ClaudeAutostartStatus,
} from "../../utils/api";
import { getClientSignals, type ResetWaveNotice } from "../../utils/api/clientSignals";
import { getQuotaCockpitSnapshot, type QuotaCockpitSnapshot } from "../../utils/api/quotaCockpit";
import type { V33State } from "../../utils/api/supporter";
import { findTunnelNodeDetails, isTunnelStatusActive } from "../../app/shellV4RouteGroups";
import { countChecks, resolveEffectiveCheckCounts } from "../checks/checksModel";
import { WatchdogPaws } from "../mascot";
import type { ExplainTargetProps, MascotMoodV51 } from "../mascot";
import { WeekInAiSheet } from "../popups";
import { useShellV4Compact, useShellV4Explain, useShellV4Navigate } from "../shell-v4";
import type { OverviewHeroState } from "../shell-v4/types";
import { isCrisisNetworkState } from "../supporter";
import { useTunnelLiveStatus } from "../tunnel";
import { buildManualOverrideSummary } from "./activeAppsModel";
import { buildOverviewAdviceItems } from "./overviewAdvice";
import { OverviewAdviceCard, OverviewStarCard, OverviewWeekTeaser } from "./OverviewCardsV4";
import { useOverviewColumnBalance } from "./overviewColumnBalance";
import { OverviewFeedV4 } from "./OverviewFeedV4";
import { buildOverviewHeroModel, formatCooldownRemaining, resolveIsPinnedIpMatch, resolveUnifiedVerdict } from "./overviewHeroModel";
import { remainingCooldownSeconds } from "./CooldownBanner";
import { OverviewHeroV4 } from "./OverviewHeroV4";
import { buildOverviewIpMenuItems } from "./overviewIpMenu";
import { OverviewRouteBanners } from "./OverviewRouteBanners";
import { OverviewRouteDiagram } from "./OverviewRouteDiagram";
import type { OverviewScreenProps } from "./OverviewScreen";
import { PlanRoiCard } from "./PlanRoiCard";
import { QuotaCockpitV4Card } from "./QuotaCockpitV4Card";
import { ResetRadarBanner } from "./ResetRadarBanner";
import { isTunnelSystemDegraded } from "../tunnel/tunnelHelpers";
import { useOverviewModel } from "./useOverviewModel";

export { buildOverviewAdviceItems };

export interface OverviewV4ScreenProps extends OverviewScreenProps {
  compact?: boolean;
  hasActiveAlertWindow?: boolean;
  v33State?: V33State | null;
  onStarPromptDismiss?: (next: V33State) => void;
  onToggleHideIp?: () => void;
  onFirstOffClick?: () => void;
  onOpenClaudeSection?: () => void;
  onOpenWeekSheet?: () => void;
  onOpenApps?: () => void;
  onRefreshRoutes?: () => Promise<unknown>;
  onRefreshState?: () => Promise<unknown>;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
  initialQuotaSnapshot?: QuotaCockpitSnapshot | null;
  initialTunnelStatus?: TunnelStatusDto | null;
}

/** Экран «Обзор» DS v5.1: sticky-герой (8 состояний), лист с лапками, схема `.za5-pth` и 2 колонки. */
export function OverviewV4Screen(props: OverviewV4ScreenProps) {
  const {
    reports, activeReport, state, refreshing, auditError, startupPending = false,
    currentIp, trustScore, gatewayStats, updateInfo, sysproxyActive, killswitchFrozen,
    hideIpMode = false, compact: compactProp, hasActiveAlertWindow = false, v33State,
    onStarPromptDismiss, onToggleHideIp, onFirstOffClick, onOpenClaudeSection, onOpenWeekSheet,
    getExplainProps: externalExplainProps,
  } = props;

  const shellCompact = useShellV4Compact();
  const shellNavigate = useShellV4Navigate();
  const compact = compactProp ?? shellCompact;
  const [weekOpen, setWeekOpen] = useState(false);
  const [unblocking, setUnblocking] = useState(false);
  const [resettingForce, setResettingForce] = useState(false);
  const [clearingCooldown, setClearingCooldown] = useState(false);
  const [dismissedCooldownUntil, setDismissedCooldownUntil] = useState<number | null>(null);
  const [claudeAutostart, setClaudeAutostart] = useState<ClaudeAutostartStatus | null>(null);
  const [zastavaAutostartEnabled, setZastavaAutostartEnabled] = useState(true);
  const [polledVpnConflict, setPolledVpnConflict] = useState<VpnConflictInfo | null>(null);
  const [liveQuotaSnapshot, setLiveQuotaSnapshot] = useState<QuotaCockpitSnapshot | null>(props.initialQuotaSnapshot ?? null);
  const [activeResetWaves, setActiveResetWaves] = useState<ResetWaveNotice[]>([]);

  useEffect(() => {
    let active = true;
    getClientSignals()
      .then((res) => {
        if (!active) return;
        const waves = res.active_reset_waves?.length ? res.active_reset_waves : res.signals?.reset_waves ?? [];
        setActiveResetWaves(waves);
      })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (props.initialQuotaSnapshot) {
      setLiveQuotaSnapshot(props.initialQuotaSnapshot);
      return;
    }
    let active = true;
    getQuotaCockpitSnapshot(false).then((snap) => active && setLiveQuotaSnapshot(snap)).catch(() => {});
    return () => { active = false; };
  }, [props.initialQuotaSnapshot]);

  useEffect(() => {
    let active = true;
    getClaudeAutostartStatus().then((n) => active && setClaudeAutostart(n)).catch(() => {});
    getAutostartStatus().then((n) => active && setZastavaAutostartEnabled(Boolean(n.active_in_os ?? n.enabled))).catch(() => {});
    getThirdPartyVpnConflict().then((n) => active && setPolledVpnConflict(n)).catch(() => {});
    return () => { active = false; };
  }, [props.routesSnapshot?.default_route_id, props.routesSnapshot?.routes.length]);

  const openWeekSheet = () => (onOpenWeekSheet ? onOpenWeekSheet() : setWeekOpen(true));
  const feedCardRef = useRef<HTMLElement | null>(null);
  const adviceCardRef = useRef<HTMLElement | null>(null);
  const vpnConnected = Boolean((props.coverageSnapshot?.vpn_connected?.length ?? 0) > 0 || props.coverageSnapshot?.third_party_vpn_conflict || polledVpnConflict);
  const loading = (!activeReport && (!auditError || startupPending)) || (startupPending && !killswitchFrozen);
  const model = useOverviewModel({
    reports, activeReport, state, currentIp, sysproxyActive, killswitchFrozen, updateInfo,
    refreshing: refreshing || loading, startupPending, guardPauseStatus: props.guardPauseStatus,
    routeUnavailable: props.routeUnavailableBanner, vpnConnected,
  });

  const pinned = Boolean(resolvePinnedIp(state));
  const strictPin = Boolean(state?.strict_pinning_enabled);
  const shellExplain = useShellV4Explain();
  const getExplainProps = externalExplainProps ?? shellExplain?.getExplainProps;
  const { osTzStatus, syncOsTimezone } = useOsTimezoneSync(activeReport?.telemetry?.timezone);
  const tunnelStatus = useTunnelLiveStatus({ initialStatus: props.initialTunnelStatus });

  const adviceItems = buildOverviewAdviceItems({
    osTzStatus, state, activeReport, reports, tone: model.tone, sysproxyActive, startupPending, killswitchFrozen,
    claudeAutostart, zastavaAutostartEnabled,
    onSyncOsTimezone: () => void syncOsTimezone(),
    onOpenClaudeSection,
    onDisableClaudeAutostart: () => void disableClaudeAutostart().then(setClaudeAutostart).catch(() => {}),
    onOpenOsLoginItems: () => void openOsLoginItemsSettings().catch(() => {}),
    onOpenChecks: props.onOpenChecks,
  });

  const alertActive = Boolean(sysproxyActive && (killswitchFrozen || props.routeUnavailableBanner));
  const isCrisis = isCrisisNetworkState({
    killswitchFrozen, sysproxyActive, overallStatus: activeReport?.overall_status, verdictTone: model.tone,
    routeUnavailable: Boolean(props.routeUnavailableBanner), hasInterceptAlert: hasActiveAlertWindow, guardGate: props.guardPauseStatus?.gate,
  });
  const showStar = Boolean(v33State ? !v33State.star_prompt_dismissed : true) && !isCrisis;
  const balance = useOverviewColumnBalance({ compact, attnCount: adviceItems.length, showWeek: true, showStar, showQuota: true, feedCardRef, adviceCardRef });

  const activeTunnelNode = isTunnelStatusActive(tunnelStatus) ? findTunnelNodeDetails(tunnelStatus) : null;
  // Флаг/страна для currentIp ВСЕГДА определяются по реальной стране IP из отчёта,
  // а не по стране выбранного узла туннеля (иначе при утечке RU-IP покажется флаг США).
  const detectedCountry = activeReport?.telemetry?.country_code?.trim() || null;
  const countryCode = detectedCountry || activeTunnelNode?.countryCode || null;
  const countryName = countryCode ? formatCountryWithCode(countryCode) : null;
  const disabledSet = new Set((state?.disabled_providers ?? []).map((p) => p.toLowerCase()));
  const blockedProviders = Array.from(new Set([...(state?.blocked_providers ?? []), ...(props.guardPauseStatus?.blocked_providers ?? [])]))
    .filter((p): p is ProviderId => p in providerCopy && !disabledSet.has(p.toLowerCase()));
  const blockedProviderNames = blockedProviders.map((p) => providerCopy[p].name).join(", ");

  const handleUnblockProviders = async () => {
    if (unblocking || (blockedProviders.length === 0 && !props.guardPauseStatus?.paused)) return;
    setUnblocking(true);
    try {
      for (const p of blockedProviders) await (props.onVerifyAndUnblockProvider ? props.onVerifyAndUnblockProvider(p) : props.onUnblockProvider(p));
      if (props.guardPauseStatus?.paused) { await setGuardPauseMode("none"); await props.onRefreshState?.(); }
    } finally { setUnblocking(false); }
  };

  const overrideSummary = !killswitchFrozen ? buildManualOverrideSummary(state) : null;
  const handleResetForceOverride = async () => {
    if (resettingForce) return;
    setResettingForce(true);
    try {
      await clearTrustedExceptions();
      props.onToast?.("Принудительный пропуск сброшен", "Застава снова проверяет все запросы к ИИ.", "info");
      await props.onRefreshState?.();
      props.onRetry();
    } catch (err) {
      props.onToast?.("Не удалось сбросить пропуск", humanizeErrorText(err), "warning");
    } finally { setResettingForce(false); }
  };

  const cooldownUntil = state?.ip_change_cooldown_until;
  const [cooldownNowSec, setCooldownNowSec] = useState<number>(() => Math.floor(Date.now() / 1000));
  const cooldownDismissed = dismissedCooldownUntil !== null && dismissedCooldownUntil === cooldownUntil;
  const cooldownRemainingSec = cooldownDismissed ? 0 : remainingCooldownSeconds(cooldownUntil, cooldownNowSec);
  const cooldownActive = cooldownRemainingSec > 0;
  const isPinnedIpMatch = resolveIsPinnedIpMatch(state, activeReport, currentIp);

  const handleCooldownDismiss = async () => {
    if (clearingCooldown) return;
    setClearingCooldown(true);
    try {
      await clearIpChangeCooldown();
      setDismissedCooldownUntil(cooldownUntil ?? null);
      props.onToast?.(overviewCopy.banner.cooldown.clearedTitle, overviewCopy.banner.cooldown.clearedText, "info");
      await props.onRefreshState?.();
    } catch (err) {
      props.onToast?.(overviewCopy.banner.cooldown.clearError, humanizeErrorText(err), "warning");
    } finally {
      setClearingCooldown(false);
    }
  };

  useEffect(() => {
    if (!cooldownActive || isPinnedIpMatch) return;
    setCooldownNowSec(Math.floor(Date.now() / 1000));
    const timer = window.setInterval(() => {
      setCooldownNowSec(Math.floor(Date.now() / 1000));
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [cooldownActive, isPinnedIpMatch, cooldownUntil]);

  const verdict = resolveUnifiedVerdict({
    sysproxyActive,
    killswitchFrozen,
    routeUnavailableBanner: props.routeUnavailableBanner,
    startupPending,
    refreshing,
    activeReport,
    reports,
    state,
    guardPauseStatus: props.guardPauseStatus,
    overrideSummary,
    countryCode,
    trustScore,
    blockedProviders,
    cooldownActive,
    isPinnedIpMatch,
    auditError,
    modelTone: model.tone,
    modelHasRealIssues: model.hasRealIssues,
    modelDnsProbeExempt: model.dnsProbeExempt,
    incomplete: activeReport?.incomplete,
    tunnelDegraded: isTunnelSystemDegraded(tunnelStatus),
    vpnConnected,
  });
  const cooldownText = verdict.kind === "cool" ? formatCooldownRemaining(cooldownRemainingSec) : undefined;

  const canPinCurrentIp = Boolean(
    currentIp &&
      currentIp !== "--" &&
      currentIp !== "—" &&
      !verdict.sanctionedCountry &&
      verdict.kind !== "sanctioned" &&
      activeReport?.overall_status !== "red",
  );
  const isPausedHero = verdict.kind === "paused" || Boolean(!killswitchFrozen && (model.isPaused || props.guardPauseStatus?.paused));
  const heroPresentation = buildOverviewHeroModel({
    model, isPausedHero, sysproxyActive, state, activeReport, reports, routesSnapshot: props.routesSnapshot,
    coverageSnapshot: props.coverageSnapshot, vpnConnected, currentIp, countryName, hideIpMode, tunnelStatus,
  });
  const thirdPartyVpnConflict = !killswitchFrozen && heroPresentation.isSelectiveRouteActive ? (props.coverageSnapshot?.third_party_vpn_conflict ?? polledVpnConflict) : null;

  const heroState: OverviewHeroState = verdict.heroState;
  const pawMood: MascotMoodV51 = verdict.mood;
  const effectiveCounts = activeReport?.checks?.length ? resolveEffectiveCheckCounts(activeReport, activeReport.checks, countChecks(activeReport.checks)) : null;
  const togglePin = () => (pinned ? props.onUnpinIp() : canPinCurrentIp && props.onPinIp(currentIp));
  const ipMenuItems = buildOverviewIpMenuItems({ pinned, strictPin, canPin: canPinCurrentIp, onCopyIp: props.onCopyIp, onTogglePin: togglePin, onToggleStrictPin: props.onToggleStrict });

  const renderAuxCards = (side: "left" | "right") => (
    <>
      {(side === "left" ? balance.quotaLeft : balance.quotaRight) && (
        <QuotaCockpitV4Card initialSnapshot={props.initialQuotaSnapshot} onToast={props.onToast} onOpenSettings={shellNavigate ? () => shellNavigate("settings") : undefined} getExplainProps={getExplainProps} />
      )}
      {side === "right" && (
        <PlanRoiCard
          summaries={liveQuotaSnapshot?.planRoi}
          activeResetWaves={activeResetWaves}
          resetRadarEvents={liveQuotaSnapshot?.resetRadarEvents}
          getExplainProps={getExplainProps}
        />
      )}
      {(side === "left" ? balance.weekLeft : balance.weekRight) && <OverviewWeekTeaser onOpenWeek={openWeekSheet} />}
      {(side === "left" ? balance.starLeft : balance.starRight) && <OverviewStarCard visible={showStar} isCrisis={isCrisis} onDismiss={onStarPromptDismiss} />}
    </>
  );

  return (
    <div className="za5-overview-root">
      <OverviewHeroV4
        protectionOn={sysproxyActive} startupPending={startupPending} stopped={killswitchFrozen} alert={Boolean(props.routeUnavailableBanner)}
        heroStateOverride={heroState} verdict={verdict} cooldownActive={verdict.kind === "cool"} cooldownText={cooldownText}
        cooldownDismissing={clearingCooldown} onCooldownDismiss={() => void handleCooldownDismiss()}
        forceOverrideActive={Boolean(overrideSummary)} forceResetting={resettingForce}
        onResetForceOverride={() => void handleResetForceOverride()} vpnConnected={heroPresentation.vpnConnected}
        currentIp={currentIp} countryCode={countryCode} countryName={countryName} trustScore={trustScore}
        riskLabel={verdict.kind === "on" ? heroPresentation.riskLabel : verdict.riskLabel}
        riskTone={verdict.kind === "on" ? heroPresentation.riskTone : verdict.riskTone}
        dnsExemptNote={heroPresentation.dnsExemptNote}
        selectiveRoute={heroPresentation.selectiveRoute} tunnelStatus={tunnelStatus} pinned={pinned} strictPin={strictPin}
        hideIpMode={hideIpMode} onToggleHideIp={() => onToggleHideIp?.()} onCopyIp={props.onCopyIp} onTogglePin={togglePin}
        onToggleStrictPin={props.onToggleStrict} onEnableProtection={() => !sysproxyActive && props.onToggleSysproxy()}
        onDisableProtection={() => sysproxyActive && props.onToggleSysproxy()} onFirstOffClick={onFirstOffClick}
        onStopTraffic={() => !killswitchFrozen && props.onToggleKillswitch()} onResumeTraffic={() => killswitchFrozen && props.onToggleKillswitch()}
        onSwitchServer={props.onOpenConnect} onRetry={props.onRetry} onPetMascot={shellExplain?.triggerPet}
        isTalking={shellExplain?.isTalking} petMood={shellExplain?.petMood} getExplainProps={getExplainProps} compact={compact}
      />

      <div className="za5-sheet">
        <div className="za5-hpw" aria-hidden="true"><WatchdogPaws mood={pawMood} /></div>
        <OverviewRouteBanners
          hasActiveAlertWindow={hasActiveAlertWindow} alertActive={alertActive} loading={loading} auditError={auditError}
          killswitchFrozen={killswitchFrozen} hideIpMode={hideIpMode} routeUnavailableBanner={props.routeUnavailableBanner}
          routesSnapshot={props.routesSnapshot} blockedProviders={blockedProviders} blockedProviderNames={blockedProviderNames}
          unblocking={unblocking} onUnblockProviders={() => void handleUnblockProviders()} thirdPartyVpnConflict={thirdPartyVpnConflict}
          hasUpstreamProxy={Boolean(state?.upstream_proxy?.enabled)} guardPauseStatus={props.guardPauseStatus} pinned={pinned}
          canPinCurrentIp={canPinCurrentIp} onPinCurrentIp={() => props.onPinIp(currentIp)}
          onOpenNetworkSettings={shellNavigate ? () => shellNavigate("settings") : undefined} updateInfo={updateInfo}
          onRetry={props.onRetry} onOpenUpdate={props.onOpenUpdate} onOpenConnect={props.onOpenConnect}
          onRefreshRoutes={props.onRefreshRoutes} onRefreshState={props.onRefreshState} onToast={props.onToast}
        />

        <OverviewRouteDiagram
          heroState={heroState} verdictKind={verdict.kind} verdictTone={verdict.tone} currentIp={currentIp} countryCode={countryCode} countryName={countryName} trustScore={trustScore}
          pinned={pinned} strictPin={strictPin} hideIpMode={hideIpMode} checksPassed={effectiveCounts?.effectivePassed}
          checksTotal={effectiveCounts?.effectiveTotal} coverageSnapshot={props.coverageSnapshot} tunnelStatus={tunnelStatus}
          selectiveRoute={heroState === "off" || heroState === "stopped" ? null : heroPresentation.selectiveRoute}
          dnsExemptNote={heroPresentation.dnsExemptNote} compact={compact} menuItems={ipMenuItems}
          onToggleHideIp={() => onToggleHideIp?.()} onOpenApps={props.onOpenApps ?? (shellNavigate ? () => shellNavigate("apps") : undefined)}
          onOpenChecks={props.onOpenChecks} getExplainProps={getExplainProps}
        />

        {compact && verdict.kind === "on" && (
          <button type="button" className="za5-b is-d is-bl" onClick={() => !killswitchFrozen && props.onToggleKillswitch()}>Остановить ИИ</button>
        )}

        {heroState === "off" && (
          <section className="za5-sec" aria-label="Что сейчас не защищено">
            <div className="za5-sh"><h2 className="za5-t1">Что сейчас не защищено</h2></div>
            <div className="za5-g3">
              <div className="za5-pn"><span className="za5-tl is-sy"><Globe size={18} strokeWidth={1.9} aria-hidden="true" /></span><div><b className="za5-t2">Ваш настоящий IP</b><p className="za5-s">{formatIp(currentIp, hideIpMode) || "Не скрыт"}</p></div></div>
              <div className="za5-pn"><span className="za5-tl is-sy"><Eye size={18} strokeWidth={1.9} aria-hidden="true" /></span><div><b className="za5-t2">Какие ИИ вы открываете</b><p className="za5-s">Это видит оператор связи</p></div></div>
              <div className="za5-pn"><span className="za5-tl is-sy"><AlertTriangle size={18} strokeWidth={1.9} aria-hidden="true" /></span><div><b className="za5-t2">Запросы при обрыве</b><p className="za5-s">Их ничто не остановит</p></div></div>
            </div>
          </section>
        )}

        <ResetRadarBanner events={liveQuotaSnapshot?.resetRadarEvents} />

        <div className="za-grid2 za-grid2--feed">
          <div className="za-col">
            <OverviewFeedV4 gatewayStats={gatewayStats} hideIpMode={hideIpMode} feedRows={balance.feedRows} cardRef={feedCardRef} onCopySuccess={(msg) => props.onToast?.(msg, undefined, "success")} />
            {renderAuxCards("left")}
          </div>
          <div className="za-col">
            <OverviewAdviceCard items={adviceItems} riskTone={model.tone} cardRef={adviceCardRef} />
            {renderAuxCards("right")}
          </div>
        </div>

        {!onOpenWeekSheet && <WeekInAiSheet open={weekOpen} onClose={() => setWeekOpen(false)} onToast={props.onToast} />}
      </div>
    </div>
  );
}
