import { useEffect, useRef, useState } from "react";
import { providers as providerCopy } from "../../shared/copy/ru";
import type { ProviderId, VpnConflictInfo } from "../../types";
import {
  disableClaudeAutostart,
  getAutostartStatus,
  getClaudeAutostartStatus,
  getThirdPartyVpnConflict,
  openOsLoginItemsSettings,
  setGuardPauseMode,
  type ClaudeAutostartStatus,
} from "../../utils/api";
import { formatCountryWithCode } from "../../shared/lib/country";
import { useOsTimezoneSync } from "../../shared/hooks/useTimezoneSync";
import { WeekInAiSheet } from "../popups";
import { useMascotExplain } from "../mascot";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Compact, useShellV4Explain, useShellV4Navigate } from "../shell-v4";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { isCrisisNetworkState } from "../supporter";
import type { V33State } from "../../utils/api/supporter";
import type { OverviewScreenProps } from "./OverviewScreen";
import { useOverviewModel } from "./useOverviewModel";
import { useOverviewColumnBalance } from "./overviewColumnBalance";
import { OverviewHeroV4 } from "./OverviewHeroV4";
import { ActiveAppsStrip } from "./ActiveAppsStrip";
import { OverviewFeedV4 } from "./OverviewFeedV4";
import { OverviewAdviceCard, OverviewStarCard, OverviewWeekTeaser } from "./OverviewCardsV4";
import { OverviewRouteBanners } from "./OverviewRouteBanners";
import { QuotaCockpitV4Card } from "./QuotaCockpitV4Card";
import type { QuotaCockpitSnapshot } from "../../utils/api/quotaCockpit";
import type { TunnelStatusDto } from "../../types/tunnel";
import { findTunnelNodeDetails, isTunnelStatusActive } from "../../app/shellV4RouteGroups";
import { useTunnelLiveStatus } from "../tunnel";
import { buildOverviewAdviceItems } from "./overviewAdvice";
import { buildOverviewHeroModel } from "./overviewHeroModel";
import { resolvePinnedIp } from "../../shared/lib/format";

export { buildOverviewAdviceItems };

export interface OverviewV4ScreenProps extends OverviewScreenProps {
  compact?: boolean;
  /** Single-Surface Rule: при активном AlertWindow не показывать дублирующий красный баннер. */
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

/**
 * Экран «Обзор» DS v4 (`OverviewV4Screen`):
 * 100% логики защиты v3.4.3 + герой с 2-клик выключением, меню адреса, живая лента,
 * балансировка колонок через ResizeObserver, «Твоя неделя в ИИ» и «Поставить звезду».
 */
export function OverviewV4Screen(props: OverviewV4ScreenProps) {
  const {
    reports,
    activeReport,
    state,
    refreshing,
    auditError,
    startupPending = false,
    currentIp,
    trustScore,
    gatewayStats,
    updateInfo,
    sysproxyActive,
    killswitchFrozen,
    hideIpMode = false,
    compact: compactProp,
    hasActiveAlertWindow = false,
    v33State,
    onStarPromptDismiss,
    onToggleHideIp,
    onFirstOffClick,
    onOpenClaudeSection,
    onOpenWeekSheet,
    getExplainProps: externalExplainProps,
  } = props;

  const shellCompact = useShellV4Compact();
  const shellNavigate = useShellV4Navigate();
  const compact = compactProp ?? shellCompact;
  const [weekOpen, setWeekOpen] = useState(false);
  const [unblocking, setUnblocking] = useState(false);
  const [claudeAutostart, setClaudeAutostart] = useState<ClaudeAutostartStatus | null>(null);
  const [zastavaAutostartEnabled, setZastavaAutostartEnabled] = useState(true);
  const [polledVpnConflict, setPolledVpnConflict] = useState<VpnConflictInfo | null>(null);

  useEffect(() => {
    let active = true;
    getClaudeAutostartStatus()
      .then((next) => {
        if (active) setClaudeAutostart(next);
      })
      .catch(() => {});
    getAutostartStatus()
      .then((next) => {
        if (active) setZastavaAutostartEnabled(Boolean(next.active_in_os ?? next.enabled));
      })
      .catch(() => {});
    getThirdPartyVpnConflict()
      .then((next) => {
        if (active) setPolledVpnConflict(next);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [props.routesSnapshot?.default_route_id, props.routesSnapshot?.routes.length]);
  const openWeekSheet = () => {
    if (onOpenWeekSheet) onOpenWeekSheet();
    else setWeekOpen(true);
  };
  const feedCardRef = useRef<HTMLElement | null>(null);
  const adviceCardRef = useRef<HTMLElement | null>(null);

  const vpnConnected = Boolean(
    (props.coverageSnapshot?.vpn_connected?.length ?? 0) > 0 ||
      props.coverageSnapshot?.third_party_vpn_conflict ||
      polledVpnConflict,
  );
  const loading = (!activeReport && (!auditError || startupPending)) || (startupPending && !killswitchFrozen);
  const model = useOverviewModel({
    reports,
    activeReport,
    state,
    currentIp,
    sysproxyActive,
    killswitchFrozen,
    updateInfo,
    refreshing: refreshing || loading,
    startupPending,
    guardPauseStatus: props.guardPauseStatus,
    routeUnavailable: props.routeUnavailableBanner,
    vpnConnected,
  });

  const pinnedIp = resolvePinnedIp(state);
  const pinned = Boolean(pinnedIp);
  const strictPin = Boolean(state?.strict_pinning_enabled);

  const shellExplain = useShellV4Explain();
  const fallbackExplain = useMascotExplain({
    protectionOn: sysproxyActive,
    pinned,
  });
  const getExplainProps = externalExplainProps ?? shellExplain?.getExplainProps ?? fallbackExplain.getExplainProps;

  const { osTzStatus, syncOsTimezone } = useOsTimezoneSync(activeReport?.telemetry?.timezone);
  const tunnelStatus = useTunnelLiveStatus({
    initialStatus: props.initialTunnelStatus,
  });

  const adviceItems = buildOverviewAdviceItems({
    osTzStatus,
    state,
    activeReport,
    reports,
    tone: model.tone,
    sysproxyActive,
    startupPending,
    killswitchFrozen,
    claudeAutostart,
    zastavaAutostartEnabled,
    onSyncOsTimezone: () => void syncOsTimezone(),
    onOpenClaudeSection,
    onDisableClaudeAutostart: () => {
      void disableClaudeAutostart()
        .then((next) => setClaudeAutostart(next))
        .catch(() => {});
    },
    onOpenOsLoginItems: () => {
      void openOsLoginItemsSettings().catch(() => {});
    },
    onOpenChecks: props.onOpenChecks,
  });

  const alertActive = Boolean(sysproxyActive && (killswitchFrozen || props.routeUnavailableBanner));
  const isCrisis = isCrisisNetworkState({
    killswitchFrozen,
    sysproxyActive,
    overallStatus: activeReport?.overall_status,
    verdictTone: model.tone,
    routeUnavailable: Boolean(props.routeUnavailableBanner),
    hasInterceptAlert: hasActiveAlertWindow,
    guardGate: props.guardPauseStatus?.gate,
  });
  const showStar = Boolean(v33State ? !v33State.star_prompt_dismissed : true) && !isCrisis;

  const balance = useOverviewColumnBalance({
    compact,
    attnCount: adviceItems.length,
    showWeek: true,
    showStar,
    showQuota: true,
    feedCardRef,
    adviceCardRef,
  });

  const activeTunnelNode = isTunnelStatusActive(tunnelStatus)
    ? findTunnelNodeDetails(tunnelStatus)
    : null;
  const countryCode = activeTunnelNode?.countryCode || (activeReport?.telemetry?.country_code ?? null);
  const countryName = countryCode ? formatCountryWithCode(countryCode) : null;

  const disabledSet = new Set((state?.disabled_providers ?? []).map((p) => p.toLowerCase()));
  const blockedProviders = Array.from(
    new Set([
      ...(state?.blocked_providers ?? []),
      ...(props.guardPauseStatus?.blocked_providers ?? []),
    ]),
  ).filter((p): p is ProviderId => p in providerCopy && !disabledSet.has(p.toLowerCase()));
  const blockedProviderNames = blockedProviders.map((p) => providerCopy[p].name).join(", ");

  const handleUnblockProviders = async () => {
    if (unblocking || (blockedProviders.length === 0 && !props.guardPauseStatus?.paused)) return;
    setUnblocking(true);
    try {
      for (const provider of blockedProviders) {
        if (props.onVerifyAndUnblockProvider) {
          await props.onVerifyAndUnblockProvider(provider);
        } else {
          await props.onUnblockProvider(provider);
        }
      }
      if (props.guardPauseStatus?.paused) {
        await setGuardPauseMode("none");
        await props.onRefreshState?.();
      }
    } finally {
      setUnblocking(false);
    }
  };

  const canPinCurrentIp = Boolean(currentIp && currentIp !== "--" && currentIp !== "—");
  const isPausedHero = Boolean(
    !killswitchFrozen &&
      (model.isPaused ||
        props.guardPauseStatus?.paused ||
        (blockedProviders.length > 0 && activeReport?.overall_status !== "red" && trustScore >= 70)),
  );
  const heroPresentation = buildOverviewHeroModel({
    model,
    isPausedHero,
    sysproxyActive,
    state,
    activeReport,
    reports,
    routesSnapshot: props.routesSnapshot,
    coverageSnapshot: props.coverageSnapshot,
    vpnConnected,
    currentIp,
    countryName,
    hideIpMode,
    tunnelStatus,
  });
  const thirdPartyVpnConflict =
    !killswitchFrozen && heroPresentation.isSelectiveRouteActive
      ? (props.coverageSnapshot?.third_party_vpn_conflict ?? polledVpnConflict)
      : null;

  const handleTogglePin = () => {
    if (pinned) {
      props.onUnpinIp();
    } else if (currentIp && currentIp !== "--" && currentIp !== "—") {
      props.onPinIp(currentIp);
    }
  };

  return (
    <div className="za-page">
      <OverviewRouteBanners
        hasActiveAlertWindow={hasActiveAlertWindow}
        alertActive={alertActive}
        loading={loading}
        auditError={auditError}
        killswitchFrozen={killswitchFrozen}
        hideIpMode={hideIpMode}
        routeUnavailableBanner={props.routeUnavailableBanner}
        routesSnapshot={props.routesSnapshot}
        blockedProviders={blockedProviders}
        blockedProviderNames={blockedProviderNames}
        unblocking={unblocking}
        onUnblockProviders={() => void handleUnblockProviders()}
        thirdPartyVpnConflict={thirdPartyVpnConflict}
        hasUpstreamProxy={Boolean(state?.upstream_proxy?.enabled)}
        guardPauseStatus={props.guardPauseStatus}
        pinned={pinned}
        canPinCurrentIp={canPinCurrentIp}
        onPinCurrentIp={() => props.onPinIp(currentIp)}
        onOpenNetworkSettings={shellNavigate ? () => shellNavigate("settings") : undefined}
        updateInfo={updateInfo}
        onRetry={props.onRetry}
        onOpenUpdate={props.onOpenUpdate}
        onOpenConnect={props.onOpenConnect}
        onRefreshRoutes={props.onRefreshRoutes}
        onRefreshState={props.onRefreshState}
        onToast={props.onToast}
      />

      <OverviewHeroV4
        protectionOn={sysproxyActive}
        startupPending={startupPending}
        stopped={killswitchFrozen}
        alert={Boolean(props.routeUnavailableBanner)}
        vpnConnected={heroPresentation.vpnConnected}
        currentIp={currentIp}
        countryCode={countryCode}
        countryName={countryName}
        trustScore={trustScore}
        riskLabel={heroPresentation.riskLabel}
        riskTone={heroPresentation.riskTone}
        dnsExemptNote={heroPresentation.dnsExemptNote}
        selectiveRoute={heroPresentation.selectiveRoute}
        tunnelStatus={tunnelStatus}
        pinned={pinned}
        strictPin={strictPin}
        hideIpMode={hideIpMode}
        onToggleHideIp={() => onToggleHideIp?.()}
        onCopyIp={props.onCopyIp}
        onTogglePin={handleTogglePin}
        onToggleStrictPin={props.onToggleStrict}
        onEnableProtection={() => {
          if (!sysproxyActive) props.onToggleSysproxy();
        }}
        onDisableProtection={() => {
          if (sysproxyActive) props.onToggleSysproxy();
        }}
        onFirstOffClick={onFirstOffClick}
        onStopTraffic={() => {
          if (!killswitchFrozen) props.onToggleKillswitch();
        }}
        onResumeTraffic={() => {
          if (killswitchFrozen) props.onToggleKillswitch();
        }}
        getExplainProps={getExplainProps}
      />

      <ActiveAppsStrip
        coverageSnapshot={props.coverageSnapshot}
        protectionOn={sysproxyActive}
        killswitchFrozen={killswitchFrozen}
        compact={compact}
        state={state}
        onOpenApps={props.onOpenApps ?? (shellNavigate ? () => shellNavigate("apps") : undefined)}
        onRefreshState={props.onRefreshState}
        onRetry={props.onRetry}
        onToast={props.onToast}
        getExplainProps={getExplainProps}
      />

      <div className="za-grid2 za-grid2--feed">
        <div className="za-col">
          <OverviewFeedV4
            gatewayStats={gatewayStats}
            hideIpMode={hideIpMode}
            feedRows={balance.feedRows}
            cardRef={feedCardRef}
            onCopySuccess={(msg) => props.onToast?.(msg, undefined, "success")}
          />
          {balance.quotaLeft && (
            <QuotaCockpitV4Card
              initialSnapshot={props.initialQuotaSnapshot}
              onToast={props.onToast}
              onOpenSettings={shellNavigate ? () => shellNavigate("settings") : undefined}
              getExplainProps={getExplainProps}
            />
          )}
          {balance.weekLeft && <OverviewWeekTeaser onOpenWeek={openWeekSheet} />}
          {balance.starLeft && (
            <OverviewStarCard visible={showStar} isCrisis={isCrisis} onDismiss={onStarPromptDismiss} />
          )}
        </div>

        <div className="za-col">
          <OverviewAdviceCard items={adviceItems} riskTone={model.tone} cardRef={adviceCardRef} />
          {balance.quotaRight && (
            <QuotaCockpitV4Card
              initialSnapshot={props.initialQuotaSnapshot}
              onToast={props.onToast}
              onOpenSettings={shellNavigate ? () => shellNavigate("settings") : undefined}
              getExplainProps={getExplainProps}
            />
          )}
          {balance.weekRight && <OverviewWeekTeaser onOpenWeek={openWeekSheet} />}
          {balance.starRight && (
            <OverviewStarCard visible={showStar} isCrisis={isCrisis} onDismiss={onStarPromptDismiss} />
          )}
        </div>
      </div>

      {!onOpenWeekSheet && (
        <WeekInAiSheet
          open={weekOpen}
          onClose={() => setWeekOpen(false)}
          onToast={props.onToast}
        />
      )}
    </div>
  );
}
