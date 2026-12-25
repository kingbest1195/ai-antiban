import { useCallback, useEffect, useRef, useState } from "react";
import type { AppStateData, ProviderId, RouteView, RoutesSnapshot } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { getThirdPartyVpnConflict, getTunnelStatus, stopTunnel } from "../../utils/api";
import { Button, Banner } from "../../ui";
import { connect as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { useExplainProps, useShellV4Explain } from "../shell-v4/ShellV4Layout";
import { CONNECT_KEY_FOCUS_EVENT } from "../supporter/useV33DeepLinks";
import { QuarantineBanner, QuarantineOverrideModal } from "../subscription/QuarantineOverrideModal";
import { CoreTunnelHero } from "../tunnel/CoreTunnelCard";
import { RoutingRulesSection } from "../tunnel/RoutingRulesSection";
import { useCoreTunnelCard } from "../tunnel/useCoreTunnelCard";
import { useTunnelLiveSync } from "../tunnel/useTunnelLiveStatus";
import { ConnectV4Showcase } from "./ConnectV4Showcase";
import { ProviderRoutesSection } from "./ProviderRoutesSection";
import { RouteDisableModals } from "./RouteDisableModals";
import { UnifiedServerLibrary } from "./UnifiedServerLibrary";
import { useConnectScreen } from "./useConnectScreen";
import "./connectV4.css";

export interface ConnectV4ScreenProps {
  state: AppStateData | null;
  routesSnapshot?: RoutesSnapshot | null;
  initialTunnelStatus?: TunnelStatusDto | null;
  currentIp: string;
  currentCountry: string;
  hideIpMode?: boolean;
  onRefreshState: () => Promise<unknown>;
  onRefreshRoutes?: () => Promise<unknown>;
  onAuditRefresh?: (providerId?: ProviderId) => Promise<void> | void;
  onOpenGuide: (guideId: string) => void;
  onToast: ShowToast;
  onDismissHint?: (hintId: string) => Promise<unknown> | void;
  focusKeySeq?: number;
  visible?: boolean;
  paused?: boolean;
}

/** Экран DS v4 «Подключение»: единое окно в стиле v2box/Happ, подписки, правила и маршруты по ИИ. */
export function ConnectV4Screen({
  state,
  routesSnapshot: propSnapshot,
  initialTunnelStatus = null,
  currentCountry,
  hideIpMode = false,
  onRefreshState,
  onRefreshRoutes,
  onAuditRefresh,
  onOpenGuide,
  onToast,
  focusKeySeq,
  visible = true,
  paused = false,
}: ConnectV4ScreenProps) {
  const c = useConnectScreen({
    state,
    propSnapshot,
    hideIpMode,
    onRefreshState,
    onRefreshRoutes,
    onAuditRefresh,
    onToast,
  });

  const [tunnelStatus, setTunnelStatus] = useState<TunnelStatusDto | null>(initialTunnelStatus);
  const [vpnConflict, setVpnConflict] = useState<string | null>(null);
  const smartInputRef = useRef<HTMLInputElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  const dropExplain = useExplainProps("drop");
  const shellExplain = useShellV4Explain();

  const [mountedBox] = useState(() => ({ active: true }));
  useEffect(() => {
    mountedBox.active = true;
    return () => {
      mountedBox.active = false;
    };
  }, [mountedBox]);

  useEffect(() => {
    if (initialTunnelStatus) {
      setTunnelStatus(initialTunnelStatus);
    }
  }, [initialTunnelStatus]);

  useTunnelLiveSync({
    enabled: true,
    visible,
    paused,
    refreshKey: `${tunnelStatus?.state ?? ""}:${tunnelStatus?.tunnel_mode ?? ""}:${tunnelStatus?.third_party_vpn_conflict ?? ""}`,
    status: tunnelStatus,
    onRefresh: () => {
      void getThirdPartyVpnConflict()
        .then((info) => {
          if (mountedBox.active) setVpnConflict(info?.vpn_name?.trim() || null);
        })
        .catch(() => {});
    },
  });

  const handleSwitchToUserVpn = async () => {
    await c.handleSwitchToUserVpn();
    const nextTunnel = await getTunnelStatus().catch(() => null);
    if (nextTunnel) setTunnelStatus(nextTunnel);
  };

  const tunnelCtrl = useCoreTunnelCard({
    initialStatus: initialTunnelStatus ?? undefined,
    visible,
    paused,
    onToast,
    onStateSync: onRefreshState,
    onStatusChange: setTunnelStatus,
    onSubmitRouteOrPro: c.handleSubmitRouteOrPro,
    onSwitchToUserVpn: handleSwitchToUserVpn,
    smartInputRef,
  });

  const focusSmartInput = useCallback(() => {
    if (typeof window === "undefined") return;
    window.requestAnimationFrame(() => {
      const inputEl = smartInputRef.current;
      if (inputEl) {
        inputEl.scrollIntoView?.({ behavior: "smooth", block: "center" });
        inputEl.focus();
      } else {
        containerRef.current
          ?.querySelector('[data-testid="unified-server-library"]')
          ?.scrollIntoView?.({ behavior: "smooth", block: "start" });
      }
    });
  }, []);

  useEffect(() => {
    if (!focusKeySeq) return;
    focusSmartInput();
  }, [focusKeySeq, focusSmartInput]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onFocusReq = () => focusSmartInput();
    window.addEventListener(CONNECT_KEY_FOCUS_EVENT, onFocusReq);
    return () => window.removeEventListener(CONNECT_KEY_FOCUS_EVENT, onFocusReq);
  }, [focusSmartInput]);

  const handleSelectLegacyRoute = async (route: RouteView) => {
    if (tunnelCtrl.status.state === "running" || tunnelCtrl.status.state === "starting") {
      try {
        const stopped = await stopTunnel();
        setTunnelStatus(stopped);
      } catch { /* ignore */ }
    }
    if (!route.enabled) {
      await c.handleToggleRoute(route.id, true);
    }
    if (!route.is_default) {
      await c.handleSetDefaultRoute(route.id);
    }
  };

  const activeStatus = tunnelStatus ?? tunnelCtrl.status;
  const hasRoutes = c.routes.length > 0;
  const isLegacyConfigured = Boolean(c.upstream);
  const showProviderRoutes =
    hasRoutes ||
    isLegacyConfigured ||
    Boolean(
      activeStatus?.profile_id ||
        (activeStatus?.profiles?.length ?? 0) > 0 ||
        (activeStatus?.nodes?.length ?? 0) > 0 ||
        (activeStatus?.available_nodes?.length ?? 0) > 0,
    );
  const hasActiveRoute = c.routes.some((r) => r.enabled) || Boolean(c.upstream?.enabled);
  const isTunnelActive =
    activeStatus?.state === "running" || activeStatus?.state === "starting";
  const isUsingExternalVpn = !isTunnelActive && !hasActiveRoute;
  const hasDangling = Boolean(c.snapshot?.dangling && c.snapshot.dangling.length > 0);
  const hasProfileError = Boolean(c.snapshot?.profile_route_error);

  return (
    <div ref={containerRef} className="za-page">
      <QuarantineBanner status={c.quarantine.quarantineStatus} />

      {hasDangling && (
        <Banner
          tone="danger"
          title={copy.routes.danglingTitle}
          action={
            <Button
              variant="secondary"
              size="sm"
              onClick={c.handleResetAllDangling}
              {...dropExplain}
            >
              {copy.routes.resetToDirect}
            </Button>
          }
        >
          {copy.routes.danglingText}
        </Banner>
      )}

      {hasProfileError && (
        <Banner
          tone="danger"
          title={copy.routes.profileErrorTitle}
          action={
            <Button
              variant="secondary"
              size="sm"
              onClick={c.handleResetActiveProfileRoute}
              {...dropExplain}
            >
              {copy.routes.resetToDirect}
            </Button>
          }
        >
          {c.snapshot?.profile_route_error || copy.routes.profileErrorText}
        </Banner>
      )}

      <div data-tour="connect-key">
        <CoreTunnelHero
          c={tunnelCtrl}
          routes={c.routes}
          upstream={c.upstream}
          hideIpMode={hideIpMode}
          getExplainProps={shellExplain?.getExplainProps}
          onTogglePrimaryRoute={(routeId, enabled) => c.handleToggleRoute(routeId, enabled)}
          onToggleLegacyUpstream={() => c.handleLegacyToggle()}
          isUsingExternalVpn={isUsingExternalVpn}
          thirdPartyVpnConflict={vpnConflict}
          onToast={onToast}
        />
      </div>

      {c.proActivation && c.proActivation.is_pro_allowed && (
        <Banner tone="ok" icon="check" title="Zastava Pro активирован">
          Тариф: {c.proActivation.plan} · действует до{" "}
          {new Date(c.proActivation.expires_at * 1000).toLocaleDateString("ru-RU")}.
        </Banner>
      )}

      <UnifiedServerLibrary
        c={tunnelCtrl}
        routes={c.routes}
        upstream={c.upstream}
        hideIpMode={hideIpMode}
        isUsingExternalVpn={isUsingExternalVpn}
        switchingToUserVpn={c.switchingToUserVpn}
        testingId={c.testingId}
        refreshingId={c.refreshingId}
        togglingId={c.togglingId}
        deletingId={c.deletingId}
        hasTargetSupport
        onSwitchToUserVpn={handleSwitchToUserVpn}
        onSelectLegacyRoute={(route) => void handleSelectLegacyRoute(route)}
        onTestRoute={(routeId) => void c.handleTestRoute(routeId)}
        onRefreshSubscription={(routeId) => void c.handleRefreshSubscription(routeId)}
        onRemoveRoute={(routeId) => void c.handleRemoveRoute(routeId)}
        onLegacyToggle={() => void c.handleLegacyToggle()}
        onLegacyDisconnect={() => void c.handleLegacyDisconnect()}
      />

      <RoutingRulesSection isTunnelActive={isTunnelActive} />

      {showProviderRoutes && (
        <ProviderRoutesSection
          snapshot={c.snapshot}
          routes={c.routes}
          currentCountry={currentCountry}
          hideIpMode={hideIpMode}
          tunnelStatus={activeStatus}
          onBindProvider={c.handleBindProvider}
          onBindProviderTunnelNode={(provider, node) =>
            void c.handleBindProviderTunnelNode(provider, node, setTunnelStatus)
          }
        />
      )}

      <div data-tour="connect-showcase" className="za-stack">
        <ConnectV4Showcase
          routes={c.routes}
          snapshot={c.snapshot}
          hasRoutes={hasRoutes}
          isLegacyConfigured={isLegacyConfigured}
          onOpenGuide={onOpenGuide}
        />
      </div>

      <RouteDisableModals
        pendingDisable={c.pendingDisable}
        confirmProfileReset={c.confirmProfileReset}
        busy={c.disablingAction}
        onCancelDisable={() => c.setPendingDisable(null)}
        onChooseDirect={() => void c.handleChooseDirect()}
        onChooseStopAndBlock={() => void c.handleChooseStopAndBlock()}
        onCancelProfileReset={() => c.setConfirmProfileReset(null)}
        onConfirmProfileReset={() => void c.handleConfirmProfileReset()}
      />

      <QuarantineOverrideModal
        open={c.quarantine.overrideModalOpen}
        remainingHours={c.quarantine.quarantineStatus?.remainingHours ?? 72}
        busy={c.quarantine.overriding}
        onCancel={c.quarantine.cancelOverride}
        onConfirm={() => void c.quarantine.confirmOverrideAndRun()}
      />
    </div>
  );
}
