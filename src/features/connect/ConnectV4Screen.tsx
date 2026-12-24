import { useCallback, useEffect, useRef, useState } from "react";
import type { AppStateData, ProviderId, RoutesSnapshot } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { getTunnelStatus } from "../../utils/api";
import { Badge, Banner, Button } from "../../ui";
import { connect as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { useExplainProps, useShellV4Explain } from "../shell-v4/ShellV4Layout";
import { CONNECT_KEY_FOCUS_EVENT } from "../supporter/useV33DeepLinks";
import { QuarantineBanner, QuarantineOverrideModal } from "../subscription/QuarantineOverrideModal";
import { CoreTunnelCard } from "../tunnel";
import { ConnectV4Showcase } from "./ConnectV4Showcase";
import { ProviderRoutesSection } from "./ProviderRoutesSection";
import { RouteDisableModals } from "./RouteDisableModals";
import { RouteListSection } from "./RouteListSection";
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
}

/** Экран DS v4 «Подключение»: единое умное окно подключения, развилка «Ваш VPN», маршруты и витрина. */
export function ConnectV4Screen({
  state,
  routesSnapshot: propSnapshot,
  initialTunnelStatus = null,
  currentIp,
  currentCountry,
  hideIpMode = false,
  onRefreshState,
  onRefreshRoutes,
  onAuditRefresh,
  onOpenGuide,
  onToast,
  focusKeySeq,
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
  const smartInputRef = useRef<HTMLInputElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);

  const dropExplain = useExplainProps("drop");
  const shellExplain = useShellV4Explain();

  const focusSmartInput = useCallback(() => {
    if (typeof window === "undefined") return;
    if (!smartInputRef.current) {
      const replaceBtn = containerRef.current?.querySelector<HTMLButtonElement>(
        '[data-testid="core-tunnel-replace-btn"]',
      );
      replaceBtn?.click();
    }
    window.requestAnimationFrame(() => {
      const inputEl = smartInputRef.current;
      if (inputEl) {
        inputEl.scrollIntoView?.({ behavior: "smooth", block: "center" });
        inputEl.focus();
      } else {
        containerRef.current
          ?.querySelector('[data-testid="core-tunnel-card"]')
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

  const handleSwitchToUserVpn = async () => {
    await c.handleSwitchToUserVpn();
    const nextTunnel = await getTunnelStatus().catch(() => null);
    if (nextTunnel) setTunnelStatus(nextTunnel);
  };

  const hasRoutes = c.routes.length > 0;
  const isLegacyConfigured = Boolean(c.upstream);
  const showProviderRoutes =
    hasRoutes ||
    isLegacyConfigured ||
    Boolean(
      tunnelStatus?.profile_id ||
        (tunnelStatus?.nodes?.length ?? 0) > 0 ||
        (tunnelStatus?.available_nodes?.length ?? 0) > 0,
    );
  const hasActiveRoute = c.routes.some((r) => r.enabled) || Boolean(c.upstream?.enabled);
  const isTunnelActive =
    tunnelStatus?.state === "running" || tunnelStatus?.state === "starting";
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
        <CoreTunnelCard
          initialStatus={initialTunnelStatus ?? undefined}
          onToast={onToast}
          onStateSync={onRefreshState}
          onStatusChange={setTunnelStatus}
          getExplainProps={shellExplain?.getExplainProps}
          onSubmitRouteOrPro={c.handleSubmitRouteOrPro}
          onSwitchToUserVpn={handleSwitchToUserVpn}
          isUsingExternalVpn={isUsingExternalVpn}
          smartInputRef={smartInputRef}
        />
      </div>

      <section className="zs-card zc-vpn-strip" data-testid="connect-vpn-fork-strip">
        <div className="zc-vpn-strip__info">
          <div className="zc-vpn-strip__head">
            <span className="zc-vpn-strip__title">
              {isUsingExternalVpn
                ? "Работаете через свой VPN?"
                : "Работаете через свой VPN (Happ / Amnezia / Outline)?"}
            </span>
            {isUsingExternalVpn && (
              <Badge tone="info" icon="shield" data-testid="connect-external-vpn-badge">
                Сейчас: поверх вашего VPN
              </Badge>
            )}
          </div>
          <p className="zc-vpn-strip__sub">
            {isUsingExternalVpn
              ? "Застава страхует ваш Happ / Amnezia / Outline от обрывов и смены IP."
              : "Можно в любой момент вернуться в режим работы поверх вашего VPN."}
          </p>
        </div>
        {!isUsingExternalVpn && (
          <div className="zc-vpn-strip__action">
            <Button
              size="sm"
              variant="secondary"
              disabled={c.switchingToUserVpn}
              onClick={() => void handleSwitchToUserVpn()}
              data-testid="connect-switch-user-vpn-btn"
            >
              {c.switchingToUserVpn ? "Переключаем…" : "Переключиться на ваш VPN"}
            </Button>
          </div>
        )}
      </section>

      {c.proActivation && c.proActivation.is_pro_allowed && (
        <Banner tone="ok" icon="check" title="Zastava Pro активирован">
          Тариф: {c.proActivation.plan} · действует до{" "}
          {new Date(c.proActivation.expires_at * 1000).toLocaleDateString("ru-RU")}.
        </Banner>
      )}

      {(hasRoutes || isLegacyConfigured) && (
        <RouteListSection
          routes={c.routes}
          upstream={c.upstream}
          currentIp={currentIp}
          currentCountry={currentCountry}
          hideIpMode={hideIpMode}
          testingId={c.testingId}
          refreshingId={c.refreshingId}
          togglingId={c.togglingId}
          deletingId={c.deletingId}
          onFocusAddInput={focusSmartInput}
          onToggleRoute={c.handleToggleRoute}
          onTestRoute={c.handleTestRoute}
          onRefreshSubscription={c.handleRefreshSubscription}
          onSetDefaultRoute={c.handleSetDefaultRoute}
          onRemoveRoute={c.handleRemoveRoute}
          onLegacyToggle={c.handleLegacyToggle}
          onLegacyDisconnect={c.handleLegacyDisconnect}
        />
      )}

      {showProviderRoutes && (
        <ProviderRoutesSection
          snapshot={c.snapshot}
          routes={c.routes}
          currentCountry={currentCountry}
          hideIpMode={hideIpMode}
          tunnelStatus={tunnelStatus}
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
