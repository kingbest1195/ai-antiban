import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Smartphone } from "lucide-react";
import worldMapSvg from "../../assets/map.svg";
import type { AppStateData, ProviderId, RouteView, RoutesSnapshot } from "../../types";
import type { CoreTunnelTransportMode, FailoverPolicy, TunnelStatusDto } from "../../types/tunnel";
import { getThirdPartyVpnConflict, getTunnelStatus, stopTunnel } from "../../utils/api";
import { isTauri } from "../../utils/api/client";
import { CLIENT_SIGNALS_UPDATED_EVENT, dismissIosLaunchNotice, getClientSignals, type ClientSignalsResponse } from "../../utils/api/clientSignals";
import { Banner, Badge, Button, Collapse, Flag, Segmented, type SegmentedOption } from "../../ui";
import { connect as copy, tunnel as tunnelCopy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { formatCountryWithCode, stripLeadingCountryFlag } from "../../shared/lib/country";
import { useExplainProps, useShellV4Explain } from "../shell-v4/ShellV4Layout";
import { CONNECT_KEY_FOCUS_EVENT } from "../supporter/useV33DeepLinks";
import { QuarantineBanner, QuarantineOverrideModal } from "../subscription/QuarantineOverrideModal";
import { CoreTunnelHero } from "../tunnel/CoreTunnelCard";
import { RoutingRulesSection } from "../tunnel/RoutingRulesSection";
import { collectSupportDetails, isTunnelSystemDegraded } from "../tunnel/tunnelHelpers";
import { useCoreTunnelCard } from "../tunnel/useCoreTunnelCard";
import { useTunnelLiveSync } from "../tunnel/useTunnelLiveStatus";
import { ConnectV4KeyCard } from "./ConnectV4KeyCard";
import { ConnectV4Showcase } from "./ConnectV4Showcase";
import { PairIphoneModal } from "./PairIphoneModal";
import { ProviderRoutesSection } from "./ProviderRoutesSection";
import { RouteDisableModals } from "./RouteDisableModals";
import { UnifiedServerLibrary } from "./UnifiedServerLibrary";
import { useConnectScreen } from "./useConnectScreen";
import "./connectV4.css";

export type ConnectTabId = "servers" | "rules" | "shop";

const CONNECT_TABS: SegmentedOption<ConnectTabId>[] = [
  { value: "servers", label: "Серверы" },
  { value: "rules", label: "Правила" },
  { value: "shop", label: "Готовые серверы" },
];
const FAILOVER_OPTIONS: SegmentedOption<FailoverPolicy>[] = [
  { value: "manual", label: "Только один сервер", explainKey: "tunnelFailover" },
  { value: "auto_fallback", label: "Резерв при обрыве", explainKey: "tunnelFailover" },
];
const TRANSPORT_OPTIONS: SegmentedOption<CoreTunnelTransportMode>[] = [
  { value: "auto", label: "Автоматический", explainKey: "tunnelTransport" },
  { value: "pac_compat", label: "Режим совместимости", explainKey: "tunnelTransport" },
];

export interface ConnectV4ScreenProps {
  state: AppStateData | null;
  routesSnapshot?: RoutesSnapshot | null;
  initialTunnelStatus?: TunnelStatusDto | null;
  currentIp: string;
  currentCountry: string;
  hideIpMode?: boolean;
  initialTab?: ConnectTabId;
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

/** Экран DS v5.1 «Подключение»: 3 вкладки, тёмный верх с дугой, карточки 20px и 100% паритет v5.0.1. */
export function ConnectV4Screen({
  state, routesSnapshot: propSnapshot, initialTunnelStatus = null, currentCountry,
  hideIpMode = false, initialTab = "servers", onRefreshState, onRefreshRoutes,
  onAuditRefresh, onOpenGuide, onToast, focusKeySeq, visible = true, paused = false,
}: ConnectV4ScreenProps) {
  const c = useConnectScreen({ state, propSnapshot, hideIpMode, onRefreshState, onRefreshRoutes, onAuditRefresh, onToast });
  const [activeTab, setActiveTab] = useState<ConnectTabId>(initialTab);
  const [tunnelStatus, setTunnelStatus] = useState<TunnelStatusDto | null>(initialTunnelStatus);
  const [vpnConflict, setVpnConflict] = useState<string | null>(null);
  const [supportOpen, setSupportOpen] = useState(false);
  const [clientSignals, setClientSignals] = useState<ClientSignalsResponse | null>(null);
  const [pairModalOpen, setPairModalOpen] = useState(false);
  const smartInputRef = useRef<HTMLInputElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const dropExplain = useExplainProps("drop");
  const shellExplain = useShellV4Explain();

  useEffect(() => { setActiveTab(initialTab); }, [initialTab]);
  useEffect(() => { if (initialTunnelStatus) setTunnelStatus(initialTunnelStatus); }, [initialTunnelStatus]);

  useEffect(() => {
    let cancelled = false;
    const loadSignals = () => {
      void getClientSignals().then((res) => { if (!cancelled) setClientSignals(res); }).catch(() => {});
    };
    loadSignals();
    if (!isTauri()) return () => { cancelled = true; };
    let unlisten: (() => void) | undefined;
    void listen(CLIENT_SIGNALS_UPDATED_EVENT, () => loadSignals()).then((fn) => {
      if (cancelled) fn();
      else unlisten = fn;
    }).catch(() => {});
    return () => { cancelled = true; unlisten?.(); };
  }, []);

  useTunnelLiveSync({
    enabled: true, visible, paused, status: tunnelStatus,
    refreshKey: `${tunnelStatus?.state ?? ""}:${tunnelStatus?.tunnel_mode ?? ""}:${tunnelStatus?.third_party_vpn_conflict ?? ""}`,
    onRefresh: () => {
      void getThirdPartyVpnConflict().then((info) => setVpnConflict(info?.vpn_name?.trim() || null)).catch(() => {});
    },
  });

  const handleSwitchToUserVpn = async () => {
    await c.handleSwitchToUserVpn();
    const nextTunnel = await getTunnelStatus().catch(() => null);
    if (nextTunnel) setTunnelStatus(nextTunnel);
  };

  const tunnelCtrl = useCoreTunnelCard({
    initialStatus: initialTunnelStatus ?? undefined, visible, paused, onToast,
    onStateSync: onRefreshState, onStatusChange: setTunnelStatus,
    onSubmitRouteOrPro: c.handleSubmitRouteOrPro, onSwitchToUserVpn: handleSwitchToUserVpn, smartInputRef,
  });

  const focusSmartInput = useCallback(() => {
    setActiveTab("servers");
    if (typeof window === "undefined") return;
    window.requestAnimationFrame(() => {
      const inputEl = smartInputRef.current;
      if (inputEl) {
        inputEl.scrollIntoView?.({ behavior: "smooth", block: "center" });
        inputEl.focus();
      } else {
        containerRef.current?.querySelector('[data-testid="unified-server-library"]')?.scrollIntoView?.({ behavior: "smooth", block: "start" });
      }
    });
  }, []);

  useEffect(() => { if (focusKeySeq) focusSmartInput(); }, [focusKeySeq, focusSmartInput]);
  useEffect(() => {
    if (typeof window === "undefined") return;
    window.addEventListener(CONNECT_KEY_FOCUS_EVENT, focusSmartInput);
    return () => window.removeEventListener(CONNECT_KEY_FOCUS_EVENT, focusSmartInput);
  }, [focusSmartInput]);

  const handleSelectLegacyRoute = async (route: RouteView) => {
    if (tunnelCtrl.status.state === "running" || tunnelCtrl.status.state === "starting") {
      try { setTunnelStatus(await stopTunnel()); } catch { /* ignore */ }
    }
    if (!route.enabled) await c.handleToggleRoute(route.id, true);
    if (!route.is_default) await c.handleSetDefaultRoute(route.id);
  };

  const handleDismissIosNotice = async () => {
    await dismissIosLaunchNotice().catch(() => {});
    setClientSignals((prev) => (prev ? { ...prev, ios_launch_notice_dismissed: true } : prev));
  };

  const activeStatus = tunnelStatus ?? tunnelCtrl.status;
  const hasRoutes = c.routes.length > 0;
  const isLegacyConfigured = Boolean(c.upstream);
  const showProviderRoutes = hasRoutes || isLegacyConfigured || Boolean(activeStatus?.profile_id || (activeStatus?.profiles?.length ?? 0) > 0 || (activeStatus?.nodes?.length ?? 0) > 0 || (activeStatus?.available_nodes?.length ?? 0) > 0);
  const hasActiveRoute = c.routes.some((r) => r.enabled) || Boolean(c.upstream?.enabled);
  const isTunnelActive = activeStatus?.state === "running" || activeStatus?.state === "starting";
  const isUsingExternalVpn = !isTunnelActive && !hasActiveRoute;
  const supportRows = collectSupportDetails(activeStatus, tunnelCtrl.imported);
  const iosSignal = clientSignals?.signals.ios_app;
  const showIosCard = Boolean(iosSignal?.enabled);
  const heroCountry = currentCountry && currentCountry !== "--" ? currentCountry : undefined;
  const showExternalVpnLabel = isUsingExternalVpn && !(heroCountry?.toUpperCase() === "RU" && !vpnConflict);
  const rawHeroTitle =
    activeStatus?.active_node?.trim() ||
    (heroCountry ? formatCountryWithCode(heroCountry) : "") ||
    (showExternalVpnLabel ? "Через ваш VPN" : "Подключение");
  const heroTitle = stripLeadingCountryFlag(rawHeroTitle) || rawHeroTitle;
  const heroBackendLabel =
    activeStatus?.state === "running"
      ? activeStatus.active_backend === "tun_gated"
        ? "Системный туннель"
        : activeStatus.active_backend === "mixed_port_sidecar"
          ? "Локальный шлюз"
          : null
      : null;
  const isFullVpnActive =
    isTunnelActive &&
    activeStatus?.tunnel_mode === "full_vpn_except_ru" &&
    !isTunnelSystemDegraded(activeStatus);
  const heroSub = isFullVpnActive
    ? "Весь зарубежный трафик идёт через этот сервер. Банки, Госуслуги и РФ-сайты идут напрямую."
    : isTunnelActive
      ? "ИИ видят вас здесь. Соединение защищено."
      : showExternalVpnLabel
        ? "Застава следит за IP поверх вашего VPN."
        : "Добавьте ключ, подписку или работайте поверх своего VPN.";

  return (
    <div ref={containerRef} className="zc-screen" data-testid="connect-v51-screen">
      <section className="za5-hero za5-ton is-nite zc-hero">
        <div className="zc-hero__bg" aria-hidden="true">
          <img className="za5-mapi" src={worldMapSvg} alt="" aria-hidden="true" />
          <svg className="zc-hero__arc" viewBox="0 0 720 300" preserveAspectRatio="xMidYMid slice">
            <path d="M 446 180 Q 525 80 606 147" className="zc-hero__arc-line" />
            {isTunnelActive && (
              <>
                <path d="M 446 180 Q 525 80 606 147" className="zc-hero__arc-flow" />
                <circle cx="446" cy="180" r="10" className="zc-hero__arc-ping" />
              </>
            )}
            <circle cx="606" cy="147" r="7" className="zc-hero__arc-origin" />
            <circle cx="446" cy="180" r="11" className="zc-hero__arc-node" />
            <circle cx="446" cy="180" r="4" className="zc-hero__arc-core" />
          </svg>
        </div>
        <div className="zc-hero__in">
          <h1 className="zc-hero__title">
            {heroCountry && <Flag code={heroCountry} size="md" />}
            <span>{heroTitle}</span>
          </h1>
          <p className="zc-hero__sub">{heroSub}</p>
          <div className="zc-hero__tags">
            <Badge tone={isTunnelActive || hasActiveRoute ? "ok" : "neutral"} icon="check">
              {isTunnelActive ? "Основной сервер" : showExternalVpnLabel ? "Поверх вашего VPN" : "Готово"}
            </Badge>
            {heroBackendLabel && (
              <Badge tone="neutral">{heroBackendLabel}</Badge>
            )}
          </div>
        </div>
      </section>

      <div className="za5-sheet zc-sheet">
        <div className="zc-tabs" data-testid="connect-tabs">
          <Segmented<ConnectTabId> aria-label="Раздел подключения" options={CONNECT_TABS} value={activeTab} onChange={setActiveTab} />
        </div>

        <QuarantineBanner status={c.quarantine.quarantineStatus} />
        {Boolean(c.snapshot?.dangling?.length) && (
          <Banner tone="danger" title={copy.routes.danglingTitle} action={<Button variant="secondary" size="sm" onClick={c.handleResetAllDangling} {...dropExplain}>{copy.routes.resetToDirect}</Button>}>
            {copy.routes.danglingText}
          </Banner>
        )}
        {Boolean(c.snapshot?.profile_route_error) && (
          <Banner tone="danger" title={copy.routes.profileErrorTitle} action={<Button variant="secondary" size="sm" onClick={c.handleResetActiveProfileRoute} {...dropExplain}>{copy.routes.resetToDirect}</Button>}>
            {c.snapshot?.profile_route_error || copy.routes.profileErrorText}
          </Banner>
        )}
        {c.proActivation?.is_pro_allowed && (
          <Banner tone="ok" icon="check" title="Zastava Pro активирован">
            Тариф: {c.proActivation.plan} · действует до {new Date(c.proActivation.expires_at * 1000).toLocaleDateString("ru-RU")}.
          </Banner>
        )}

        {activeTab === "servers" && (
          <>
            <div data-tour="connect-key">
              <CoreTunnelHero
                c={tunnelCtrl} routes={c.routes} upstream={c.upstream} hideIpMode={hideIpMode}
                getExplainProps={shellExplain?.getExplainProps}
                onTogglePrimaryRoute={(routeId, enabled) => c.handleToggleRoute(routeId, enabled)}
                onToggleLegacyUpstream={() => c.handleLegacyToggle()}
                isUsingExternalVpn={isUsingExternalVpn} thirdPartyVpnConflict={vpnConflict} onToast={onToast}
              />
            </div>

            <div className="zc-g2" data-testid="connect-inline-controls">
              <section className="zc-inline-card">
                <h2 className="zc-inline-card__title">Если сервер упал</h2>
                <Segmented<FailoverPolicy>
                  aria-label="Если сервер упал"
                  options={FAILOVER_OPTIONS.map((o) => ({ ...o, disabled: tunnelCtrl.busyFailover }))}
                  value={activeStatus.failover_policy}
                  onChange={(policy) => void tunnelCtrl.handleFailoverChange(policy)}
                  getExplainProps={shellExplain?.getExplainProps}
                />
                <p className="zc-inline-card__note">
                  {activeStatus.failover_policy === "manual" ? "IP и страна не меняются. ИИ подождут, пока сервер вернётся." : tunnelCopy.failover.descriptions.auto_fallback}
                </p>
              </section>
              <section className="zc-inline-card">
                <h2 className="zc-inline-card__title">Способ подключения</h2>
                <Segmented<CoreTunnelTransportMode>
                  aria-label="Способ подключения"
                  options={TRANSPORT_OPTIONS}
                  value={activeStatus.transport_mode}
                  onChange={(mode) => void tunnelCtrl.handleTransportChange(mode)}
                  getExplainProps={shellExplain?.getExplainProps}
                />
                <p className="zc-inline-card__note">Менять не нужно, если всё работает.</p>
                <div className="zc-inline-card__links">
                  <Button
                    size="sm"
                    variant="quiet"
                    disabled={tunnelCtrl.resetting}
                    onClick={() => void tunnelCtrl.handleResetConnections()}
                    {...(shellExplain ? shellExplain.getExplainProps("tunnelReset") : { "data-explain": "tunnelReset" as const })}
                  >
                    {tunnelCtrl.resetting ? "Сбрасываем…" : "Сбросить соединения ИИ"}
                  </Button>
                  <Button size="sm" variant="quiet" aria-expanded={supportOpen} onClick={() => setSupportOpen((v) => !v)}>Детали для поддержки</Button>
                </div>
              </section>
            </div>

            <Collapse open={supportOpen}>
              <pre className="zc-support-pre" data-testid="connect-support-details">
                {supportRows.map((r) => `${r.label}: ${r.value}`).join("\n")}
              </pre>
            </Collapse>

            <ConnectV4KeyCard
              inputKey={c.inputKey} addScope={c.addScope} error={c.error} connecting={c.connecting}
              onInputKeyChange={c.setInputKey} onAddScopeChange={c.setAddScope} onAddKey={() => void c.handleAddKey()}
              onSwitchToUserVpn={() => void handleSwitchToUserVpn()} switchingToUserVpn={c.switchingToUserVpn}
              proActivation={c.proActivation} focusKeySeq={focusKeySeq}
            />

            <UnifiedServerLibrary
              c={tunnelCtrl} routes={c.routes} upstream={c.upstream} hideIpMode={hideIpMode}
              isUsingExternalVpn={isUsingExternalVpn} switchingToUserVpn={c.switchingToUserVpn}
              testingId={c.testingId} refreshingId={c.refreshingId} togglingId={c.togglingId} deletingId={c.deletingId}
              hasTargetSupport resetKey={activeTab} onOpenShop={() => setActiveTab("shop")}
              onSwitchToUserVpn={handleSwitchToUserVpn}
              onSelectLegacyRoute={(route) => void handleSelectLegacyRoute(route)}
              onTestRoute={(routeId) => void c.handleTestRoute(routeId)}
              onRefreshSubscription={(routeId) => void c.handleRefreshSubscription(routeId)}
              onRemoveRoute={(routeId) => void c.handleRemoveRoute(routeId)}
              onLegacyToggle={() => void c.handleLegacyToggle()} onLegacyDisconnect={() => void c.handleLegacyDisconnect()}
            />

            {showProviderRoutes && (
              <ProviderRoutesSection
                snapshot={c.snapshot} routes={c.routes} currentCountry={currentCountry} hideIpMode={hideIpMode}
                tunnelStatus={activeStatus} onBindProvider={c.handleBindProvider}
                onBindProviderTunnelNode={(provider, node) => void c.handleBindProviderTunnelNode(provider, node, setTunnelStatus)}
              />
            )}

            {showIosCard && iosSignal && (
              <section className="zc-iphone-card" data-testid="connect-iphone-card">
                {!clientSignals?.ios_launch_notice_dismissed && (
                  <div className="zc-iphone-notice" role="status" data-testid="connect-iphone-notice">
                    <span>{iosSignal.badge_ru || "Вышло приложение Заставы для iPhone — перенесите сервер по QR-коду."}</span>
                    <Button size="sm" variant="quiet" iconOnly icon="x" aria-label="Скрыть анонс iPhone" onClick={() => void handleDismissIosNotice()} />
                  </div>
                )}
                <div className="zc-iphone-card__row">
                  <span className="zs-row__icon zs-row__icon--ok"><Smartphone size={18} strokeWidth={1.75} aria-hidden="true" /></span>
                  <div className="zs-row__body">
                    <p className="zs-row__title">Подключить iPhone</p>
                    <p className="zs-row__sub">Перенесите сервер и настройки в приложение Заставы для iOS по QR-коду.</p>
                  </div>
                  <Button size="sm" variant="primary" onClick={() => setPairModalOpen(true)} data-testid="connect-iphone-open-btn">Подключить</Button>
                </div>
              </section>
            )}
          </>
        )}

        {activeTab === "rules" && <RoutingRulesSection isTunnelActive={isTunnelActive} defaultOpen />}
        {activeTab === "shop" && (
          <div data-tour="connect-showcase" className="za-stack">
            <ConnectV4Showcase routes={c.routes} snapshot={c.snapshot} hasRoutes={hasRoutes} isLegacyConfigured={isLegacyConfigured} onOpenGuide={onOpenGuide} />
          </div>
        )}
      </div>

      {showIosCard && iosSignal && (
        <PairIphoneModal open={pairModalOpen} onClose={() => setPairModalOpen(false)} appStoreUrl={iosSignal.app_store_url} minIosVersion={iosSignal.min_ios_version} onToast={onToast} />
      )}
      <RouteDisableModals
        pendingDisable={c.pendingDisable} confirmProfileReset={c.confirmProfileReset} busyAction={c.disablingAction}
        onCancelDisable={() => c.setPendingDisable(null)} onChooseDirect={() => void c.handleChooseDirect()}
        onChooseStopAndBlock={() => void c.handleChooseStopAndBlock()}
        onCancelProfileReset={() => c.setConfirmProfileReset(null)} onConfirmProfileReset={() => void c.handleConfirmProfileReset()}
      />
      <QuarantineOverrideModal
        open={c.quarantine.overrideModalOpen} remainingHours={c.quarantine.quarantineStatus?.remainingHours ?? 72}
        busy={c.quarantine.overriding} onCancel={c.quarantine.cancelOverride}
        onConfirm={() => void c.quarantine.confirmOverrideAndRun()}
      />
    </div>
  );
}
