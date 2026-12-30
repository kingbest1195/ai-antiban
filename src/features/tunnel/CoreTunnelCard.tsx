import type { RefObject } from "react";
import type { ShowToast } from "../../shared/hooks";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { tunnel as copy } from "../../shared/copy/ru";
import { countryFlag, formatCountryWithCode } from "../../shared/lib/country";
import { resolveRouteCountry } from "../../shared/lib/routeDisplay";
import { isAiProxyRoute, isVpnRoute } from "../../shared/lib/zastavaKey";
import type { RouteView, UpstreamProxyConfig } from "../../types";
import type {
  ImportedTunnelProfileDto,
  TunnelNodeSummaryDto,
  TunnelStatusDto,
} from "../../types/tunnel";
import { Badge, Button, Card, Collapse, Flag, Icon, cx } from "../../ui";
import { StrictPinConflictModal } from "../connect/StrictPinConflictModal";
import type { ExplainTargetProps } from "../mascot";
import { TunnelChannelPill } from "./TunnelChannelPill";
import { TunnelModeSelector, type TunnelOsPlatform } from "./TunnelModeSelector";
import { TunnelQuarantineSurface } from "./TunnelQuarantineSurface";
import { TunnelRouteControls } from "./TunnelRouteControls";
import { TunnelStatusBanners } from "./TunnelStatusBanners";
import { TunnelTransportBox } from "./TunnelTransportBox";
import {
  collectSupportDetails,
  detectTunnelPlatform,
  humanizeTunnelError,
  isQuarantineOrIntegrityIssue,
  isSingleSurfaceError,
  isTunnelSystemDegraded,
} from "./tunnelHelpers";
import { type CoreTunnelController, useCoreTunnelCard } from "./useCoreTunnelCard";
import "./coreTunnel.css";

const LEADING_FLAG_RE = /^[\u{1F1E6}-\u{1F1FF}]{2}/u;
export const DEGRADED_BANNER_COVERED_ERROR_RE =
  /approval_required|ApprovalRequired|System Extension approval required|needsApproval|THIRD_PARTY_VPN_BLOCKING:|Packet tunnel failed to reach connected state|проверку подписи|code signature|signature invalid|(?:^|\D)-413\b|\bprovisioning\b|zastava-ne-host|SIGKILL|exit signal:\s*9\b|timed out|\bETIMEDOUT\b|NEVPNError|OSSystemExtensionError|extension category returned error|sysext_activation_failed|NetworkExtensionErrorDomain|NEMachServiceName|extension.*failed to validate|UAC elevation declined|отклонил запрос UAC|ElevationDeclined|elevated (?:tunnel )?helper|system[-_\s]?tunnel|системн[а-яё]*\s+(?:туннел|расширен)|локальн[а-яё]*\s+шлюз/i;

export interface CoreTunnelCardProps {
  controller?: CoreTunnelController;
  initialStatus?: TunnelStatusDto;
  initialImported?: ImportedTunnelProfileDto | null;
  routes?: RouteView[];
  upstream?: UpstreamProxyConfig | null;
  hideIpMode?: boolean;
  onStatusChange?: (status: TunnelStatusDto) => void;
  onStateSync?: () => Promise<unknown> | void;
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
  onSubmitRouteOrPro?: (raw: string, target: string) => Promise<{ ok: boolean; error?: string }>;
  onSwitchToUserVpn?: () => void | Promise<void>;
  onTogglePrimaryRoute?: (routeId: string, enabled: boolean) => Promise<void> | void;
  onToggleLegacyUpstream?: () => Promise<void> | void;
  isUsingExternalVpn?: boolean;
  thirdPartyVpnConflict?: string | null;
  osPlatform?: TunnelOsPlatform;
  smartInputRef?: RefObject<HTMLInputElement | null>;
}

interface HeroDisplayMeta {
  title: string;
  flag: string;
  countryCode: string | null;
  protocolPill: string | null;
  countryPill: string | null;
  latencyMs: number | null;
  isConnected: boolean;
  isStarting: boolean;
  statusLabel: string;
  dotTone: "ok" | "warn" | "neutral";
  hasActionTarget: boolean;
}

function findSelectedSummaryNode(status: TunnelStatusDto): TunnelNodeSummaryDto | null {
  const active = status.active_node?.trim();
  const all = status.profiles?.flatMap((p) => p.nodes) ?? [];
  if (all.length === 0) return null;
  if (active) {
    const hit = all.find((n) => n.name === active || n.display_name === active);
    if (hit) return hit;
  }
  return all[0] ?? null;
}

function resolveHeroDisplayMeta(
  status: TunnelStatusDto,
  hasProfile: boolean,
  routes: RouteView[],
  upstream: UpstreamProxyConfig | null,
  isUsingExternalVpn: boolean,
): HeroDisplayMeta {
    const isTunnelRunning = status.state === "running";
    const isTunnelStarting = status.state === "starting";
    const systemDegraded = isTunnelSystemDegraded(status);

    if (hasProfile) {
      const summary = findSelectedSummaryNode(status);
      const rich =
        status.nodes?.find((n) => n.name === status.active_node) ??
        status.nodes?.[0] ??
        null;
      const rawName =
        summary?.display_name ||
        rich?.name ||
        status.active_node ||
        status.profile_name ||
        copy.title;
      const countryCode = summary?.country_code ?? rich?.country_code ?? null;
      const flag = countryFlag(countryCode);
      const protocolPill = (summary?.protocol || rich?.protocol || "").trim() || null;
      const latencyMs = summary?.latency_ms ?? rich?.delay_ms ?? null;
      const countryPill = countryCode ? formatCountryWithCode(countryCode) : null;
      return {
        title: rawName,
        flag: flag && !LEADING_FLAG_RE.test(rawName.trim()) ? flag : "",
        countryCode: flag && !LEADING_FLAG_RE.test(rawName.trim()) ? countryCode : null,
        protocolPill,
        countryPill,
        latencyMs: typeof latencyMs === "number" ? Math.round(latencyMs) : null,
        isConnected: isTunnelRunning,
        isStarting: isTunnelStarting,
        statusLabel: systemDegraded
          ? "Только ИИ · системный туннель не активен"
          : isTunnelRunning
            ? "Подключено"
            : isTunnelStarting
              ? "Подключаем…"
              : "Готово",
        dotTone: systemDegraded
          ? "warn"
          : isTunnelRunning
            ? "ok"
            : isTunnelStarting
              ? "warn"
              : "neutral",
        hasActionTarget: true,
      };
    }

  const primaryRoute =
    routes.find((r) => r.is_default && r.enabled) ??
    routes.find((r) => r.is_default) ??
    routes.find((r) => r.enabled) ??
    routes[0] ??
    null;

  if (primaryRoute) {
    const cc = resolveRouteCountry(primaryRoute);
    const typeLabel = isVpnRoute(primaryRoute.id)
      ? "VPN Заставы"
      : isAiProxyRoute(primaryRoute.id, primaryRoute.tier)
        ? "Прокси для ИИ"
        : "Сторонний прокси";
    const latencyMs =
      typeof primaryRoute.health?.latency_ms === "number"
        ? Math.round(primaryRoute.health.latency_ms)
        : null;
    const title = primaryRoute.label?.trim() || typeLabel;
    const flag = countryFlag(cc);
    return {
      title,
      flag: flag && !LEADING_FLAG_RE.test(title) ? flag : "",
      countryCode: flag && !LEADING_FLAG_RE.test(title) ? cc : null,
      protocolPill: typeLabel,
      countryPill: cc ? formatCountryWithCode(cc) : null,
      latencyMs,
      isConnected: primaryRoute.enabled,
      isStarting: false,
      statusLabel: primaryRoute.enabled ? "Подключено" : "Готово",
      dotTone: primaryRoute.enabled ? "ok" : "neutral",
      hasActionTarget: true,
    };
  }

  if (upstream) {
    return {
      title: upstream.host || "Сторонний прокси",
      flag: "",
      countryCode: null,
      protocolPill: "Прокси",
      countryPill: null,
      latencyMs: null,
      isConnected: upstream.enabled,
      isStarting: false,
      statusLabel: upstream.enabled ? "Подключено" : "Готово",
      dotTone: upstream.enabled ? "ok" : "neutral",
      hasActionTarget: true,
    };
  }

  return {
    title: isUsingExternalVpn ? "Работает ваш VPN" : copy.title,
    flag: "",
    countryCode: null,
    protocolPill: null,
    countryPill: null,
    latencyMs: null,
    isConnected: false,
    isStarting: false,
    statusLabel: isUsingExternalVpn ? "Работает ваш VPN" : "Готово",
    dotTone: isUsingExternalVpn ? "ok" : "neutral",
    hasActionTarget: false,
  };
}

/** Верхняя Hero-карточка управления подключением (v2box / Happ стиль). */
export function CoreTunnelHero({
  c,
  routes = [],
  upstream = null,
  hideIpMode = false,
  getExplainProps,
  onTogglePrimaryRoute,
  onToggleLegacyUpstream,
  isUsingExternalVpn = false,
  thirdPartyVpnConflict = null,
  osPlatform = detectTunnelPlatform(),
  onToast,
}: {
  c: CoreTunnelController;
  routes?: RouteView[];
  upstream?: UpstreamProxyConfig | null;
  hideIpMode?: boolean;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
  onTogglePrimaryRoute?: (routeId: string, enabled: boolean) => Promise<void> | void;
  onToggleLegacyUpstream?: () => Promise<void> | void;
  isUsingExternalVpn?: boolean;
  thirdPartyVpnConflict?: string | null;
  osPlatform?: TunnelOsPlatform;
  onToast?: ShowToast;
}) {
  const { status, imported } = c;
  const supportRows = collectSupportDetails(status, imported);
  const supportDisclosure = (
    <div>
      <button
        type="button"
        className="za-disclosure"
        aria-expanded={c.supportOpen}
        aria-controls={c.supportPanelId}
        onClick={() => c.setSupportOpen((prev) => !prev)}
      >
        <Icon name="chev" size={14} />
        <span>{copy.support.toggle}</span>
      </button>
      <Collapse open={c.supportOpen} id={c.supportPanelId}>
        {c.supportOpen && (
          <div className="zt-support">
            <dl className="zt-support__kv">
              {supportRows.map((row) => (
                <div key={row.label} style={{ display: "contents" }}>
                  <dt>{row.label}</dt>
                  <dd>{row.value}</dd>
                </div>
              ))}
            </dl>
          </div>
        )}
      </Collapse>
    </div>
  );

  if (isSingleSurfaceError(status)) {
    return (
      <TunnelQuarantineSurface
        isQuarantine={isQuarantineOrIntegrityIssue(status)}
        failClosedActive={status.fail_closed_active}
        lastError={status.last_error}
        busy={c.busyTransport}
        onFallbackCompat={() => void c.handleTransportChange("pac_compat")}
        supportDisclosure={supportDisclosure}
      />
    );
  }

  const availableNodes =
    status.available_nodes && status.available_nodes.length > 0
      ? status.available_nodes
      : (status.nodes?.map((n) => n.name) ?? []);
  const activeProfileName = (status.profile_name?.trim() || imported?.name?.trim()) || null;
  const displayProfileName = activeProfileName ?? (c.hasProfile ? "Подключённый профиль" : null);
  const rawVisibleError = c.actionError ?? status.last_error;
  const systemDegraded = isTunnelSystemDegraded(status);
  const suppressDegradedError =
    systemDegraded &&
    rawVisibleError != null &&
    DEGRADED_BANNER_COVERED_ERROR_RE.test(rawVisibleError);
  const visibleError =
    rawVisibleError && !suppressDegradedError
      ? humanizeTunnelError(rawVisibleError, osPlatform)
      : null;

  const hero = resolveHeroDisplayMeta(status, c.hasProfile, routes, upstream, isUsingExternalVpn);
  const primaryLegacyRoute =
    !c.hasProfile
      ? routes.find((r) => r.is_default && r.enabled) ??
        routes.find((r) => r.is_default) ??
        routes.find((r) => r.enabled) ??
        routes[0] ??
        null
      : null;

  const onHeroToggleClick = () => {
    if (c.hasProfile) {
      void c.handleToggleLifecycle();
      return;
    }
    if (primaryLegacyRoute && onTogglePrimaryRoute) {
      void c.handleToggleLifecycle(() =>
        onTogglePrimaryRoute(primaryLegacyRoute.id, !primaryLegacyRoute.enabled),
      );
      return;
    }
    if (upstream && onToggleLegacyUpstream) {
      void c.handleToggleLifecycle(() => onToggleLegacyUpstream());
      return;
    }
    void c.handleToggleLifecycle();
  };

  const toggleExplainAttrs = getExplainProps
    ? getExplainProps("tunnelToggle")
    : { "data-explain": "tunnelToggle" as const };
  const toggleLabel = hero.isStarting
    ? copy.controls.starting
    : c.busyLifecycle
      ? hero.isConnected ? copy.controls.stopping : copy.controls.starting
      : hero.isConnected ? copy.controls.stop : copy.controls.start;

  const dotCls =
    hero.dotTone === "ok"
      ? "za-dot za-dot--ok za-dot--live"
      : hero.dotTone === "warn"
        ? "za-dot za-dot--warn"
        : "za-dot za-dot--neutral";

  return (
    <>
      <Card>
        <div className="zt-card" data-testid="core-tunnel-card">
          <div className="zt-hero-head">
            <div className="zt-hero-head__left">
              <span className={cx("zt-hero-icon", hero.isConnected && "zt-hero-icon--active")}>
                {hero.flag && hero.countryCode ? (
                  <Flag code={hero.countryCode} size="sm" />
                ) : (
                  <Icon name="shield" size={18} />
                )}
              </span>

              <div className="zt-hero-head__info">
                <div className="zt-hero-head__title-row">
                  <p className="zt-hero-head__title" data-testid="core-tunnel-hero-server">
                    {hero.title}
                  </p>
                  {hero.protocolPill && (
                    <Badge tone="neutral" mono>{hero.protocolPill}</Badge>
                  )}
                  {hero.latencyMs !== null ? (
                    <Badge tone={hero.latencyMs >= 200 ? "warn" : "ok"} mono>
                      {copy.servers.pingMs(hero.latencyMs)}
                    </Badge>
                  ) : (
                    hero.countryPill && <Badge tone="neutral">{hero.countryPill}</Badge>
                  )}
                </div>

                <div className="zt-hero-head__status-row">
                  <span className="zt-status-chip" data-testid="core-tunnel-hero-status">
                    <span className={dotCls} aria-hidden="true" />
                    <span>{hero.statusLabel}</span>
                  </span>
                  {status.state === "running" && (
                    <TunnelChannelPill
                      status={status}
                      hasProfile={c.hasProfile}
                      testId="core-tunnel-channel-badge"
                    />
                  )}
                  {imported?.has_outline_prefix && (
                    <Badge tone="info" icon="shield">{copy.import.outlinePrefixNote}</Badge>
                  )}
                </div>
              </div>
            </div>

            <div className="zt-hero-head__actions">
              <Button
                variant={hero.isConnected || hero.isStarting ? "danger" : "primary"}
                icon="power"
                className="zt-hero-toggle"
                disabled={c.busyLifecycle || hero.isStarting}
                onClick={onHeroToggleClick}
                data-testid="core-tunnel-toggle-btn"
                {...toggleExplainAttrs}
              >
                {toggleLabel}
              </Button>
            </div>
          </div>

          {visibleError && (
            <p className="zt-error" role="alert" data-testid="core-tunnel-last-error">
              {visibleError}
            </p>
          )}

          <TunnelStatusBanners
            status={status}
            osPlatform={osPlatform}
            thirdPartyVpnConflict={thirdPartyVpnConflict}
            retrying={c.busyLifecycle}
            onRetryTunnel={() => void c.handleRetryTunnel()}
            onToast={onToast}
            getExplainProps={getExplainProps}
          />

          <TunnelModeSelector
            value={status.tunnel_mode}
            disabled={c.busyMode}
            isRunning={status.state === "running"}
            tunAvailable={status.tun_available}
            proxyOnlyGated={!c.hasProfile && routes.length > 0}
            systemDegraded={systemDegraded}
            osPlatform={osPlatform}
            signingGateReason={status.signing_gate_reason}
            onSelect={(modeKey) => {
              if (!c.hasProfile && routes.length > 0 && modeKey === "full_vpn_except_ru") return;
              void c.handleModeSelect(modeKey);
            }}
            getExplainProps={getExplainProps}
          />

          <TunnelTransportBox
            transportMode={status.transport_mode}
            tunAvailable={status.tun_available}
            tunElevated={status.tun_elevated}
            signingGateReason={status.signing_gate_reason}
            osPlatform={osPlatform}
            resetting={c.resetting}
            onChangeTransport={(nextTransport) => void c.handleTransportChange(nextTransport)}
            onResetConnections={() => void c.handleResetConnections()}
            supportDisclosure={supportDisclosure}
            getExplainProps={getExplainProps}
          >
            <TunnelRouteControls
              hasProfile={c.hasProfile}
              profileName={displayProfileName}
              failoverPolicy={status.failover_policy}
              availableNodes={availableNodes}
              activeNode={status.active_node}
              isRunning={status.state === "running"}
              busyFailover={c.busyFailover}
              busyNode={c.busyNode}
              onChangeFailover={(policy) => void c.handleFailoverChange(policy)}
              onSelectNode={(node) => void c.handleSelectNode(node)}
              getExplainProps={getExplainProps}
            />
          </TunnelTransportBox>
        </div>
      </Card>

      <StrictPinConflictModal
        conflict={c.pinConflict}
        hideIpMode={hideIpMode}
        busy={c.busyRepin}
        onCancel={c.cancelStrictRepin}
        onConfirm={() => void c.confirmStrictRepin()}
      />
    </>
  );
}

/** Самостоятельная обёртка для случаев, когда контроллер не передан извне. */
export function CoreTunnelCard(props: CoreTunnelCardProps) {
  const internal = useCoreTunnelCard(props);
  return (
    <CoreTunnelHero
      c={props.controller ?? internal}
      routes={props.routes}
      upstream={props.upstream}
      hideIpMode={props.hideIpMode}
      getExplainProps={props.getExplainProps}
      onTogglePrimaryRoute={props.onTogglePrimaryRoute}
      onToggleLegacyUpstream={props.onToggleLegacyUpstream}
      isUsingExternalVpn={props.isUsingExternalVpn}
      thirdPartyVpnConflict={props.thirdPartyVpnConflict}
      osPlatform={props.osPlatform ?? detectTunnelPlatform()}
      onToast={props.onToast}
    />
  );
}
