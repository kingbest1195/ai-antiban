import { connect as connectCopy } from "../../shared/copy/ru";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { resolveRouteCountry, resolveRouteExitIp } from "../../shared/lib/routeDisplay";
import { formatRemainingTimeRu, isAiProxyRoute, isGiftRoute, isVpnRoute } from "../../shared/lib/zastavaKey";
import type { RouteView, UpstreamProxyConfig } from "../../types";
import type { TunnelNodeSummaryDto } from "../../types/tunnel";
import { Badge, Button, Flag, Icon, cx } from "../../ui";
import { openZastavaBot } from "../../utils/opener";
import { classifyRouteExpiry, formatQuotaGb, getRouteTierLabel, isTrialRoute } from "./routeExpiry";
import { ArmedDeleteButton, LatencyPill, runArmedDelete } from "./SubscriptionGroupCard";
import { useArmedDelete, type ArmedDeleteController } from "./useArmedDelete";

export interface StandaloneServerItemProps {
  node: TunnelNodeSummaryDto;
  isSelected: boolean;
  isTunnelRunning: boolean;
  busyNode: boolean;
  busyPing: boolean;
  busyDeleteKey: string | null;
  armedDelete?: ArmedDeleteController;
  onSelect: () => void;
  onPing: () => void;
  onDelete: () => void;
}

/** Строка отдельного сервера (VLESS/Trojan/Hysteria2) с SVG-флагом и 2-клик удалением. */
export function StandaloneServerRow({
  node,
  isSelected,
  isTunnelRunning,
  busyNode,
  busyPing,
  busyDeleteKey,
  armedDelete,
  onSelect,
  onPing,
  onDelete,
}: StandaloneServerItemProps) {
  const localArmed = useArmedDelete();
  const armCtrl = armedDelete ?? localArmed;
  const armId = `standalone:${node.profile_id}`;
  const deleting = busyDeleteKey === `profile:${node.profile_id}` || busyDeleteKey === `node:${node.profile_id}:${node.name}`;
  const title = node.display_name || node.name;

  return (
    <div className={cx("zl-row", isSelected && "zl-row--active", isSelected && isTunnelRunning && "zl-row--running")}>
      <button
        type="button"
        role="option"
        aria-selected={isSelected}
        disabled={busyNode || deleting}
        className="zl-row__select"
        onClick={onSelect}
        data-testid="tunnel-server-row"
        data-server-name={node.name}
      >
        <span className="zl-row__main">
          <Flag code={node.country_code} size="sm" />
          <span className="zl-row__name">{title}</span>
        </span>
        <span className="zl-row__meta">
          {node.protocol && <Badge tone="neutral" mono>{node.protocol}</Badge>}
          <LatencyPill delayMs={node.latency_ms} />
          <span className="zl-row__check" aria-hidden="true">{isSelected && <Icon name="check" size={14} />}</span>
        </span>
      </button>
      <div className="zl-row__actions">
        <Button size="sm" variant="secondary" icon="pulse" disabled={busyPing || deleting} onClick={onPing}>
          Проверить
        </Button>
        <ArmedDeleteButton
          armed={armCtrl.isArmed(armId)}
          disabled={Boolean(busyDeleteKey)}
          ariaLabel={`Удалить ${title}`}
          title="Удалить"
          testId={`standalone-delete-${node.profile_id}`}
          onClick={() => runArmedDelete(armCtrl, armId, onDelete)}
        />
      </div>
    </div>
  );
}

export interface LegacyRouteRowProps {
  route: RouteView;
  isSelected: boolean;
  hideIpMode: boolean;
  testing: boolean;
  refreshing: boolean;
  toggling: boolean;
  deleting: boolean;
  armedDelete?: ArmedDeleteController;
  onSelect: () => void;
  onTest: () => void;
  onRefreshSub?: () => void;
  onDelete: () => void;
}

/** Строка legacy-маршрута/прокси: SVG-флаг, «Обновить» только при has_sub_url, 2-клик «Удалить?». */
export function LegacyRouteRow({
  route,
  isSelected,
  hideIpMode,
  testing,
  refreshing,
  toggling,
  deleting,
  armedDelete,
  onSelect,
  onTest,
  onRefreshSub,
  onDelete,
}: LegacyRouteRowProps) {
  const localArmed = useArmedDelete();
  const armCtrl = armedDelete ?? localArmed;
  const armId = `legacy:${route.id}`;
  const cc = resolveRouteCountry(route);
  const typeLabel = isVpnRoute(route.id)
    ? connectCopy.key.routeTypes.vpn
    : isAiProxyRoute(route.id, route.tier)
      ? connectCopy.key.routeTypes.aiProxy
      : connectCopy.key.routeTypes.thirdPartyProxy;
  const exitIp = resolveRouteExitIp(route);
  const latency = typeof route.health?.latency_ms === "number" ? Math.round(route.health.latency_ms) : null;
  const isExpired = !route.grace_extended && (route.status === "expired" || classifyRouteExpiry(route) === "expired");
  const tierLabel = getRouteTierLabel(route.tier);
  const quotaLabel = formatQuotaGb(route.quota_gb);
  const titleText = route.label || connectCopy.key.defaultLabel;

  return (
    <div className={cx("zl-row zl-row--legacy", isSelected && "zl-row--active", isSelected && route.enabled && "zl-row--running")}>
      <button
        type="button"
        role="option"
        aria-selected={isSelected}
        disabled={toggling || deleting}
        className="zl-row__select zl-row__select--stack"
        onClick={onSelect}
        data-explain="key"
        data-testid={`legacy-route-row-${route.id}`}
      >
        <span className="zl-row__main">
          {cc ? <Flag code={cc} size="sm" /> : <Icon name="key" size={14} className="zl-row__globe" />}
          <span className="zl-row__name">{titleText}</span>
          <span className="zl-row__check" aria-hidden="true">{isSelected && <Icon name="check" size={14} />}</span>
        </span>
        <span className="zl-row__meta zl-row__meta--wrap">
          <Badge tone={isVpnRoute(route.id) ? "info" : "neutral"}>{typeLabel}</Badge>
          {tierLabel && <Badge tone="neutral">{tierLabel}</Badge>}
          {quotaLabel && <Badge tone="neutral">{quotaLabel}</Badge>}
          {isExpired ? (
            <Badge tone="danger">{connectCopy.key.expired}</Badge>
          ) : latency !== null ? (
            <LatencyPill delayMs={latency} />
          ) : cc ? (
            <Badge tone="neutral">{formatCountryWithCode(cc) || cc}</Badge>
          ) : exitIp ? (
            <Badge tone="neutral" mono>{formatIp(exitIp, hideIpMode)}</Badge>
          ) : null}
          {isTrialRoute(route) && !isExpired && route.expires_at && (
            <Badge tone="neutral">{formatRemainingTimeRu(route.expires_at)}</Badge>
          )}
        </span>
      </button>

      <div className="zl-row__actions">
        <Button size="sm" variant="secondary" icon="pulse" disabled={testing || refreshing} onClick={onTest}>
          {testing ? "Проверяем…" : "Проверить"}
        </Button>
        {route.has_sub_url && onRefreshSub && (
          <Button size="sm" variant="quiet" disabled={refreshing || testing} onClick={onRefreshSub}>
            {refreshing ? "…" : "Обновить"}
          </Button>
        )}
        {isGiftRoute(route.id) && (
          <Button size="sm" variant="quiet" onClick={() => openZastavaBot(route.id, { tier: route.tier })}>
            Продлить
          </Button>
        )}
        <ArmedDeleteButton
          armed={armCtrl.isArmed(armId)}
          disabled={deleting}
          ariaLabel={`Удалить ${titleText}`}
          title="Удалить"
          testId={`legacy-delete-${route.id}`}
          onClick={() => runArmedDelete(armCtrl, armId, onDelete)}
        />
      </div>
    </div>
  );
}

export interface LegacyUpstreamRowProps {
  upstream: UpstreamProxyConfig;
  isSelected: boolean;
  armedDelete?: ArmedDeleteController;
  onSelect: () => void;
  onDelete: () => void;
}

/** Строка одиночного стороннего прокси из старого конфига с 2-клик удалением. */
export function LegacyUpstreamRow({ upstream, isSelected, armedDelete, onSelect, onDelete }: LegacyUpstreamRowProps) {
  const localArmed = useArmedDelete();
  const armCtrl = armedDelete ?? localArmed;
  const armId = "upstream:default";

  return (
    <div className={cx("zl-row", isSelected && "zl-row--active", isSelected && upstream.enabled && "zl-row--running")}>
      <button type="button" role="option" aria-selected={isSelected} className="zl-row__select" onClick={onSelect}>
        <span className="zl-row__main">
          <Icon name="key" size={14} className="zl-row__globe" />
          <span className="zl-row__name">{upstream.host || "Сторонний прокси"}</span>
        </span>
        <span className="zl-row__meta">
          <Badge tone="neutral">{upstream.protocol.toUpperCase()}</Badge>
          <span className="zl-row__check" aria-hidden="true">{isSelected && <Icon name="check" size={14} />}</span>
        </span>
      </button>
      <div className="zl-row__actions">
        <ArmedDeleteButton
          armed={armCtrl.isArmed(armId)}
          ariaLabel="Удалить прокси"
          title="Удалить"
          testId="upstream-delete"
          onClick={() => runArmedDelete(armCtrl, armId, onDelete)}
        />
      </div>
    </div>
  );
}
