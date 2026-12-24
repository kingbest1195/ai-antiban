import { tunnel as copy, connect as connectCopy } from "../../shared/copy/ru";
import { countryFlag, formatCountryWithCode } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { resolveRouteCountry, resolveRouteExitIp } from "../../shared/lib/routeDisplay";
import { formatRemainingTimeRu, isAiProxyRoute, isGiftRoute, isVpnRoute } from "../../shared/lib/zastavaKey";
import type { RouteView, UpstreamProxyConfig } from "../../types";
import type { TunnelNodeSummaryDto, TunnelProfileSummaryDto } from "../../types/tunnel";
import { Badge, Button, Collapse, Icon, Spinner, cx } from "../../ui";
import { openZastavaBot } from "../../utils/opener";
import { formatServerCountRu } from "../tunnel/tunnelHelpers";
import { classifyRouteExpiry, formatQuotaGb, getRouteTierLabel, isTrialRoute } from "./routeExpiry";

const LEADING_FLAG_RE = /^[\u{1F1E6}-\u{1F1FF}]{2}/u;

function formatUpdatedLabel(updatedAt: number): string | null {
  if (!updatedAt || updatedAt <= 0) return null;
  const dt = new Date(updatedAt * 1000);
  const now = new Date();
  const sameDay = dt.toDateString() === now.toDateString();
  if (sameDay) {
    return `Обновлено ${dt.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })}`;
  }
  return `Обновлено ${dt.toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit" })}`;
}

function LatencyPill({ delayMs }: { delayMs?: number | null }) {
  if (typeof delayMs !== "number") {
    return <Badge tone="neutral" mono data-testid="tunnel-server-ping">—</Badge>;
  }
  return (
    <Badge tone={delayMs >= 200 ? "warn" : "ok"} mono data-testid="tunnel-server-ping">
      {copy.servers.pingMs(delayMs)}
    </Badge>
  );
}

export interface SubscriptionGroupCardProps {
  profile: TunnelProfileSummaryDto;
  open: boolean;
  activeNode: string | null | undefined;
  isTunnelRunning: boolean;
  busyNode: boolean;
  busyPing: boolean;
  busyRefresh: boolean;
  busyDeleteKey: string | null;
  onToggleOpen: () => void;
  onSelectNode: (profileId: string, nodeName: string) => void;
  onRefresh: () => void;
  onPing: () => void;
  onDeleteProfile: () => void;
  onDeleteNode: (nodeName: string) => void;
}

/** Сворачиваемая карточка-аккордеон одной подписки с серверами. */
export function SubscriptionGroupCard({
  profile,
  open,
  activeNode,
  isTunnelRunning,
  busyNode,
  busyPing,
  busyRefresh,
  busyDeleteKey,
  onToggleOpen,
  onSelectNode,
  onRefresh,
  onPing,
  onDeleteProfile,
  onDeleteNode,
}: SubscriptionGroupCardProps) {
  const updatedLabel = formatUpdatedLabel(profile.updated_at);
  const deletingProfile = busyDeleteKey === `profile:${profile.id}`;

  return (
    <div className="zl-group" data-testid={`subscription-group-${profile.id}`}>
      <div className="zl-group__head">
        <button
          type="button"
          className="zl-group__toggle"
          aria-expanded={open}
          title={updatedLabel ?? undefined}
          onClick={onToggleOpen}
          data-testid={`subscription-toggle-${profile.id}`}
        >
          <Icon name="chev" size={14} className={cx("zl-group__chev", open && "zl-group__chev--open")} />
          <span className="zl-group__title">{profile.name}</span>
          <Badge tone="neutral">{formatServerCountRu(profile.nodes.length)}</Badge>
          {updatedLabel && <span className="zl-group__updated">{updatedLabel}</span>}
        </button>

        <div className="zl-group__actions">
          {profile.has_source_url && (
            <Button
              size="sm"
              variant="secondary"
              icon={busyRefresh ? undefined : "refresh"}
              disabled={busyRefresh || busyPing || deletingProfile}
              onClick={onRefresh}
              data-testid={`subscription-refresh-${profile.id}`}
              data-explain="tunnelNodeSelect"
            >
              {busyRefresh ? <Spinner size={12} /> : null}
              <span>Обновить</span>
            </Button>
          )}
          <Button
            size="sm"
            variant="secondary"
            icon={busyPing ? undefined : "pulse"}
            disabled={busyPing || busyRefresh || deletingProfile}
            onClick={onPing}
            data-testid={`subscription-ping-${profile.id}`}
            data-explain="tunnelNodeSelect"
          >
            {busyPing ? <Spinner size={12} /> : null}
            <span>Пинг</span>
          </Button>
          <Button
            size="sm"
            variant="quiet"
            iconOnly
            icon="x"
            aria-label={`Удалить подписку ${profile.name}`}
            title="Удалить подписку"
            disabled={Boolean(busyDeleteKey)}
            onClick={onDeleteProfile}
            data-testid={`subscription-delete-${profile.id}`}
          />
        </div>
      </div>

      <Collapse open={open}>
        <div className="zl-group__list" role="listbox" aria-label={profile.name}>
          {profile.nodes.map((node) => {
            const isSelected = activeNode === node.name || activeNode === node.display_name;
            const flag = countryFlag(node.country_code);
            const showFlag = Boolean(flag) && !LEADING_FLAG_RE.test(node.display_name.trim());
            const deletingThis = busyDeleteKey === `node:${profile.id}:${node.name}`;

            return (
              <div
                key={node.name}
                className={cx("zl-row", "zl-row--node", isSelected && "zl-row--active", isSelected && isTunnelRunning && "zl-row--running")}
              >
                <button
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  disabled={busyNode || deletingThis}
                  className="zl-row__select"
                  onClick={() => onSelectNode(profile.id, node.name)}
                  data-testid="tunnel-server-row"
                  data-server-name={node.name}
                >
                  <span className="zl-row__main">
                    {showFlag ? (
                      <span className="zl-row__flag" aria-hidden="true">{flag}</span>
                    ) : (
                      <Icon name="globe" size={14} className="zl-row__globe" />
                    )}
                    <span className="zl-row__name">{node.display_name || node.name}</span>
                  </span>
                </button>
                <div className="zl-row__trail">
                  <span
                    className="zl-row__meta"
                    onClick={() => {
                      if (!busyNode && !deletingThis) onSelectNode(profile.id, node.name);
                    }}
                  >
                    {node.protocol && <Badge tone="neutral" mono>{node.protocol}</Badge>}
                    <LatencyPill delayMs={node.latency_ms} />
                    <span className="zl-row__check" aria-hidden="true">
                      {isSelected && <Icon name="check" size={14} />}
                    </span>
                  </span>
                  <Button
                    size="sm"
                    variant="quiet"
                    iconOnly
                    icon="x"
                    aria-label={`Удалить сервер ${node.display_name || node.name}`}
                    title="Удалить сервер"
                    disabled={Boolean(busyDeleteKey)}
                    onClick={() => onDeleteNode(node.name)}
                    data-testid={`node-delete-${node.name}`}
                  />
                </div>
              </div>
            );
          })}
        </div>
      </Collapse>
    </div>
  );
}

export interface StandaloneServerItemProps {
  node: TunnelNodeSummaryDto;
  isSelected: boolean;
  isTunnelRunning: boolean;
  busyNode: boolean;
  busyPing: boolean;
  busyDeleteKey: string | null;
  onSelect: () => void;
  onPing: () => void;
  onDelete: () => void;
}

export function StandaloneServerRow({
  node,
  isSelected,
  isTunnelRunning,
  busyNode,
  busyPing,
  busyDeleteKey,
  onSelect,
  onPing,
  onDelete,
}: StandaloneServerItemProps) {
  const flag = countryFlag(node.country_code);
  const showFlag = Boolean(flag) && !LEADING_FLAG_RE.test(node.display_name.trim());
  const deleting = busyDeleteKey === `profile:${node.profile_id}` || busyDeleteKey === `node:${node.profile_id}:${node.name}`;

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
          {showFlag ? (
            <span className="zl-row__flag" aria-hidden="true">{flag}</span>
          ) : (
            <Icon name="globe" size={14} className="zl-row__globe" />
          )}
          <span className="zl-row__name">{node.display_name || node.name}</span>
        </span>
        <span className="zl-row__meta">
          {node.protocol && <Badge tone="neutral" mono>{node.protocol}</Badge>}
          <LatencyPill delayMs={node.latency_ms} />
          <span className="zl-row__check" aria-hidden="true">
            {isSelected && <Icon name="check" size={14} />}
          </span>
        </span>
      </button>
      <div className="zl-row__actions">
        <Button size="sm" variant="secondary" disabled={busyPing || deleting} onClick={onPing}>
          Проверить
        </Button>
        <Button
          size="sm"
          variant="quiet"
          iconOnly
          icon="x"
          aria-label={`Удалить ${node.display_name || node.name}`}
          title="Удалить"
          disabled={Boolean(busyDeleteKey)}
          onClick={onDelete}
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
  onSelect: () => void;
  onTest: () => void;
  onRefreshSub?: () => void;
  onDelete: () => void;
}

export function LegacyRouteRow({
  route,
  isSelected,
  hideIpMode,
  testing,
  refreshing,
  toggling,
  deleting,
  onSelect,
  onTest,
  onRefreshSub,
  onDelete,
}: LegacyRouteRowProps) {
  const cc = resolveRouteCountry(route);
  const flag = countryFlag(cc);
  const typeLabel = isVpnRoute(route.id)
    ? connectCopy.key.routeTypes.vpn
    : isAiProxyRoute(route.id, route.tier)
      ? connectCopy.key.routeTypes.aiProxy
      : connectCopy.key.routeTypes.thirdPartyProxy;
  const exitIp = resolveRouteExitIp(route);
  const latency = typeof route.health?.latency_ms === "number" ? Math.round(route.health.latency_ms) : null;
  const expiryUrgency = classifyRouteExpiry(route);
  const isExpired = !route.grace_extended && (route.status === "expired" || expiryUrgency === "expired");
  const isGift = isGiftRoute(route.id);
  const isTrial = isTrialRoute(route);
  const tierLabel = getRouteTierLabel(route.tier);
  const quotaLabel = formatQuotaGb(route.quota_gb);
  const titleText = route.label || connectCopy.key.defaultLabel;

  return (
    <div className={cx("zl-row", isSelected && "zl-row--active", isSelected && route.enabled && "zl-row--running")}>
      <button
        type="button"
        role="option"
        aria-selected={isSelected}
        disabled={toggling || deleting}
        className="zl-row__select"
        onClick={onSelect}
        data-explain="key"
        data-testid={`legacy-route-row-${route.id}`}
      >
        <span className="zl-row__main">
          {flag && !LEADING_FLAG_RE.test(titleText) ? (
            <span className="zl-row__flag" aria-hidden="true">{flag}</span>
          ) : (
            <Icon name="key" size={14} className="zl-row__globe" />
          )}
          <span className="zl-row__name">{titleText}</span>
        </span>
        <span className="zl-row__meta">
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
          {isTrial && !isExpired && route.expires_at && (
            <Badge tone="neutral">{formatRemainingTimeRu(route.expires_at)}</Badge>
          )}
          <span className="zl-row__check" aria-hidden="true">
            {isSelected && <Icon name="check" size={14} />}
          </span>
        </span>
      </button>

      <div className="zl-row__actions">
        <Button size="sm" variant="secondary" disabled={testing || refreshing} onClick={onTest}>
          {testing ? "Проверяем…" : "Проверить"}
        </Button>
        {route.has_sub_url && onRefreshSub && (
          <Button size="sm" variant="quiet" disabled={refreshing || testing} onClick={onRefreshSub}>
            {refreshing ? "…" : "Обновить"}
          </Button>
        )}
        {isGift && (
          <Button size="sm" variant="quiet" onClick={() => openZastavaBot(route.id, { tier: route.tier })}>
            Продлить
          </Button>
        )}
        <Button
          size="sm"
          variant="quiet"
          iconOnly
          icon="x"
          aria-label={`Удалить ${titleText}`}
          title="Удалить"
          disabled={deleting}
          onClick={onDelete}
        />
      </div>
    </div>
  );
}

export function LegacyUpstreamRow({
  upstream,
  isSelected,
  onSelect,
  onDelete,
}: {
  upstream: UpstreamProxyConfig;
  isSelected: boolean;
  onSelect: () => void;
  onDelete: () => void;
}) {
  return (
    <div className={cx("zl-row", isSelected && "zl-row--active", isSelected && upstream.enabled && "zl-row--running")}>
      <button type="button" role="option" aria-selected={isSelected} className="zl-row__select" onClick={onSelect}>
        <span className="zl-row__main">
          <Icon name="key" size={14} className="zl-row__globe" />
          <span className="zl-row__name">{upstream.host || "Сторонний прокси"}</span>
        </span>
        <span className="zl-row__meta">
          <Badge tone="neutral">{upstream.protocol.toUpperCase()}</Badge>
          <span className="zl-row__check" aria-hidden="true">
            {isSelected && <Icon name="check" size={14} />}
          </span>
        </span>
      </button>
      <div className="zl-row__actions">
        <Button size="sm" variant="quiet" iconOnly icon="x" aria-label="Удалить прокси" onClick={onDelete} />
      </div>
    </div>
  );
}
