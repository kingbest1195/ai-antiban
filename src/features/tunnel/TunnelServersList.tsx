import { tunnel as copy } from "../../shared/copy/ru";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { countryFlag } from "../../shared/lib/country";
import type { FailoverPolicy, TunnelNodeDto } from "../../types/tunnel";
import { Badge, Button, Icon, Spinner, cx } from "../../ui";
import type { ExplainTargetProps } from "../mascot";

const LEADING_FLAG_RE = /^[\u{1F1E6}-\u{1F1FF}]{2}/u;

export interface TunnelServersListProps {
  hasProfile: boolean;
  profileName?: string | null;
  nodes: TunnelNodeDto[];
  activeNode: string | null | undefined;
  failoverPolicy: FailoverPolicy;
  isRunning: boolean;
  sourceUrlPresent?: boolean;
  busyNode: boolean;
  busyPing: boolean;
  busyRefresh: boolean;
  onSelectNode: (node: string) => void;
  onPingNodes: () => void;
  onRefreshSubscription: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/** Список серверов профиля с флагами стран, протоколом, живым пингом и обновлением подписки. */
export function TunnelServersList({
  hasProfile,
  profileName,
  nodes,
  activeNode,
  failoverPolicy,
  isRunning,
  sourceUrlPresent = false,
  busyNode,
  busyPing,
  busyRefresh,
  onSelectNode,
  onPingNodes,
  onRefreshSubscription,
  getExplainProps,
}: TunnelServersListProps) {
  if (!hasProfile) {
    return null;
  }

  const effectiveNodes: TunnelNodeDto[] =
    nodes.length > 0
      ? nodes
      : [
          {
            name: activeNode || profileName || copy.title,
            protocol: "",
            country_code: null,
            delay_ms: null,
            alive: null,
            is_backup: false,
          },
        ];

  const nodeExplainAttrs = getExplainProps
    ? getExplainProps("tunnelNodeSelect")
    : { "data-explain": "tunnelNodeSelect" as const };
  const isCapped = effectiveNodes.length > 5;
  const showAutoHint =
    isRunning && failoverPolicy === "auto_fallback" && effectiveNodes.length > 1;

  return (
    <section
      className="zt-servers"
      aria-label={copy.servers.title}
      data-testid="core-tunnel-servers-list"
      {...nodeExplainAttrs}
    >
      <div className="zt-servers__head">
        <span className="zt-servers__title">{copy.servers.title}</span>
        <div className="zt-servers__actions">
          <Button
            size="sm"
            variant="secondary"
            icon={busyPing ? undefined : "pulse"}
            disabled={busyPing || busyRefresh}
            onClick={onPingNodes}
            data-testid="core-tunnel-ping-btn"
          >
            {busyPing && <Spinner size={12} />}
            <span>{busyPing ? copy.servers.pingBusy : copy.servers.pingBtn}</span>
          </Button>
          {sourceUrlPresent && (
            <Button
              size="sm"
              variant="secondary"
              icon="refresh"
              disabled={busyRefresh || busyPing}
              onClick={onRefreshSubscription}
              data-testid="core-tunnel-refresh-sub-btn"
            >
              {busyRefresh ? copy.servers.refreshBusy : copy.servers.refreshBtn}
            </Button>
          )}
        </div>
      </div>

      <div
        className={cx("zt-servers__list", isCapped && "zt-servers__list--capped")}
        role="listbox"
        aria-label={copy.servers.title}
      >
        {effectiveNodes.map((node, idx) => {
          const isSelected = activeNode
            ? activeNode === node.name
            : effectiveNodes.length === 1 && idx === 0;
          const flag = countryFlag(node.country_code);
          const showFlag = Boolean(flag) && !LEADING_FLAG_RE.test(node.name.trim());
          const unavailable = node.alive === false;
          const hasDelay = typeof node.delay_ms === "number";

          return (
            <button
              key={node.name}
              type="button"
              role="option"
              aria-selected={isSelected}
              disabled={busyNode}
              className={cx("zt-server", isSelected && "zt-server--active")}
              onClick={() => onSelectNode(node.name)}
              data-testid="tunnel-server-row"
              data-server-name={node.name}
            >
              <span className="zt-server__main">
                {showFlag ? (
                  <span className="zt-server__flag" aria-hidden="true">
                    {flag}
                  </span>
                ) : (
                  <Icon name="globe" size={14} className="zt-server__globe" />
                )}
                <span className="zt-server__name">{node.name}</span>
              </span>

              <span className="zt-server__meta">
                {node.protocol && (
                  <Badge
                    tone="neutral"
                    mono
                    className="zt-server__proto"
                    data-testid="tunnel-server-protocol"
                  >
                    {node.protocol}
                  </Badge>
                )}
                {unavailable ? (
                  <Badge
                    tone="danger"
                    icon="alert"
                    data-testid="tunnel-server-ping"
                  >
                    {copy.servers.pingUnavailable}
                  </Badge>
                ) : hasDelay ? (
                  <Badge
                    tone={node.delay_ms! >= 200 ? "warn" : "ok"}
                    mono
                    data-testid="tunnel-server-ping"
                  >
                    {copy.servers.pingMs(node.delay_ms!)}
                  </Badge>
                ) : (
                  <Badge tone="neutral" mono data-testid="tunnel-server-ping">
                    {copy.servers.pingUnknown}
                  </Badge>
                )}
                <span className="zt-server__check" aria-hidden="true">
                  {isSelected && <Icon name="check" size={14} />}
                </span>
              </span>
            </button>
          );
        })}
      </div>

      {showAutoHint && (
        <p className="zt-servers__hint" data-testid="tunnel-servers-auto-hint">
          {copy.servers.autoFallbackClickHint}
        </p>
      )}
    </section>
  );
}
