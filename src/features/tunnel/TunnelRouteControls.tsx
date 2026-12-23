import { tunnel as copy } from "../../shared/copy/ru";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { FailoverPolicy } from "../../types/tunnel";
import { Icon, Segmented, Select } from "../../ui";
import type { SegmentedOption } from "../../ui";
import type { ExplainTargetProps } from "../mascot";

const FAILOVER_OPTIONS: SegmentedOption<FailoverPolicy>[] = [
  {
    value: "manual",
    label: copy.failover.options.manual,
    explainKey: "tunnelFailover",
  },
  {
    value: "auto_fallback",
    label: copy.failover.options.auto_fallback,
    explainKey: "tunnelFailover",
  },
];

export interface TunnelRouteControlsProps {
  hasProfile?: boolean;
  profileName?: string | null;
  failoverPolicy: FailoverPolicy;
  availableNodes: string[];
  activeNode: string | null | undefined;
  isRunning: boolean;
  busyFailover: boolean;
  busyNode: boolean;
  onChangeFailover: (policy: FailoverPolicy) => void;
  onSelectNode: (node: string) => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/** Выбор сервера и политики анти-бан стабильности IP (не рендерится без загруженного профиля). */
export function TunnelRouteControls({
  hasProfile,
  profileName,
  failoverPolicy,
  availableNodes,
  activeNode,
  isRunning,
  busyFailover,
  busyNode,
  onChangeFailover,
  onSelectNode,
  getExplainProps,
}: TunnelRouteControlsProps) {
  const profileLoaded =
    hasProfile ?? (availableNodes.length > 0 || Boolean(profileName));
  if (!profileLoaded) {
    return null;
  }

  if (availableNodes.length <= 1) {
    const singleServerName =
      activeNode || availableNodes[0] || profileName || copy.title;
    return (
      <div
        className="zt-single-server"
        data-testid="core-tunnel-single-server"
      >
        <Icon name="lock" size={14} />
        <span>{copy.failover.singleServerLabel(singleServerName)}</span>
      </div>
    );
  }

  const isAutoFallback = failoverPolicy === "auto_fallback";
  const nodeDisabled = busyNode || !isRunning || isAutoFallback;
  const nodeHelp = !isRunning
    ? copy.failover.nodeHintStopped
    : isAutoFallback
      ? copy.failover.nodeHintReserve
      : undefined;
  const currentValue =
    activeNode && availableNodes.includes(activeNode)
      ? activeNode
      : (availableNodes[0] ?? "");

  const nodeExplainAttrs = getExplainProps
    ? getExplainProps("tunnelNodeSelect")
    : { "data-explain": "tunnelNodeSelect" as const };

  return (
    <div className="zt-route-controls" data-testid="core-tunnel-route-controls">
      <div className="zt-route-controls__node" {...nodeExplainAttrs}>
        <Select
          label={copy.failover.nodeLabel}
          value={currentValue}
          disabled={nodeDisabled}
          help={nodeHelp}
          options={availableNodes.map((node) => ({ value: node, label: node }))}
          onChange={(e) => onSelectNode(e.target.value)}
          data-testid="core-tunnel-node-select"
        />
        {isRunning && activeNode && (
          <p
            className="zt-route-controls__active"
            data-testid="core-tunnel-active-node"
          >
            {copy.failover.activeNodePrefix} <b>{activeNode}</b>
          </p>
        )}
      </div>

      <div className="zt-route-controls__failover">
        <div className="zt-route-controls__row">
          <span className="zs-row__title">{copy.failover.label}</span>
          <Segmented<FailoverPolicy>
            aria-label={copy.failover.label}
            className="zt-route-controls__seg"
            options={FAILOVER_OPTIONS.map((opt) => ({
              ...opt,
              disabled: busyFailover,
            }))}
            value={failoverPolicy}
            onChange={onChangeFailover}
            getExplainProps={getExplainProps}
          />
        </div>
        <p
          className="zt-failover-desc"
          data-testid="core-tunnel-failover-desc"
        >
          {copy.failover.descriptions[failoverPolicy]}
        </p>
      </div>
    </div>
  );
}
