import { useEffect, useState } from "react";
import type { ProviderId, RouteView, RoutesSnapshot } from "../../types";
import type { TunnelNodeDto, TunnelStatusDto } from "../../types/tunnel";
import { DIRECT_ROUTE_ID } from "../../utils/api";
import { Banner, Card, Collapse, Icon, Select } from "../../ui";
import { cx } from "../../ui/cx";
import { connect as copy } from "../../shared/copy/ru";
import { useExplainProps } from "../shell-v4/ShellV4Layout";
import {
  countryFlag,
  formatCountryWithCode,
  formatRouteOptionLabel,
  isCountryBlockedForProvider,
} from "../../shared/lib/country";
import { formatRouteIdentifier, resolveRouteCountry } from "../../shared/lib/routeDisplay";
import { resolveProviderExitCountry } from "./ConnectScreen";

const PROVIDERS: { id: ProviderId; name: string }[] = [
  { id: "anthropic", name: copy.routes.services.anthropic },
  { id: "openai", name: copy.routes.services.openai },
  { id: "gemini", name: copy.routes.services.gemini },
  { id: "antigravity", name: copy.routes.services.antigravity },
];

const LEADING_FLAG_RE = /^[\u{1F1E6}-\u{1F1FF}]{2}/u;

function formatTunnelNodeOptionLabel(
  node: Pick<TunnelNodeDto, "name" | "country_code" | "delay_ms">,
): string {
  const flag = countryFlag(node.country_code);
  const name = node.name.trim();
  const prefix = flag && !LEADING_FLAG_RE.test(name) ? `${flag} ` : "";
  const ping = typeof node.delay_ms === "number" ? ` (${node.delay_ms} мс)` : "";
  return `${prefix}${name}${ping}`;
}

export interface ProviderRoutesSectionProps {
  snapshot: RoutesSnapshot | null;
  routes: RouteView[];
  currentCountry: string;
  hideIpMode: boolean;
  tunnelStatus?: TunnelStatusDto | null;
  onBindProvider: (provider: ProviderId, target: string) => void;
  onBindProviderTunnelNode?: (provider: ProviderId, node: string | null) => void;
}

export function ProviderRoutesSection({
  snapshot,
  routes,
  currentCountry,
  hideIpMode,
  tunnelStatus,
  onBindProvider,
  onBindProviderTunnelNode,
}: ProviderRoutesSectionProps) {
  const routeExplain = useExplainProps("route");
  const tunnelNodes: TunnelNodeDto[] =
    tunnelStatus?.nodes && tunnelStatus.nodes.length > 0
      ? tunnelStatus.nodes
      : (tunnelStatus?.available_nodes ?? []).map((name) => ({
          name,
          protocol: "",
          country_code: null,
          delay_ms: null,
          alive: null,
          is_backup: false,
        }));
  const hasTunnelProfile = Boolean(tunnelStatus?.profile_id || tunnelNodes.length > 0);

  const hasCustomBindings = Boolean(
    snapshot?.provider_routes &&
      Object.values(snapshot.provider_routes).some((target) => Boolean(target)),
  );
  const hasCustomTunnelBindings = Boolean(
    tunnelStatus?.provider_nodes &&
      Object.values(tunnelStatus.provider_nodes).some((target) => Boolean(target)),
  );
  const shouldDefaultOpen =
    routes.length + tunnelNodes.length >= 2 || hasCustomBindings || hasCustomTunnelBindings;
  const [open, setOpen] = useState<boolean>(shouldDefaultOpen);

  useEffect(() => {
    if (shouldDefaultOpen) {
      setOpen(true);
    }
  }, [shouldDefaultOpen]);

  const handleSelectChange = (provider: ProviderId, nextValue: string) => {
    if (nextValue.startsWith("tunnel:")) {
      const nodeName = nextValue.slice("tunnel:".length);
      onBindProviderTunnelNode?.(provider, nodeName);
      return;
    }
    onBindProvider(provider, nextValue);
  };

  return (
    <Card>
      <button
        type="button"
        className="za-press za-grid2__toggle"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        data-testid="provider-routes-toggle"
      >
        <span className="zs-row__icon">
          <Icon name="globe" />
        </span>
        <span className="zs-row__body">
          <span className="zc-provider-routes__title">{copy.routes.title}</span>
          <span className="zs-row__sub">{copy.routes.text}</span>
        </span>
        <Icon
          name="chev"
          className={cx("zc-provider-routes__chev", open && "zc-provider-routes__chev--open")}
        />
      </button>

      <Collapse open={open}>
        <div className="zc-provider-routes__body" data-testid="provider-routes-content">
          {PROVIDERS.map((p) => {
            const tunnelBinding = tunnelStatus?.provider_nodes?.[p.id]?.trim();
            const explicitBinding = snapshot?.provider_routes[p.id];
            const isDirectSentinel = explicitBinding === DIRECT_ROUTE_ID;
            const hasDefaultTarget = Boolean(snapshot?.default_route_id) || hasTunnelProfile;
            const isDefaultEffective = !explicitBinding && hasDefaultTarget;
            const currentValue = tunnelBinding
              ? `tunnel:${tunnelBinding}`
              : isDirectSentinel
                ? "direct"
                : explicitBinding || (isDefaultEffective ? "default" : "direct");

            const selectOptions = [
              { value: "direct", label: copy.routes.direct },
              ...(hasDefaultTarget
                ? [
                    {
                      value: "default",
                      label: snapshot?.default_route_id
                        ? copy.routes.default
                        : copy.routes.defaultTunnel,
                    },
                  ]
                : []),
              ...tunnelNodes.map((node) => ({
                value: `tunnel:${node.name}`,
                label: formatTunnelNodeOptionLabel(node),
              })),
              ...routes.map((r) => ({
                value: r.id,
                label: formatRouteOptionLabel({
                  label: r.label,
                  country: resolveRouteCountry(r),
                  ipOrHost: formatRouteIdentifier(r, hideIpMode),
                  fallbackLabel: copy.key.defaultLabel,
                }),
              })),
            ];

            const matchedTunnelNode = tunnelBinding
              ? tunnelNodes.find((n) => n.name === tunnelBinding)
              : undefined;
            const activeTunnelNodeObj = tunnelStatus?.active_node
              ? tunnelNodes.find((n) => n.name === tunnelStatus.active_node)
              : undefined;
            const exitCountry = matchedTunnelNode
              ? (matchedTunnelNode.country_code ?? "")
              : currentValue === "default" && !snapshot?.default_route_id && activeTunnelNodeObj
                ? (activeTunnelNodeObj.country_code ?? currentCountry)
                : resolveProviderExitCountry(p.id, snapshot, routes, currentCountry);
            const blockedCountry =
              exitCountry && exitCountry !== "--" && isCountryBlockedForProvider(p.id, exitCountry)
                ? exitCountry
                : null;
            const isDirectWithTunnelRunning =
              tunnelStatus?.state === "running" && currentValue === "direct";

            return (
              <div key={p.id} className="zs-stack gap-2 p-2 rounded-lg bg-bg-2">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <span className="font-medium text-ink">{p.name}</span>
                  <div className="w-full sm:w-80">
                    <Select
                      options={selectOptions}
                      value={currentValue}
                      onChange={(e) => handleSelectChange(p.id, e.target.value)}
                      aria-label={p.name}
                      {...routeExplain}
                    />
                  </div>
                </div>
                {isDirectWithTunnelRunning && (
                  <Banner
                    tone="warn"
                    title={copy.routes.directWithTunnelTitle}
                  >
                    {copy.routes.directWithTunnelText}
                  </Banner>
                )}
                {blockedCountry && (
                  <Banner
                    tone="warn"
                    title={copy.routes.blockedCountryTitle(
                      p.name,
                      formatCountryWithCode(blockedCountry) || blockedCountry,
                    )}
                  >
                    {copy.routes.blockedCountryText}
                  </Banner>
                )}
              </div>
            );
          })}
        </div>
      </Collapse>
    </Card>
  );
}
