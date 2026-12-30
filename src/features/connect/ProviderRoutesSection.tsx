import { useEffect, useState } from "react";
import type { ProviderId, RouteView, RoutesSnapshot } from "../../types";
import type {
  TunnelNodeDto,
  TunnelNodeSummaryDto,
  TunnelProfileSummaryDto,
  TunnelStatusDto,
} from "../../types/tunnel";
import { DIRECT_ROUTE_ID } from "../../utils/api";
import { AiMark, Banner, Card, Collapse, Flag, Icon, Select, type AiMarkId } from "../../ui";
import { cx } from "../../ui/cx";
import { connect as copy } from "../../shared/copy/ru";
import { useExplainProps } from "../shell-v4/ShellV4Layout";
import {
  formatCountryWithCode,
  formatRouteOptionLabel,
  hasCountryMention,
  isCountryBlockedForProvider,
  normalizeCountryCode,
  stripLeadingCountryFlag,
} from "../../shared/lib/country";
import { formatRouteIdentifier, resolveRouteCountry } from "../../shared/lib/routeDisplay";
import { resolveProviderExitCountry } from "./ConnectScreen";

const PROVIDERS: { id: ProviderId; name: string; aiMark: AiMarkId }[] = [
  { id: "anthropic", name: copy.routes.services.anthropic, aiMark: "claude" },
  { id: "openai", name: copy.routes.services.openai, aiMark: "chatgpt" },
  { id: "gemini", name: copy.routes.services.gemini, aiMark: "gemini" },
  { id: "antigravity", name: copy.routes.services.antigravity, aiMark: "antigravity" },
];

function formatTunnelNodeOptionLabel(
  node: Pick<TunnelNodeDto, "name" | "country_code" | "delay_ms"> & { display_name?: string; latency_ms?: number | null },
): string {
  const rawName = (node.display_name || node.name).trim();
  const cleanName = stripLeadingCountryFlag(rawName) || rawName;
  const cc = normalizeCountryCode(node.country_code);
  const ms = node.latency_ms ?? node.delay_ms;
  const parts: string[] = [];
  if (cc && !hasCountryMention(cleanName, cc)) parts.push(cc);
  if (typeof ms === "number") parts.push(`${ms} мс`);
  const suffix = parts.length > 0 ? ` (${parts.join(" · ")})` : "";
  return `${cleanName}${suffix}`;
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

  const summaryProfiles: TunnelProfileSummaryDto[] = tunnelStatus?.profiles ?? [];
  const flatSummaryNodes: TunnelNodeSummaryDto[] = summaryProfiles.flatMap((p) => p.nodes);

  const fallbackTunnelNodes: TunnelNodeDto[] =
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

  const subscriptionGroups = summaryProfiles.filter((p) => p.kind !== "standalone");
  const standaloneTunnelNodes: TunnelNodeSummaryDto[] =
    summaryProfiles.length > 0
      ? summaryProfiles.filter((p) => p.kind === "standalone").flatMap((p) => p.nodes)
      : fallbackTunnelNodes.map((n) => ({
          name: n.name,
          display_name: n.name,
          protocol: n.protocol,
          country_code: n.country_code ?? null,
          exit_ip: null,
          latency_ms: n.delay_ms ?? null,
          profile_id: tunnelStatus?.profile_id || "default",
        }));

  const totalTunnelCount = flatSummaryNodes.length > 0 ? flatSummaryNodes.length : fallbackTunnelNodes.length;
  const hasTunnelProfile = Boolean(tunnelStatus?.profile_id || totalTunnelCount > 0);

  const hasCustomBindings = Boolean(
    snapshot?.provider_routes &&
      Object.values(snapshot.provider_routes).some((target) => Boolean(target)),
  );
  const hasCustomTunnelBindings = Boolean(
    tunnelStatus?.provider_nodes &&
      Object.values(tunnelStatus.provider_nodes).some((target) => Boolean(target)),
  );
  const shouldDefaultOpen =
    routes.length + totalTunnelCount >= 2 || hasCustomBindings || hasCustomTunnelBindings;
  const [open, setOpen] = useState<boolean>(shouldDefaultOpen);

  useEffect(() => {
    if (shouldDefaultOpen) setOpen(true);
  }, [shouldDefaultOpen]);

  const handleSelectChange = (provider: ProviderId, nextValue: string) => {
    if (nextValue.startsWith("tunnel:")) {
      onBindProviderTunnelNode?.(provider, nextValue.slice("tunnel:".length));
      return;
    }
    onBindProvider(provider, nextValue);
  };

  return (
    <Card className="zc-panel">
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

            const matchedSummaryNode = tunnelBinding
              ? flatSummaryNodes.find((n) => n.name === tunnelBinding || n.display_name === tunnelBinding)
              : undefined;
            const matchedFallbackNode = tunnelBinding
              ? fallbackTunnelNodes.find((n) => n.name === tunnelBinding)
              : undefined;
            const activeSummaryNode = tunnelStatus?.active_node
              ? flatSummaryNodes.find((n) => n.name === tunnelStatus.active_node)
              : undefined;
            const activeFallbackNode = tunnelStatus?.active_node
              ? fallbackTunnelNodes.find((n) => n.name === tunnelStatus.active_node)
              : undefined;

            const exitCountry = matchedSummaryNode
              ? (matchedSummaryNode.country_code ?? "")
              : matchedFallbackNode
                ? (matchedFallbackNode.country_code ?? "")
                : currentValue === "default" && !snapshot?.default_route_id && (activeSummaryNode || activeFallbackNode)
                  ? ((activeSummaryNode?.country_code ?? activeFallbackNode?.country_code) ?? currentCountry)
                  : resolveProviderExitCountry(p.id, snapshot, routes, currentCountry);
            const blockedCountry =
              exitCountry && exitCountry !== "--" && isCountryBlockedForProvider(p.id, exitCountry)
                ? exitCountry
                : null;
            const isDirectWithTunnelRunning =
              tunnelStatus?.state === "running" && currentValue === "direct";

            const hasStandaloneSection = standaloneTunnelNodes.length > 0 || routes.length > 0;
            const countryLabel = exitCountry && exitCountry !== "--"
              ? (formatCountryWithCode(exitCountry) || exitCountry)
              : null;

            return (
              <div key={p.id} className="zc-provider-row">
                <div className="zc-provider-row__main">
                  <div className="zc-provider-meta">
                    <AiMark provider={p.aiMark} size="md" />
                    <div className="zc-provider-meta__text">
                      <span className="zc-provider-meta__name">{p.name}</span>
                      <span className="zc-provider-meta__sub">
                        {countryLabel ? <Flag code={exitCountry} size="sm" /> : null}
                        <span>
                          {currentValue === "direct"
                            ? "Через ваш VPN"
                            : currentValue === "default"
                              ? `${countryLabel ?? "Основной сервер"}, как у всех`
                              : countryLabel ?? "Выбранный сервер"}
                        </span>
                      </span>
                    </div>
                  </div>
                  <div className="w-full sm:w-80">
                    <Select
                      value={currentValue}
                      onChange={(e) => handleSelectChange(p.id, e.target.value)}
                      aria-label={p.name}
                      {...routeExplain}
                    >
                      {hasDefaultTarget && (
                        <option value="default">По умолчанию (как в Подключении)</option>
                      )}
                      <option value="direct">Через ваш VPN (напрямую)</option>
                      {subscriptionGroups.map((sub) => (
                        <optgroup key={sub.id} label={`Подписка: ${sub.name}`}>
                          {sub.nodes.map((node) => (
                            <option key={node.name} value={`tunnel:${node.name}`}>
                              {formatTunnelNodeOptionLabel(node)}
                            </option>
                          ))}
                        </optgroup>
                      ))}
                      {hasStandaloneSection && (
                        <optgroup label="Отдельные серверы и прокси">
                          {standaloneTunnelNodes.map((node) => (
                            <option key={node.name} value={`tunnel:${node.name}`}>
                              {formatTunnelNodeOptionLabel(node)}
                            </option>
                          ))}
                          {routes.map((r) => (
                            <option key={r.id} value={r.id}>
                              {formatRouteOptionLabel({
                                label: r.label,
                                country: resolveRouteCountry(r),
                                ipOrHost: formatRouteIdentifier(r, hideIpMode),
                                fallbackLabel: copy.key.defaultLabel,
                              })}
                            </option>
                          ))}
                        </optgroup>
                      )}
                    </Select>
                  </div>
                </div>
                {isDirectWithTunnelRunning && (
                  <Banner tone="warn" title={copy.routes.directWithTunnelTitle}>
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
