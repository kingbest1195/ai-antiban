import type { ShellV4RouteGroup } from "../features/shell-v4";
import { isValidGatewayLatency } from "../shared/hooks/gatewayReports";
import { formatCountryWithCode, normalizeCountryCode } from "../shared/lib/country";
import { resolveRouteCountry } from "../shared/lib/routeDisplay";
import type { ProviderId, RiskReport, RouteView, RoutesSnapshot } from "../types";
import type { TunnelNodeSummaryDto, TunnelStatusDto } from "../types/tunnel";
import { DIRECT_ROUTE_ID } from "../utils/api";

const ALL_PROVIDERS: readonly ProviderId[] = ["anthropic", "openai", "gemini", "antigravity"];

export function isTunnelStatusActive(tunnelStatus?: TunnelStatusDto | null): boolean {
  if (!tunnelStatus) return false;
  const st = tunnelStatus.state as string;
  return st === "running" || st === "degraded_to_mixed_port";
}

export function findTunnelNodeDetails(
  tunnelStatus: TunnelStatusDto | null | undefined,
  nodeName?: string | null,
): {
  name: string;
  displayName: string;
  countryCode?: string | null;
  exitIp?: string | null;
  latencyMs?: number | null;
} | null {
  if (!tunnelStatus) return null;
  const target = (nodeName ?? tunnelStatus.active_node ?? "").trim();
  const summaries: TunnelNodeSummaryDto[] = tunnelStatus.profiles?.flatMap((p) => p.nodes) ?? [];
  const summaryHit = target
    ? summaries.find((n) => n.name === target || n.display_name === target)
    : summaries[0];
  if (summaryHit) {
    return {
      name: summaryHit.name,
      displayName: summaryHit.display_name || summaryHit.name,
      countryCode: summaryHit.country_code,
      exitIp: summaryHit.exit_ip,
      latencyMs: summaryHit.latency_ms,
    };
  }
  const richNodes = tunnelStatus.nodes ?? [];
  const richHit = target ? richNodes.find((n) => n.name === target) : richNodes[0];
  if (richHit) {
    return {
      name: richHit.name,
      displayName: richHit.name,
      countryCode: richHit.country_code,
      exitIp: null,
      latencyMs: richHit.delay_ms,
    };
  }
  if (target) {
    return { name: target, displayName: target, countryCode: null, exitIp: null, latencyMs: null };
  }
  if (tunnelStatus.profile_name?.trim()) {
    const label = tunnelStatus.profile_name.trim();
    return { name: label, displayName: label, countryCode: null, exitIp: null, latencyMs: null };
  }
  return null;
}

export function resolveProviderRouteId(
  providerId: ProviderId,
  snapshot: RoutesSnapshot | null | undefined,
): string | null {
  if (!snapshot) return null;
  let raw: string | null | undefined;
  if (snapshot.effective && Object.prototype.hasOwnProperty.call(snapshot.effective, providerId)) {
    raw = snapshot.effective[providerId];
  } else {
    raw =
      providerId === "anthropic" && snapshot.profile_route_id
        ? snapshot.profile_route_id
        : snapshot.provider_routes?.[providerId] || snapshot.default_route_id || null;
  }
  if (!raw || raw === DIRECT_ROUTE_ID || raw === "direct") return null;
  return raw;
}

/** Группирует 4 ИИ-сервиса по фактическому маршруту выхода (встроенный туннель, ключ или ваш VPN). */
export function buildRouteGroups(
  routesSnapshot: RoutesSnapshot | null | undefined,
  reports: Partial<Record<ProviderId, RiskReport>> | undefined,
  activeReport: RiskReport | null,
  currentCountry: string,
  scanLatencyMs: number | null,
  tunnelStatus?: TunnelStatusDto | null,
): ShellV4RouteGroup[] | undefined {
  const tunnelActive = isTunnelStatusActive(tunnelStatus);
  if (!routesSnapshot && !tunnelActive) return undefined;

  const routesById = new Map<string, RouteView>();
  for (const r of routesSnapshot?.routes ?? []) routesById.set(r.id, r);

  type Bucket =
    | { kind: "tunnel"; nodeName: string; providers: ProviderId[] }
    | { kind: "route"; route: RouteView; providers: ProviderId[] }
    | { kind: "direct"; providers: ProviderId[] };

  const grouped = new Map<string, Bucket>();
  const addToBucket = (key: string, init: () => Bucket, pid: ProviderId) => {
    const existing = grouped.get(key);
    if (existing) existing.providers.push(pid);
    else {
      const b = init();
      b.providers.push(pid);
      grouped.set(key, b);
    }
  };

  for (const pid of ALL_PROVIDERS) {
    if (tunnelActive) {
      const nodeOverride = tunnelStatus?.provider_nodes?.[pid]?.trim();
      if (nodeOverride) {
        addToBucket(`tunnel:${nodeOverride}`, () => ({ kind: "tunnel", nodeName: nodeOverride, providers: [] }), pid);
        continue;
      }
      const explicitLegacy = routesSnapshot?.provider_routes?.[pid];
      if (explicitLegacy === DIRECT_ROUTE_ID || explicitLegacy === "direct") {
        addToBucket("direct", () => ({ kind: "direct", providers: [] }), pid);
        continue;
      }
      if (explicitLegacy && routesById.has(explicitLegacy)) {
        const route = routesById.get(explicitLegacy)!;
        addToBucket(`route:${route.id}`, () => ({ kind: "route", route, providers: [] }), pid);
        continue;
      }
      const activeNodeName =
        tunnelStatus?.active_node?.trim() ||
        findTunnelNodeDetails(tunnelStatus)?.name ||
        tunnelStatus?.profile_name?.trim() ||
        "tunnel";
      addToBucket(`tunnel:${activeNodeName}`, () => ({ kind: "tunnel", nodeName: activeNodeName, providers: [] }), pid);
      continue;
    }

    const routeId = resolveProviderRouteId(pid, routesSnapshot);
    const route = routeId ? routesById.get(routeId) ?? null : null;
    if (route) {
      addToBucket(`route:${route.id}`, () => ({ kind: "route", route, providers: [] }), pid);
    } else {
      addToBucket("direct", () => ({ kind: "direct", providers: [] }), pid);
    }
  }

  const hasValidCurrentCountry = Boolean(currentCountry && currentCountry !== "--" && currentCountry !== "—");
  const fallbackCountryCode = hasValidCurrentCountry ? normalizeCountryCode(currentCountry) : "";

  const result: ShellV4RouteGroup[] = [];
  for (const [id, bucket] of grouped) {
    if (bucket.kind === "tunnel") {
      const reportForGroup = bucket.providers.map((p) => reports?.[p]).find(Boolean) ?? activeReport;
      const node = findTunnelNodeDetails(tunnelStatus, bucket.nodeName);
      const code =
        normalizeCountryCode(node?.countryCode) ||
        normalizeCountryCode(reportForGroup?.telemetry?.country_code) ||
        fallbackCountryCode;
      const latency =
        typeof node?.latencyMs === "number"
          ? Math.round(node.latencyMs)
          : isValidGatewayLatency(reportForGroup?.gateway_latency_ms)
            ? Math.round(reportForGroup.gateway_latency_ms)
            : activeReport && scanLatencyMs !== null
              ? scanLatencyMs
              : undefined;
      result.push({
        id,
        providers: bucket.providers,
        countryCode: code || undefined,
        countryLabel: code ? formatCountryWithCode(code) : undefined,
        routeLabel: node?.displayName || bucket.nodeName,
        latencyMs: latency,
        isDirect: false,
      });
    } else if (bucket.kind === "route") {
      const r = bucket.route;
      const reportForGroup = bucket.providers.map((p) => reports?.[p]).find(Boolean);
      const code = normalizeCountryCode(resolveRouteCountry(r) ?? reportForGroup?.telemetry?.country_code);
      const latency = isValidGatewayLatency(r.health?.latency_ms)
        ? Math.round(r.health.latency_ms)
        : isValidGatewayLatency(reportForGroup?.gateway_latency_ms)
          ? Math.round(reportForGroup.gateway_latency_ms)
          : undefined;
      result.push({
        id,
        providers: bucket.providers,
        countryCode: code || undefined,
        countryLabel: code ? formatCountryWithCode(code) : undefined,
        routeLabel: r.label?.trim() || undefined,
        latencyMs: latency,
        isDirect: false,
      });
    } else {
      const directReport = bucket.providers.map((p) => reports?.[p]).find(Boolean);
      const code = normalizeCountryCode(directReport?.telemetry?.country_code) || fallbackCountryCode;
      const latency = isValidGatewayLatency(directReport?.gateway_latency_ms)
        ? Math.round(directReport.gateway_latency_ms)
        : activeReport && scanLatencyMs !== null
          ? scanLatencyMs
          : undefined;
      result.push({
        id,
        providers: bucket.providers,
        countryCode: code || undefined,
        countryLabel: code ? formatCountryWithCode(code) : undefined,
        routeLabel: "Через ваш VPN",
        latencyMs: latency,
        isDirect: true,
      });
    }
  }

  return result;
}
