import type { ShellV4RouteGroup } from "../features/shell-v4";
import { isValidGatewayLatency } from "../shared/hooks/gatewayReports";
import { formatCountryWithCode, normalizeCountryCode } from "../shared/lib/country";
import { resolveRouteCountry } from "../shared/lib/routeDisplay";
import type { ProviderId, RiskReport, RouteView, RoutesSnapshot } from "../types";
import { DIRECT_ROUTE_ID } from "../utils/api";

const ALL_PROVIDERS: readonly ProviderId[] = ["anthropic", "openai", "gemini", "antigravity"];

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

/** Группирует 4 ИИ-сервиса по фактическому маршруту выхода (текущий VPN или ключ). */
export function buildRouteGroups(
  routesSnapshot: RoutesSnapshot | null | undefined,
  reports: Partial<Record<ProviderId, RiskReport>> | undefined,
  activeReport: RiskReport | null,
  currentCountry: string,
  scanLatencyMs: number | null,
): ShellV4RouteGroup[] | undefined {
  if (!routesSnapshot) return undefined;

  const routesById = new Map<string, RouteView>();
  for (const r of routesSnapshot.routes) routesById.set(r.id, r);

  const grouped = new Map<string, { route: RouteView | null; providers: ProviderId[] }>();
  for (const pid of ALL_PROVIDERS) {
    const routeId = resolveProviderRouteId(pid, routesSnapshot);
    const route = routeId ? routesById.get(routeId) ?? null : null;
    const key = route ? `route:${route.id}` : "direct";
    const bucket = grouped.get(key);
    if (bucket) bucket.providers.push(pid);
    else grouped.set(key, { route, providers: [pid] });
  }

  const hasValidCurrentCountry = Boolean(currentCountry && currentCountry !== "--" && currentCountry !== "—");
  const fallbackCountryCode = hasValidCurrentCountry ? normalizeCountryCode(currentCountry) : "";

  const result: ShellV4RouteGroup[] = [];
  for (const [id, bucket] of grouped) {
    if (bucket.route) {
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
        routeLabel: "Через текущий VPN",
        latencyMs: latency,
        isDirect: true,
      });
    }
  }

  return result;
}
