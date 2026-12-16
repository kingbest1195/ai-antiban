import {
  DIRECT_ROUTE_ID,
  bindProviderRoute,
  clearUpstreamProxy,
  setDefaultRoute,
  setRouteEnabled,
} from "../../utils/api";
import type { ProviderId, RoutesSnapshot } from "../../types";

const PROVIDERS: ProviderId[] = ["anthropic", "openai", "gemini", "antigravity"];

export interface SwitchToUserVpnParams {
  routesSnapshot?: RoutesSnapshot | null;
  hasUpstreamProxy?: boolean;
  onRefreshRoutes?: () => Promise<unknown>;
  onRefreshState?: () => Promise<unknown>;
  onAuditRefresh?: () => Promise<unknown> | void;
}

/**
 * Переключает Заставу в режим «Через ваш VPN» (Direct):
 * переводит привязки сервисов на прямой шлюз, отключает дефолтный/активные ключи Заставы и очищает legacy upstream.
 */
export async function switchZastavaToUserVpnMode({
  routesSnapshot,
  hasUpstreamProxy = false,
  onRefreshRoutes,
  onRefreshState,
  onAuditRefresh,
}: SwitchToUserVpnParams): Promise<void> {
  if (routesSnapshot) {
    for (const provider of PROVIDERS) {
      const bound = routesSnapshot.provider_routes?.[provider];
      if (bound && bound !== DIRECT_ROUTE_ID) {
        await bindProviderRoute(provider, DIRECT_ROUTE_ID);
      }
    }
    if (routesSnapshot.default_route_id) {
      await setDefaultRoute(null);
    }
    for (const route of routesSnapshot.routes) {
      if (route.enabled && !route.is_profile_route) {
        await setRouteEnabled(route.id, false);
      }
    }
  }
  if (hasUpstreamProxy) {
    await clearUpstreamProxy().catch(() => {});
  }
  await onRefreshRoutes?.();
  await onRefreshState?.();
  await onAuditRefresh?.();
}
