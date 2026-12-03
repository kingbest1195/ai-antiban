import { connect as connectCopy } from "../shared/copy/ru";
import type { RouteUnavailablePayload } from "../types";

export const ROUTE_UNAVAILABLE_TOAST_COOLDOWN_MS = 30_000;

export interface RouteUnavailableToastResult {
  scopedInfo: RouteUnavailablePayload;
  toast: { title: string; text: string } | null;
}

/**
 * Scopes `vpn_conflict` away from user-supplied custom routes (`r-*`) and enforces
 * a 30s per-`${route_id}:${provider}:${reason}` cooldown before emitting a toast.
 */
export function processRouteUnavailableEvent(
  info: RouteUnavailablePayload,
  lastShownMap: Map<string, number>,
  now = Date.now(),
): RouteUnavailableToastResult {
  const isCustomRoute = info.route_id.startsWith("r-");
  const hasVpnConflict = Boolean(info.vpn_conflict?.trim()) && !isCustomRoute;
  const scopedInfo = isCustomRoute && info.vpn_conflict ? { ...info, vpn_conflict: null } : info;

  const dedupKey = `${info.route_id}:${info.provider}:${info.reason}`;
  const lastAt = lastShownMap.get(dedupKey);
  if (lastAt !== undefined && now - lastAt < ROUTE_UNAVAILABLE_TOAST_COOLDOWN_MS) {
    return { scopedInfo, toast: null };
  }
  lastShownMap.set(dedupKey, now);

  return {
    scopedInfo,
    toast: {
      title:
        info.provider === "clean_room"
          ? "Маршрут Чистой комнаты недоступен"
          : `Маршрут недоступен (${info.provider.toUpperCase()})`,
      text: hasVpnConflict
        ? connectCopy.routes.vpnConflictGuidance
        : info.message || connectCopy.routes.unavailableFallback,
    },
  };
}
