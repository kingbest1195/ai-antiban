import { connect as connectCopy } from "../shared/copy/ru";
import { humanizeAppError, shouldSuppressEpisodeNotification } from "../shared/errors";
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
  if (shouldSuppressEpisodeNotification(dedupKey, lastShownMap, ROUTE_UNAVAILABLE_TOAST_COOLDOWN_MS, now)) {
    return { scopedInfo, toast: null };
  }

  const calmText = info.message ? humanizeAppError(info.message).description : connectCopy.routes.unavailableFallback;

  return {
    scopedInfo,
    toast: {
      title:
        info.provider === "clean_room"
          ? "Маршрут Чистой комнаты недоступен"
          : `Маршрут недоступен (${info.provider.toUpperCase()})`,
      text: hasVpnConflict ? connectCopy.routes.vpnConflictGuidance : calmText,
    },
  };
}
