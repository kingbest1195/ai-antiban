import type { RouteView } from "../../types";
import { formatIp } from "./format";

function maskUsernameIfNeeded(username: string): string {
  const trimmed = username.trim();
  if (!trimmed) return "";
  if (trimmed.includes("***") || trimmed.includes("•••")) return trimmed;
  const chars = Array.from(trimmed);
  if (chars.length <= 2) return "***";
  return `${chars.slice(0, 2).join("")}***`;
}

/** Возвращает известный exit IP маршрута с fallback на observed_exit_ip из последней проверки. */
export function resolveRouteExitIp(route: Pick<RouteView, "exit_ip" | "health">): string | null {
  const ip = route.exit_ip?.trim() || route.health?.observed_exit_ip?.trim();
  return ip || null;
}

/** Возвращает известную страну маршрута с fallback на observed_country из последней проверки. */
export function resolveRouteCountry(route: Pick<RouteView, "country" | "health">): string | null {
  const country = route.country?.trim() || route.health?.observed_country?.trim();
  return country || null;
}

/**
 * Возвращает идентификатор входа (`host:port` и замаскированный `username`, если он есть)
 * для различения непроверенных ключей одного провайдера до определения exit IP.
 */
export function formatRouteEntryFallback(
  route: Pick<RouteView, "entries">,
  hideIpMode = false,
): string | null {
  const entry = route.entries[0];
  if (!entry) return null;
  const rawHost = entry.host?.trim();
  if (!rawHost) return null;
  const hostPart = formatIp(rawHost, hideIpMode);
  const hostPort = entry.port ? `${hostPart}:${entry.port}` : hostPart;
  const username = entry.username ? maskUsernameIfNeeded(entry.username) : "";
  return username ? `${hostPort} · ${username}` : hostPort;
}

/** Возвращает exit IP маршрута или, если IP ещё не определён, fallback по `host:port` и `username`. */
export function formatRouteIdentifier(
  route: Pick<RouteView, "exit_ip" | "health" | "entries">,
  hideIpMode = false,
): string | null {
  const exitIp = resolveRouteExitIp(route);
  if (exitIp) return formatIp(exitIp, hideIpMode);
  return formatRouteEntryFallback(route, hideIpMode);
}
