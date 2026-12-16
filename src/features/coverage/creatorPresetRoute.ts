import { resolveProviderRouteId } from "../../app/shellV4RouteGroups";
import { countryName, hasCountryMention, normalizeCountryCode } from "../../shared/lib/country";
import { resolveRouteCountry } from "../../shared/lib/routeDisplay";
import type { ProviderId, RouteView, RoutesSnapshot } from "../../types";
import { DIRECT_ROUTE_ID } from "../../utils/api";

/** Точный список 7 доменов пресета «AI-Креатор» (синхронно с `CREATOR_PRESET_DOMAINS` в Rust). */
export const CREATOR_PRESET_DOMAINS = [
  "midjourney.com",
  "higgsfield.ai",
  "suno.com",
  "suno.ai",
  "runwayml.com",
  "app.runwayml.com",
  "klingai.com",
] as const;

const KNOWN_PROVIDERS: readonly ProviderId[] = ["anthropic", "openai", "gemini", "antigravity"];

export interface CreatorRouteInfo {
  mode: "route" | "vpn" | "direct";
  routeLabel: string;
  rowSummary: string;
  toastTarget: string;
}

function isUsableRoute(route: RouteView | undefined, nowSec: number): route is RouteView {
  if (!route) return false;
  if (!route.enabled || route.status === "disabled" || route.status === "expired") return false;
  if (route.expires_at != null && route.expires_at > 0 && route.expires_at <= nowSec) return false;
  return true;
}

function formatKeyTarget(route: RouteView): string {
  const label = route.label?.trim() || "";
  const rawCountry = resolveRouteCountry(route);
  const code = normalizeCountryCode(rawCountry);
  const countryDisplay = code ? countryName(code) || code : rawCountry?.trim() || "";

  if (label && countryDisplay) {
    return hasCountryMention(label, rawCountry) ? label : `${label} · ${countryDisplay}`;
  }
  return countryDisplay || label || "активный ключ";
}

/**
 * Вычисляет фактический маршрут доменов «AI-Креатор» и пользовательских сайтов
 * так же, как бэкенд `select_any_active_route` в `src-tauri/src/routing/select.rs`.
 */
export function resolveCreatorPresetRoute({
  routesSnapshot,
  disabledProviders,
  vpnConnected = false,
  nowSec = Math.floor(Date.now() / 1000),
}: {
  routesSnapshot?: RoutesSnapshot | null;
  disabledProviders?: readonly string[] | null;
  vpnConnected?: boolean;
  nowSec?: number;
}): CreatorRouteInfo {
  const routesById = new Map<string, RouteView>();
  for (const r of routesSnapshot?.routes ?? []) {
    routesById.set(r.id, r);
  }

  const disabledSet = new Set((disabledProviders ?? []).map((p) => p.toLowerCase()));
  const enabledProviders = KNOWN_PROVIDERS.filter((p) => !disabledSet.has(p));
  const rawDefaultId = routesSnapshot?.default_route_id;
  const defaultId =
    rawDefaultId && rawDefaultId !== DIRECT_ROUTE_ID && rawDefaultId !== "direct"
      ? rawDefaultId
      : null;

  let selectedRoute: RouteView | null = null;

  if (enabledProviders.length === 0) {
    const fallbackDefault = defaultId ? routesById.get(defaultId) : undefined;
    if (isUsableRoute(fallbackDefault, nowSec)) {
      selectedRoute = fallbackDefault;
    }
  } else {
    let firstUsable: RouteView | null = null;
    for (const pid of enabledProviders) {
      const rid = resolveProviderRouteId(pid, routesSnapshot);
      const candidate = rid ? routesById.get(rid) : undefined;
      if (isUsableRoute(candidate, nowSec)) {
        if (defaultId === candidate.id) {
          selectedRoute = candidate;
          break;
        }
        if (!firstUsable) {
          firstUsable = candidate;
        }
      }
    }
    selectedRoute = selectedRoute ?? firstUsable;
  }

  if (selectedRoute) {
    const target = formatKeyTarget(selectedRoute);
    return {
      mode: "route",
      routeLabel: target,
      rowSummary: `Идут через ключ Заставы (${target})`,
      toastTarget: `ключ Заставы (${target})`,
    };
  }

  if (vpnConnected) {
    return {
      mode: "vpn",
      routeLabel: "Текущий VPN",
      rowSummary: "Идут через ваш текущий VPN",
      toastTarget: "ваш текущий VPN",
    };
  }

  return {
    mode: "direct",
    routeLabel: "Напрямую",
    rowSummary: "Напрямую",
    toastTarget: "напрямую",
  };
}
