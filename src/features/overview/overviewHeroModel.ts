import type {
  AppStateData,
  CoverageSnapshot,
  ProviderId,
  RiskReport,
  RouteView,
  RoutesSnapshot,
} from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { findTunnelNodeDetails, isTunnelStatusActive } from "../../app/shellV4RouteGroups";
import { isTunnelSystemDegraded } from "../tunnel/tunnelHelpers";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { stripLeadingCountryFlag } from "./countryGrammar";
import type { OverviewHeroSelectiveRoute } from "./OverviewHeroV4";
import type { OverviewModel } from "./useOverviewModel";

export {
  SANCTIONED_OR_BLOCKED_COUNTRIES,
  formatCooldownRemaining,
  isSanctionedOrBlockedCountry,
  resolveIsPinnedIpMatch,
  resolveUnifiedVerdict,
  type UnifiedVerdict,
  type UnifiedVerdictInput,
  type UnifiedVerdictKind,
} from "./overviewVerdict";
export { deriveShellVerdictCopy, type ShellVerdictCopy } from "./overviewShellVerdictCopy";

export interface OverviewHeroPresentation {
  riskTone: "ok" | "warn" | "danger" | "neutral";
  riskLabel: string;
  dnsExemptNote: string | null;
  selectiveRoute: OverviewHeroSelectiveRoute | null;
  isSelectiveRouteActive: boolean;
  vpnConnected: boolean;
  defaultRouteIsDirect: boolean;
  keyRoutedProviders: string[];
}

const HERO_PROVIDERS: readonly ProviderId[] = ["anthropic", "openai", "gemini", "antigravity"];

function heroProviderShortName(provider: ProviderId): string {
  switch (provider) {
    case "anthropic":
      return "Claude";
    case "openai":
      return "ChatGPT";
    case "gemini":
      return "Gemini";
    case "antigravity":
      return "Antigravity";
  }
}

export interface BuildOverviewHeroModelParams {
  model: OverviewModel;
  isPausedHero: boolean;
  sysproxyActive: boolean;
  state: AppStateData | null;
  activeReport: RiskReport | null;
  reports?: Partial<Record<ProviderId, RiskReport>>;
  routesSnapshot?: RoutesSnapshot | null;
  coverageSnapshot?: CoverageSnapshot | null;
  vpnConnected?: boolean;
  defaultRouteIsDirect?: boolean;
  keyRoutedProviders?: string[];
  currentIp: string;
  countryName?: string | null;
  hideIpMode: boolean;
  tunnelStatus?: TunnelStatusDto | null;
}

/** Определяет честный маршрут выхода (через ваш VPN / гибрид / ключ Заставы) и разделение рисков для Hero. */
export function buildOverviewHeroModel(params: BuildOverviewHeroModelParams): OverviewHeroPresentation {
  const {
    model,
    isPausedHero,
    sysproxyActive,
    state,
    activeReport,
    reports,
    routesSnapshot,
    coverageSnapshot,
    vpnConnected: explicitVpnConnected,
    defaultRouteIsDirect: explicitDefaultDirect,
    keyRoutedProviders: explicitKeyProviders,
    currentIp,
    countryName,
    hideIpMode,
    tunnelStatus,
  } = params;

  const vpnConnected =
    explicitVpnConnected ??
    Boolean(
      (coverageSnapshot?.vpn_connected?.length ?? 0) > 0 ||
        coverageSnapshot?.third_party_vpn_conflict,
    );

  let riskTone: OverviewHeroPresentation["riskTone"] = model.tone;
  let riskLabel: string;
  let dnsExemptNote: string | null = null;

  if (isPausedHero) {
    riskTone = "warn";
    riskLabel = "ИИ на паузе";
  } else if (model.tone === "ok") {
    if (model.dnsProbeExempt) {
      riskTone = "neutral";
      riskLabel = "Защита активна · часть проверок DNS недоступна";
      dnsExemptNote = "Проверка DNS ограничена сетью, утечек нет";
    } else {
      riskTone = "ok";
      riskLabel = "Риск блокировки: низкий";
    }
  } else if (model.tone === "warn") {
    if (!model.hasRealIssues && sysproxyActive) {
      riskTone = "neutral";
      riskLabel = "Защита активна · часть проверок DNS недоступна";
      if (model.dnsProbeExempt) {
        dnsExemptNote = "Проверка DNS ограничена сетью, утечек нет";
      }
    } else {
      riskTone = "warn";
      riskLabel = "Риск: есть замечания";
    }
  } else {
    riskTone = "danger";
    riskLabel = "Высокий риск";
  }

  const disabledSet = new Set((state?.disabled_providers ?? []).map((p) => p.toLowerCase()));
  const enabledProviders = HERO_PROVIDERS.filter((p) => !disabledSet.has(p));
  const effectiveMap = routesSnapshot?.effective ?? {};
  const defaultRouteId = routesSnapshot?.default_route_id ?? state?.default_route_id ?? null;
  const activeDefaultRoute =
    defaultRouteId && defaultRouteId !== "__direct__"
      ? routesSnapshot?.routes.find((r) => r.id === defaultRouteId && r.enabled) ?? null
      : null;
  const hasUpstream = Boolean(state?.upstream_proxy?.enabled);
  const defaultRouteIsDirect = explicitDefaultDirect ?? (!hasUpstream && !activeDefaultRoute);

  const routedEntries: Array<{ provider: ProviderId; route: RouteView | null }> = [];
  for (const p of enabledProviders) {
    const rid =
      effectiveMap[p] ??
      routesSnapshot?.provider_routes?.[p] ??
      state?.provider_routes?.[p] ??
      defaultRouteId;
    if (rid && rid !== "__direct__") {
      const found = routesSnapshot?.routes.find((r) => r.id === rid && r.enabled) ?? null;
      if (found || !routesSnapshot) {
        routedEntries.push({ provider: p, route: found });
      }
    }
  }

  const keyRoutedProviders =
    explicitKeyProviders ??
    (defaultRouteIsDirect
      ? routedEntries.map((entry) => heroProviderShortName(entry.provider))
      : []);

  const primaryProvider: ProviderId | undefined = activeReport?.provider;
  const primaryCandidateId =
    (primaryProvider ? effectiveMap[primaryProvider] : null) ??
    defaultRouteId ??
    Object.values(effectiveMap).find((id) => Boolean(id) && id !== "__direct__") ??
    null;
  const primaryActiveRoute =
    primaryCandidateId && primaryCandidateId !== "__direct__"
      ? routesSnapshot?.routes.find((r) => r.id === primaryCandidateId && r.enabled) ?? null
      : null;

  const tunnelActive = isTunnelStatusActive(tunnelStatus);
  const activeTunnelNode = tunnelActive ? findTunnelNodeDetails(tunnelStatus) : null;

  const isHybrid = !tunnelActive && defaultRouteIsDirect && keyRoutedProviders.length > 0;
  const isFullKey = !tunnelActive && (!defaultRouteIsDirect || hasUpstream);
  const isSelectiveRouteActive = tunnelActive || isHybrid || isFullKey;

  let selectiveRoute: OverviewHeroSelectiveRoute;
  if (tunnelActive) {
    const isFullInternet =
      tunnelStatus?.tunnel_mode === "full_vpn_except_ru" &&
      !isTunnelSystemDegraded(tunnelStatus);
    const rawServerLabel =
      activeTunnelNode?.displayName ||
      tunnelStatus?.active_node?.trim() ||
      tunnelStatus?.profile_name?.trim() ||
      "Подключение";
    const serverLabel = stripLeadingCountryFlag(rawServerLabel) || "Подключение";
    const detectedCountryCode = activeReport?.telemetry?.country_code?.trim() || "";
    const resolvedCountry =
      (detectedCountryCode ? formatCountryWithCode(detectedCountryCode) : "") ||
      countryName?.trim() ||
      (activeTunnelNode?.countryCode ? formatCountryWithCode(activeTunnelNode.countryCode) : "") ||
      "Сервер подключения";
    const rawIp =
      activeReport?.telemetry?.ip ||
      (currentIp && currentIp !== "--" && currentIp !== "—" ? currentIp : "") ||
      activeTunnelNode?.exitIp ||
      "";
    selectiveRoute = {
      mode: "full_key",
      primaryTargetLabel: isFullInternet ? "Весь интернет" : "ИИ-трафик",
      countryLabel: resolvedCountry,
      ip: rawIp ? formatIp(rawIp, hideIpMode) : "",
      routeLabel: serverLabel,
      secondaryTargetLabel: isFullInternet ? "РФ-сайты и банки" : "РФ-сайты и остальные программы",
      secondaryExitLabel: isFullInternet ? "Напрямую" : vpnConnected ? "Ваш VPN" : "Напрямую",
    };
  } else if (isHybrid) {
    const firstRouted = routedEntries[0];
    const keyRoute = firstRouted?.route ?? primaryActiveRoute;
    const keyReport = firstRouted ? reports?.[firstRouted.provider] : null;
    const resolvedCountry =
      (keyReport?.telemetry?.country_code
        ? formatCountryWithCode(keyReport.telemetry.country_code)
        : "") ||
      (keyRoute?.country ? formatCountryWithCode(keyRoute.country) : "") ||
      countryName?.trim() ||
      "Шлюз Заставы";
    const rawIp =
      keyReport?.telemetry?.ip ||
      keyRoute?.exit_ip ||
      keyRoute?.health?.observed_exit_ip ||
      (currentIp && currentIp !== "--" && currentIp !== "—" ? currentIp : "");
    selectiveRoute = {
      mode: "hybrid",
      primaryTargetLabel: keyRoutedProviders.join(", "),
      countryLabel: resolvedCountry,
      ip: rawIp ? formatIp(rawIp, hideIpMode) : "",
      routeLabel: "VPN Заставы",
      secondaryTargetLabel: "Остальной интернет и другие ИИ",
      secondaryExitLabel: vpnConnected ? "Ваш VPN" : "Напрямую",
    };
  } else if (isFullKey) {
    const keyRoute = activeDefaultRoute ?? primaryActiveRoute ?? routedEntries[0]?.route ?? null;
    const resolvedCountry =
      countryName?.trim() ||
      (keyRoute?.country ? formatCountryWithCode(keyRoute.country) : "") ||
      "Шлюз Заставы";
    const rawIp =
      (currentIp && currentIp !== "--" && currentIp !== "—" ? currentIp : "") ||
      keyRoute?.exit_ip ||
      keyRoute?.health?.observed_exit_ip ||
      "";
    selectiveRoute = {
      mode: "full_key",
      primaryTargetLabel: "ИИ-трафик",
      countryLabel: resolvedCountry,
      ip: rawIp ? formatIp(rawIp, hideIpMode) : "",
      routeLabel: "VPN Заставы",
      secondaryTargetLabel: "РФ-сайты и остальные программы",
      secondaryExitLabel: vpnConnected ? "Ваш VPN" : "Напрямую",
    };
  } else {
    selectiveRoute = {
      mode: "user_vpn",
      primaryTargetLabel: "Весь трафик",
      primaryExitLabel: "Ваш VPN",
      note: "Застава страхует ИИ-приложения поверх вашего VPN",
    };
  }

  return {
    riskTone,
    riskLabel,
    dnsExemptNote,
    selectiveRoute,
    isSelectiveRouteActive,
    vpnConnected,
    defaultRouteIsDirect: tunnelActive ? false : defaultRouteIsDirect,
    keyRoutedProviders,
  };
}

export const resolveOverviewHeroPresentation = buildOverviewHeroModel;
