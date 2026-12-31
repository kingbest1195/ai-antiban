import type { AppStateData, RouteView } from "../../types";
import type { TunnelNodeDto, TunnelNodeSummaryDto, TunnelStatusDto } from "../../types/tunnel";
import { formatCountryWithCode, normalizeCountryCode, stripLeadingCountryFlag } from "../../shared/lib/country";
import { resolveRouteCountry } from "../../shared/lib/routeDisplay";
import { isSanctionedOrBlockedCountry } from "../overview/overviewVerdictHelpers";
import { isTunnelSystemDegraded } from "../tunnel/tunnelHelpers";

export interface ConnectHeroResolution {
  heroTitle: string;
  heroCountry: string | null;
  heroSub: string;
  heroBadgeLabel: string;
  heroBadgeTone: "ok" | "warn" | "danger" | "neutral";
  heroBackendLabel: string | null;
  isTunnelActive: boolean;
  isUsingExternalVpn: boolean;
  showExternalVpnLabel: boolean;
}

function findTunnelNodeCountry(status: TunnelStatusDto | null | undefined, nodeName: string | null | undefined): string | null {
  if (!status || !nodeName) return null;
  const target = nodeName.trim();
  if (!target) return null;

  const summaryNodes: TunnelNodeSummaryDto[] = status.profiles?.flatMap((p) => p.nodes) ?? [];
  const summaryHit = summaryNodes.find((n) => n.name === target || n.display_name === target);
  if (summaryHit?.country_code) {
    return normalizeCountryCode(summaryHit.country_code) || null;
  }

  const richNodes: TunnelNodeDto[] = status.nodes ?? [];
  const richHit = richNodes.find((n) => n.name === target);
  if (richHit?.country_code) {
    return normalizeCountryCode(richHit.country_code) || null;
  }
  return null;
}

function findActiveLegacyRoute(routes: RouteView[]): RouteView | null {
  return (
    routes.find((r) => r.is_default && r.enabled) ??
    routes.find((r) => r.enabled) ??
    null
  );
}

/**
 * Вычисляет правдивые заголовок, флаг страны, статус и подзаголовок hero-блока «Подключение».
 * Гарантирует:
 * - при активном отдельном прокси/маршруте (напр., GB ISP-прокси) показывается именно он и его флаг,
 *   а НЕ неактивная VLESS-нода из туннеля;
 * - флаг всегда соответствует стране показанного узла/маршрута (или null, если неизвестна);
 * - при паузе / ошибке / запрещённой стране / стопе не показывается зелёное «Соединение защищено».
 */
export function resolveConnectHero(opts: {
  activeStatus: TunnelStatusDto;
  routes: RouteView[];
  hasUpstreamEnabled: boolean;
  currentCountry: string;
  vpnConflict: string | null;
  state: AppStateData | null;
}): ConnectHeroResolution {
  const { activeStatus, routes, hasUpstreamEnabled, currentCountry, vpnConflict, state } = opts;

  const isTunnelActive = activeStatus.state === "running" || activeStatus.state === "starting";
  const activeLegacyRoute = findActiveLegacyRoute(routes);
  const hasActiveRoute = Boolean(activeLegacyRoute) || hasUpstreamEnabled;
  const isUsingExternalVpn = !isTunnelActive && !hasActiveRoute;
  const normalizedCurrentCountry =
    currentCountry && currentCountry !== "--" ? normalizeCountryCode(currentCountry) || null : null;
  const showExternalVpnLabel =
    isUsingExternalVpn && !(normalizedCurrentCountry === "RU" && !vpnConflict);

  let rawHeroTitle = "";
  let heroCountry: string | null = null;

  if (isTunnelActive && activeStatus.active_node?.trim()) {
    rawHeroTitle = activeStatus.active_node.trim();
    heroCountry =
      findTunnelNodeCountry(activeStatus, rawHeroTitle) ||
      normalizedCurrentCountry;
  } else if (activeLegacyRoute) {
    rawHeroTitle =
      activeLegacyRoute.label?.trim() ||
      (resolveRouteCountry(activeLegacyRoute) ? formatCountryWithCode(resolveRouteCountry(activeLegacyRoute)!) : "") ||
      "Подключение";
    heroCountry = normalizeCountryCode(resolveRouteCountry(activeLegacyRoute)) || null;
  } else if (activeStatus.active_node?.trim() && !hasActiveRoute) {
    rawHeroTitle = activeStatus.active_node.trim();
    heroCountry = findTunnelNodeCountry(activeStatus, rawHeroTitle);
  } else if (normalizedCurrentCountry) {
    rawHeroTitle = formatCountryWithCode(normalizedCurrentCountry) || normalizedCurrentCountry;
    heroCountry = normalizedCurrentCountry;
  } else {
    rawHeroTitle = showExternalVpnLabel ? "Через ваш VPN" : "Подключение";
    heroCountry = null;
  }

  const heroTitle = stripLeadingCountryFlag(rawHeroTitle).trim() || rawHeroTitle;

  const heroBackendLabel =
    activeStatus.state === "running"
      ? activeStatus.active_backend === "tun_gated"
        ? "Системный туннель"
        : activeStatus.active_backend === "mixed_port_sidecar"
          ? "Локальный шлюз"
          : null
      : null;

  const systemDegraded = isTunnelSystemDegraded(activeStatus);
  const isSanctioned = isSanctionedOrBlockedCountry(normalizedCurrentCountry);
  const hasBlockedProviders = Boolean(state?.blocked_providers?.length);
  const hasTunnelError = Boolean(
    activeStatus.state === "error" ||
      activeStatus.state === "quarantined" ||
      (activeStatus.last_error && activeStatus.last_error.trim().length > 0 && !systemDegraded),
  );
  const isPausedOrStopped = Boolean(state?.manual_killswitch || hasBlockedProviders || hasTunnelError);

  const isFullVpnActive =
    isTunnelActive &&
    activeStatus.tunnel_mode === "full_vpn_except_ru" &&
    !systemDegraded &&
    !isSanctioned &&
    !isPausedOrStopped;

  let heroSub: string;
  let heroBadgeLabel: string;
  let heroBadgeTone: "ok" | "warn" | "danger" | "neutral";

  if (isSanctioned) {
    heroSub = "Текущий адрес в неподдерживаемой стране — ИИ на паузе. Выберите другой сервер.";
    heroBadgeLabel = "Неподдерживаемая страна";
    heroBadgeTone = "danger";
  } else if (state?.manual_killswitch) {
    heroSub = "Запросы к ИИ остановлены вручную. Возобновите защиту, когда будете готовы.";
    heroBadgeLabel = "ИИ на паузе";
    heroBadgeTone = "neutral";
  } else if (hasTunnelError) {
    heroSub = "Подключение не запустилось — проверьте сообщение ниже или выберите другой сервер.";
    heroBadgeLabel = "Нужна проверка";
    heroBadgeTone = "danger";
  } else if (hasBlockedProviders) {
    heroSub = "ИИ на паузе до проверки адреса. Подключите надёжный сервер или разблокируйте на Обзоре.";
    heroBadgeLabel = "ИИ на паузе";
    heroBadgeTone = "warn";
  } else if (isFullVpnActive) {
    heroSub = "Весь зарубежный трафик идёт через этот сервер. Банки, Госуслуги и РФ-сайты идут напрямую.";
    heroBadgeLabel = "Основной сервер";
    heroBadgeTone = "ok";
  } else if (isTunnelActive && systemDegraded) {
    heroSub = "Локальный шлюз для ИИ работает, но системный туннель не активен.";
    heroBadgeLabel = "Только ИИ";
    heroBadgeTone = "warn";
  } else if (isTunnelActive) {
    heroSub = "ИИ видят вас здесь. Соединение защищено.";
    heroBadgeLabel = "Основной сервер";
    heroBadgeTone = "ok";
  } else if (activeLegacyRoute) {
    heroSub = "Выбранный маршрут активен для ИИ-запросов.";
    heroBadgeLabel = "Активный маршрут";
    heroBadgeTone = "ok";
  } else if (showExternalVpnLabel) {
    heroSub = "Застава следит за IP поверх вашего VPN.";
    heroBadgeLabel = "Поверх вашего VPN";
    heroBadgeTone = "neutral";
  } else {
    heroSub = "Добавьте ключ, подписку или работайте поверх своего VPN.";
    heroBadgeLabel = "Готово";
    heroBadgeTone = "neutral";
  }

  return {
    heroTitle,
    heroCountry,
    heroSub,
    heroBadgeLabel,
    heroBadgeTone,
    heroBackendLabel,
    isTunnelActive,
    isUsingExternalVpn,
    showExternalVpnLabel,
  };
}
