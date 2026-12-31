import type { CleanRoomAuditReport, CleanRoomFinding, RouteView } from "../../types";
import { isMacPlatform } from "../mascot";
import type { RadarLayerItem, RadarLayerStatus } from "../mascot";

/** Проверяет, что маршрут Заставы включён и не отключён/не истёк. */
export function isActiveZastavaRoute(
  route: RouteView,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  if (!route.enabled) return false;
  if (route.status === "disabled" || route.status === "expired") return false;
  if (!route.grace_extended && route.expires_at != null && route.expires_at <= nowSec) {
    return false;
  }
  return true;
}

/** Возвращает id активного маршрута по умолчанию (или первого активного), либо null. */
export function pickPreferredActiveRouteId(
  routes: readonly RouteView[],
  defaultRouteId?: string | null,
  nowSec = Math.floor(Date.now() / 1000),
): string | null {
  if (defaultRouteId) {
    const def = routes.find((r) => r.id === defaultRouteId && isActiveZastavaRoute(r, nowSec));
    if (def) return def.id;
  }
  const snapDefault = routes.find((r) => r.is_default && isActiveZastavaRoute(r, nowSec));
  if (snapDefault) return snapDefault.id;
  const firstActive = routes.find((r) => isActiveZastavaRoute(r, nowSec));
  return firstActive?.id ?? null;
}

/** Выбирает маршрут аудита: привязанный активный -> активный по умолчанию -> directValue. */
export function resolveCleanRoomAuditRouteId(params: {
  activeProfileId?: string | null;
  activeProfileRouteId?: string | null;
  routes: readonly RouteView[];
  defaultRouteId?: string | null;
  directValue: string;
}): string {
  const { activeProfileId, activeProfileRouteId, routes, defaultRouteId, directValue } = params;
  if (activeProfileId && activeProfileRouteId) {
    const bound = routes.find((r) => r.id === activeProfileRouteId);
    if (bound && isActiveZastavaRoute(bound)) return bound.id;
    if (routes.length === 0) return activeProfileRouteId;
  }
  return pickPreferredActiveRouteId(routes, defaultRouteId) ?? directValue;
}

const SEVERITY_RANK: Record<CleanRoomFinding["severity"], number> = {
  critical: 0,
  warning: 1,
  ok: 2,
};

/** Hard Readiness Gate: запуск разрешён ТОЛЬКО при отсутствии critical и выключенном Kill-Switch. */
export function isCleanRoomReadyToLaunch(
  audit: CleanRoomAuditReport | null | undefined,
  manualKillswitch: boolean = false,
): boolean {
  if (manualKillswitch) return false;
  if (!audit) return false;
  return Boolean(audit.ready_to_launch && audit.critical_count === 0);
}

/** Сортирует находки детектора: critical -> warning -> ok. */
export function sortFindingsBySeverity(findings: readonly CleanRoomFinding[]): CleanRoomFinding[] {
  return [...findings].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity]);
}

function layerStatusFromCategories(
  findings: readonly CleanRoomFinding[],
  categories: readonly string[],
  scanning: boolean,
): RadarLayerStatus {
  if (scanning) return "scanning";
  const matched = findings.filter((f) => categories.includes(f.category));
  if (matched.some((f) => f.severity === "critical")) return "critical";
  if (matched.some((f) => f.severity === "warning")) return "warn";
  if (matched.length > 0 || findings.length > 0) return "ok";
  return "pending";
}

function buildLayerTip(
  findings: readonly CleanRoomFinding[],
  categories: readonly string[],
  status: RadarLayerStatus,
  scanning: boolean,
  overrideTip?: string,
): string {
  if (scanning) return "Идёт проверка…";
  if (overrideTip) return overrideTip;
  const matched = findings.filter((f) => categories.includes(f.category));
  if (matched.length > 0) {
    return matched
      .map((f) =>
        f.id === "ip_seen_in_history"
          ? "Для нового аккаунта лучше сменить IP/ключ; если этот аккаунт уже использовался на данном IP — допустимо"
          : f.title,
      )
      .slice(0, 2)
      .join("; ");
  }
  if (status === "ok") return "Замечаний нет";
  if (status === "warn") return "Требуется внимание";
  if (status === "critical") return "Найдено критическое замечание";
  return "Ожидание проверки";
}

/** Преобразует отчёт аудита в статусы 4 слоёв для CleanRoomRadarAnim. */
export function buildRadarLayers(
  audit: CleanRoomAuditReport | null | undefined,
  scanning: boolean,
): RadarLayerItem[] {
  const list = audit?.findings ?? [];
  const baseBrowserStatus = layerStatusFromCategories(list, ["browser"], scanning);
  const browserFindings = list.filter((f) => f.category === "browser");
  const onlyPersonalBrowsersInfo =
    !scanning &&
    browserFindings.length === 1 &&
    browserFindings[0].id === "personal_browsers_present" &&
    browserFindings[0].severity !== "critical";
  const browserStatus: RadarLayerStatus = onlyPersonalBrowsersInfo ? "ok" : baseBrowserStatus;
  const browserOverrideTip = onlyPersonalBrowsersInfo
    ? "Окно песочницы изолировано от ваших обычных браузеров"
    : undefined;
  const desktopStatus = layerStatusFromCategories(list, ["desktop_traces"], scanning);
  const networkStatus = layerStatusFromCategories(list, ["ip_collision", "network_leak"], scanning);
  const baseOsTzStatus = layerStatusFromCategories(list, ["os_tz_locale"], scanning);
  const tzUnchecked =
    !scanning &&
    Boolean(audit && (!audit.exit_timezone?.trim() || audit.route_disabled || audit.route_missing));
  const osTzStatus: RadarLayerStatus = !scanning && audit
    ? tzUnchecked
      ? "pending"
      : audit.requires_os_sync
        ? baseOsTzStatus === "critical"
          ? "critical"
          : "warn"
        : baseOsTzStatus === "warn"
          ? "ok"
          : baseOsTzStatus
    : baseOsTzStatus;

  const osTzOverrideTip = tzUnchecked
    ? "Маршрут выключен или часовой пояс выхода ещё не определён — проверка отложена"
    : !scanning && audit && !audit.os_tz_matches_exit && !audit.requires_os_sync
      ? "Застава сама задаёт нужный часовой пояс внутри окна песочницы — менять часы системы не нужно"
      : !scanning && audit?.requires_os_sync
        ? "Часовой пояс системы не совпадает с выходом — синхронизируйте в шаге ниже"
        : undefined;

  return [
    {
      id: "browsers",
      label: "Браузеры",
      status: browserStatus,
      tip: buildLayerTip(list, ["browser"], browserStatus, scanning, browserOverrideTip),
    },
    {
      id: "desktop",
      label: isMacPlatform() ? "Приложения ИИ" : "Приложения ИИ и Store",
      status: desktopStatus,
      tip: buildLayerTip(list, ["desktop_traces"], desktopStatus, scanning),
    },
    {
      id: "network",
      label: "IP и DNS",
      status: networkStatus,
      tip: buildLayerTip(list, ["ip_collision", "network_leak"], networkStatus, scanning),
    },
    {
      id: "os_tz",
      label: "Время и язык",
      status: osTzStatus,
      tip: buildLayerTip(list, ["os_tz_locale"], osTzStatus, scanning, osTzOverrideTip),
    },
  ];
}
