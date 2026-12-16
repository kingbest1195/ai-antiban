import { useState } from "react";
import { Banner, Button } from "../../ui";
import { overview as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { ERROR_CATALOG } from "../../shared/errors";
import { maskIpsInText } from "../../shared/lib/format";
import { formatRemainingTimeRu, isVpnRoute } from "../../shared/lib/zastavaKey";
import type {
  GuardPauseStatus,
  ProviderId,
  RouteUnavailablePayload,
  RoutesSnapshot,
  UpdateCheckResult,
  VpnConflictInfo,
} from "../../types";
import { openZastavaBot } from "../../utils/opener";
import { classifyRouteExpiry, findExpiringRoute, isTrialRoute } from "../connect/routeExpiry";
import { isRouteExpiredReason, refreshExpiredRouteAndSync } from "../connect/routeDisableModel";
import { switchZastavaToUserVpnMode } from "../connect/switchToUserVpn";
import { useShellV4Navigate } from "../shell-v4";

export interface OverviewRouteBannersProps {
  hasActiveAlertWindow: boolean;
  alertActive: boolean;
  loading: boolean;
  auditError: string | null;
  killswitchFrozen: boolean;
  hideIpMode?: boolean;
  routeUnavailableBanner?: RouteUnavailablePayload | null;
  routesSnapshot?: RoutesSnapshot | null;
  blockedProviders: ProviderId[];
  blockedProviderNames: string;
  unblocking: boolean;
  onUnblockProviders: () => void;
  thirdPartyVpnConflict?: VpnConflictInfo | null;
  hasUpstreamProxy?: boolean;
  guardPauseStatus?: GuardPauseStatus | null;
  pinned?: boolean;
  canPinCurrentIp?: boolean;
  onPinCurrentIp?: () => void;
  onOpenNetworkSettings?: () => void;
  updateInfo: UpdateCheckResult | null;
  onRetry: () => void;
  onOpenUpdate: () => void;
  onOpenConnect?: () => void;
  onRefreshRoutes?: () => Promise<unknown>;
  onRefreshState?: () => Promise<unknown>;
  onToast?: ShowToast;
}

/** Верхние баннеры экрана «Обзор» v4: блокировка маршрута, протухший триал, ошибки аудита и F1-обновление. */
export function OverviewRouteBanners({
  hasActiveAlertWindow,
  alertActive,
  loading,
  auditError,
  killswitchFrozen,
  hideIpMode = false,
  routeUnavailableBanner,
  routesSnapshot,
  blockedProviders,
  blockedProviderNames,
  unblocking,
  onUnblockProviders,
  thirdPartyVpnConflict = null,
  hasUpstreamProxy = false,
  guardPauseStatus,
  pinned = false,
  canPinCurrentIp = false,
  onPinCurrentIp,
  onOpenNetworkSettings,
  updateInfo,
  onRetry,
  onOpenUpdate,
  onOpenConnect,
  onRefreshRoutes,
  onRefreshState,
  onToast,
}: OverviewRouteBannersProps) {
  const [refreshingSub, setRefreshingSub] = useState(false);
  const [switchingToUserVpn, setSwitchingToUserVpn] = useState(false);
  const shellNavigate = useShellV4Navigate();
  const openNetworkSettings = onOpenNetworkSettings ?? (shellNavigate ? () => shellNavigate("settings") : undefined);

  const handleSwitchToUserVpn = async () => {
    if (switchingToUserVpn) return;
    setSwitchingToUserVpn(true);
    try {
      await switchZastavaToUserVpnMode({
        routesSnapshot,
        hasUpstreamProxy,
        onRefreshRoutes,
        onRefreshState,
        onAuditRefresh: () => onRetry(),
      });
      onToast?.(
        "Режим «Через ваш VPN» включён",
        "Застава работает поверх вашего системного VPN и больше не конфликтует за системный прокси.",
        "success",
      );
    } catch {
      onToast?.("Не удалось переключить режим", "Откройте «Подключение» для ручного переключения.", "error");
    } finally {
      setSwitchingToUserVpn(false);
    }
  };

  const expiredBanner =
    routeUnavailableBanner &&
    isRouteExpiredReason(routeUnavailableBanner.reason) &&
    routeUnavailableBanner.route_id?.trim()
      ? routeUnavailableBanner
      : null;
  const expiredMatchedRoute = expiredBanner
    ? routesSnapshot?.routes.find((r) => r.id === expiredBanner.route_id) ?? null
    : null;

  const expiringRoute = findExpiringRoute(routesSnapshot?.routes);
  const expiringUrgency = expiringRoute ? classifyRouteExpiry(expiringRoute) : "none";
  const isDuplicateExpired = Boolean(
    !hasActiveAlertWindow &&
      alertActive &&
      expiredBanner &&
      expiringRoute &&
      expiredBanner.route_id === expiringRoute.id,
  );

  const handleRefreshExpiredSub = async () => {
    if (refreshingSub || !expiredBanner) return;
    setRefreshingSub(true);
    try {
      await refreshExpiredRouteAndSync({
        routeId: expiredBanner.route_id,
        provider: expiredBanner.provider,
        hideIpMode,
        onRefreshRoutes,
        onRefreshState,
        onAuditRefresh: () => onRetry(),
        onToast,
      });
    } finally {
      setRefreshingSub(false);
    }
  };

  return (
    <>
      {/* Single-Surface Rule: при активном AlertWindow не дублируем красный баннер */}
      {!hasActiveAlertWindow && alertActive && (
        expiredBanner ? (
          <Banner
            tone="danger"
            title={ERROR_CATALOG.ROUTE_EXPIRED.title}
            action={
              <div className="zs-banner__actions">
                <Button
                  size="sm"
                  onClick={() =>
                    void openZastavaBot(expiredBanner.route_id, {
                      tier: expiredMatchedRoute?.tier,
                      keepIp: !isVpnRoute(expiredBanner.route_id),
                    })
                  }
                >
                  {copy.banner.expiringKey.keepIpRenew}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={refreshingSub}
                  onClick={() => void handleRefreshExpiredSub()}
                >
                  {refreshingSub
                    ? copy.banner.expiringKey.refreshingSub
                    : copy.banner.expiringKey.refreshSub}
                </Button>
              </div>
            }
          >
            {ERROR_CATALOG.ROUTE_EXPIRED.description}
          </Banner>
        ) : (
          <Banner
            tone="danger"
            title={routeUnavailableBanner ? "Маршрут недоступен — запросы к ИИ на паузе" : "Запросы к ИИ на паузе"}
            action={
              <Button size="sm" onClick={onRetry}>
                Проверить ещё раз
              </Button>
            }
          >
            Обычные сайты работают. Как только соединение восстановится, Застава продолжит.
          </Banner>
        )
      )}

      {!hasActiveAlertWindow && !alertActive && auditError && !loading && (
        <Banner
          tone="warn"
          title="Не удалось обновить проверку адреса"
          action={
            <Button size="sm" onClick={onRetry}>
              Повторить
            </Button>
          }
        >
          {auditError}
        </Banner>
      )}

      {!killswitchFrozen && thirdPartyVpnConflict && (
        <Banner
          tone="warn"
          title={`Сторонний VPN (${thirdPartyVpnConflict.vpn_names?.length ? thirdPartyVpnConflict.vpn_names.join(", ") : thirdPartyVpnConflict.vpn_name}) перекрывает ключ Заставы`}
          action={
            <div className="zs-banner__actions">
              <Button
                size="sm"
                variant="secondary"
                disabled={switchingToUserVpn}
                onClick={() => void handleSwitchToUserVpn()}
              >
                {switchingToUserVpn ? "Переключаем…" : "Переключить Заставу в «Через ваш VPN»"}
              </Button>
              {onOpenConnect && (
                <Button size="sm" variant="quiet" onClick={onOpenConnect}>
                  Маршруты
                </Button>
              )}
            </div>
          }
        >
          {thirdPartyVpnConflict.summary ||
            "Активный VPN перехватывает системный маршрут. Переключите Заставу в режим «Через ваш VPN» или отключите сторонний VPN."}
        </Banner>
      )}

      {!killswitchFrozen && (blockedProviders.length > 0 || guardPauseStatus?.paused) && (() => {
        const rawReason = guardPauseStatus?.gate_reason?.trim();
        const pauseReason = rawReason ? maskIpsInText(rawReason, hideIpMode) : null;
        const pauseTitle =
          blockedProviders.length === 1
            ? `Сервис ${blockedProviderNames} на паузе`
            : blockedProviders.length > 1
              ? `Сервисы ${blockedProviderNames} на паузе`
              : "ИИ на паузе";
        return (
          <Banner
            tone="warn"
            title={pauseTitle}
            action={
              <div className="zs-banner__actions">
                <Button size="sm" variant="secondary" disabled={unblocking} onClick={onUnblockProviders}>
                  {unblocking ? "Разблокируем…" : "Разблокировать"}
                </Button>
                {!pinned && canPinCurrentIp && onPinCurrentIp && (
                  <Button size="sm" variant="secondary" onClick={onPinCurrentIp}>
                    Закрепить этот адрес
                  </Button>
                )}
                {openNetworkSettings && (
                  <Button size="sm" variant="quiet" onClick={openNetworkSettings}>
                    Реакция при смене сети
                  </Button>
                )}
              </div>
            }
          >
            {pauseReason ??
              `Запросы к ${blockedProviderNames || "ИИ"} удерживаются Заставой. Когда VPN подключён, нажмите «Разблокировать».`}
          </Banner>
        );
      })()}

      {expiringRoute && expiringRoute.expires_at && !isDuplicateExpired && (() => {
        const isTrial = isTrialRoute(expiringRoute);
        const label = expiringRoute.label || copy.facts.key;
        const remaining = formatRemainingTimeRu(expiringRoute.expires_at);
        return (
          <Banner
            tone={expiringUrgency === "critical" || expiringUrgency === "expired" ? "danger" : "warn"}
            title={
              isTrial
                ? expiringUrgency === "expired"
                  ? copy.banner.expiringKey.trialTitleExpired
                  : copy.banner.expiringKey.trialTitleSoon
                : expiringUrgency === "expired"
                  ? copy.banner.expiringKey.titleExpired
                  : copy.banner.expiringKey.titleSoon
            }
            action={
              <div className="zs-banner__actions">
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() =>
                    void openZastavaBot(expiringRoute.id, {
                      tier: expiringRoute.tier,
                      keepIp: isTrial,
                    })
                  }
                >
                  {isTrial ? copy.banner.expiringKey.keepIp : copy.banner.expiringKey.renew}
                </Button>
                {onOpenConnect && (
                  <Button size="sm" variant="quiet" onClick={onOpenConnect}>
                    {copy.banner.expiringKey.openConnect}
                  </Button>
                )}
              </div>
            }
          >
            {isTrial
              ? copy.banner.expiringKey.trialText(label, remaining)
              : copy.banner.expiringKey.text(label, remaining)}
          </Banner>
        );
      })()}

      {updateInfo?.update_available && (
        <Banner
          tone="info"
          icon="download"
          title={`Доступно обновление v${updateInfo.latest_version}`}
          action={
            <Button size="sm" variant="secondary" onClick={onOpenUpdate}>
              Обновить
            </Button>
          }
        >
          {updateInfo.release_name || `Вышла новая версия Заставы (${updateInfo.current_version} → ${updateInfo.latest_version}).`}
        </Banner>
      )}
    </>
  );
}
