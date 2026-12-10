import { useState } from "react";
import type { ProviderId, RouteUnavailablePayload, RoutesSnapshot } from "../../types";
import { Banner, Button, ConfirmModal } from "../../ui";
import { CopyErrorLogButton } from "../../shared/components/CopyErrorLogButton";
import { ERROR_CATALOG, ErrorDetailsSpoiler, humanizeAppError, humanizeErrorText } from "../../shared/errors";
import { connect as copy, overview as overviewCopy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { isVpnRoute } from "../../shared/lib/zastavaKey";
import { openZastavaBot } from "../../utils/opener";
import {
  ALL_PROVIDERS,
  isRouteDisabledReason,
  isRouteExpiredReason,
  refreshExpiredRouteAndSync,
  switchUnavailableBannerToDirect,
} from "./routeDisableModel";

export interface RouteUnavailableBannerProps {
  banner: RouteUnavailablePayload;
  routesSnapshot?: RoutesSnapshot | null;
  hideIpMode?: boolean;
  dismissLabel: string;
  onOpenConnect: () => void;
  onDismiss: () => void;
  onRefreshRoutes?: () => Promise<unknown>;
  onRefreshState?: () => Promise<unknown>;
  onAuditRefresh?: (providerId?: ProviderId) => Promise<unknown> | void;
  onToast?: ShowToast;
}

/**
 * Баннер недоступности маршрута (`route://unavailable`):
 * сохраняет `CopyErrorLogButton` и добавляет 1-click перевод на свой VPN (Direct) при `reason === "disabled"`,
 * требуя отдельного подтверждения, если задействован `profile_route_id`.
 */
export function RouteUnavailableBanner({
  banner,
  routesSnapshot,
  hideIpMode = false,
  dismissLabel,
  onOpenConnect,
  onDismiss,
  onRefreshRoutes,
  onRefreshState,
  onAuditRefresh,
  onToast,
}: RouteUnavailableBannerProps) {
  const [switching, setSwitching] = useState(false);
  const [refreshingSub, setRefreshingSub] = useState(false);
  const [confirmProfileReset, setConfirmProfileReset] = useState(false);

  const title = copy.routes.bannerTitle(banner.provider);
  const showDirectSwitch = isRouteDisabledReason(banner.reason);
  const isExpired = isRouteExpiredReason(banner.reason);
  const matchedRoute = routesSnapshot?.routes.find((r) => r.id === banner.route_id) ?? null;
  const canKeepExpiredIp = isExpired && Boolean(banner.route_id?.trim());
  const isCustomRoute = banner.route_id.startsWith("r-");
  const conflictLabel = !isCustomRoute ? banner.vpn_conflict?.trim() : "";
  const conflictText = conflictLabel
    ? conflictLabel.includes("Ключ Заставы конфликтует")
      ? conflictLabel
      : `${copy.routes.vpnConflictGuidance} (${conflictLabel})`
    : null;
  const rawMessage = banner.message?.trim() || "";
  const humanized = rawMessage ? humanizeAppError(rawMessage, { hideIpMode }) : null;
  const isAlreadyCalmRussian =
    Boolean(rawMessage) &&
    humanized?.code === "UNKNOWN_ERROR" &&
    /[А-Яа-яЁё]/.test(rawMessage) &&
    !/[A-Za-z]{3,}/.test(rawMessage);
  const displayMessage = isExpired && (!rawMessage || humanized?.code === "ROUTE_EXPIRED")
    ? ERROR_CATALOG.ROUTE_EXPIRED.description
    : isAlreadyCalmRussian
      ? rawMessage
      : humanized
        ? humanized.description
        : copy.routes.unavailableFallback;
  const rawDetail = isAlreadyCalmRussian ? "" : rawMessage;
  const logMessage = conflictText ? `${conflictText}\n${displayMessage}` : displayMessage;

  const finalizeRefresh = async () => {
    await onRefreshRoutes?.();
    await onRefreshState?.();
    const provider = banner.provider.toLowerCase() as ProviderId;
    if (ALL_PROVIDERS.includes(provider)) {
      await onAuditRefresh?.(provider);
    }
    onToast?.(
      copy.routes.disableModal.toastDirectTitle,
      copy.routes.disableModal.toastDirectText,
      "info",
    );
    onDismiss();
  };

  const handleRefreshExpiredSub = async () => {
    if (refreshingSub || !banner.route_id?.trim()) return;
    setRefreshingSub(true);
    try {
      await refreshExpiredRouteAndSync({
        routeId: banner.route_id,
        provider: banner.provider,
        hideIpMode,
        onRefreshRoutes,
        onRefreshState,
        onAuditRefresh,
        onToast,
        onRecovered: onDismiss,
      });
    } finally {
      setRefreshingSub(false);
    }
  };

  const handleQuickSwitchDirect = async (allowProfileReset = false) => {
    setSwitching(true);
    try {
      const outcome = await switchUnavailableBannerToDirect(banner, routesSnapshot, {
        allowProfileReset,
      });
      if (outcome === "needs_profile_confirmation") {
        setConfirmProfileReset(true);
        return;
      }
      setConfirmProfileReset(false);
      await finalizeRefresh();
    } catch (err: unknown) {
      onToast?.(copy.routes.toast.boundError, humanizeErrorText(err, { hideIpMode }), "error");
    } finally {
      setSwitching(false);
    }
  };

  const pCopy = copy.routes.profileResetModal;

  return (
    <>
      <Banner
        tone="danger"
        role="alert"
        title={title}
        action={
          <div className="zs-banner__actions">
            {showDirectSwitch && (
              <Button
                size="sm"
                variant="primary"
                disabled={switching}
                onClick={() => void handleQuickSwitchDirect(false)}
              >
                {switching ? copy.routes.disableModal.busy : copy.routes.switchToDirect}
              </Button>
            )}
            {canKeepExpiredIp ? (
              <>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() =>
                    void openZastavaBot(banner.route_id, {
                      tier: matchedRoute?.tier,
                      keepIp: !isVpnRoute(banner.route_id),
                    })
                  }
                >
                  {overviewCopy.banner.expiringKey.keepIpRenew}
                </Button>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={refreshingSub}
                  onClick={() => void handleRefreshExpiredSub()}
                >
                  {refreshingSub
                    ? overviewCopy.banner.expiringKey.refreshingSub
                    : overviewCopy.banner.expiringKey.refreshSub}
                </Button>
              </>
            ) : (
              <Button size="sm" variant={showDirectSwitch ? "secondary" : "primary"} onClick={onOpenConnect}>
                {copy.routes.openConnect}
              </Button>
            )}
            <CopyErrorLogButton title={title} message={logMessage} variant="secondary" />
            <Button size="sm" variant="quiet" onClick={onDismiss}>
              {dismissLabel}
            </Button>
          </div>
        }
      >
        {conflictText ? (
          <>
            <span>{conflictText}</span>
            {displayMessage ? <div className="zs-v3-alert-error">{displayMessage}</div> : null}
          </>
        ) : (
          displayMessage
        )}
        {rawDetail ? <ErrorDetailsSpoiler rawDetail={rawDetail} hideIpMode={hideIpMode} title={title} /> : null}
      </Banner>

      <ConfirmModal
        open={confirmProfileReset}
        title={pCopy.title}
        confirmLabel={pCopy.confirm}
        cancelLabel={pCopy.cancel}
        busy={switching}
        busyLabel={pCopy.busy}
        onConfirm={() => void handleQuickSwitchDirect(true)}
        onCancel={() => setConfirmProfileReset(false)}
      >
        {pCopy.text}
      </ConfirmModal>
    </>
  );
}
