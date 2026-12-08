import { useEffect, useRef } from "react";
import type { Dispatch, SetStateAction } from "react";
import type { CleanRoomTab } from "../features/clean-room";
import type { ShowToast } from "../shared/hooks";
import type { RouteRecoveredPayload, RouteUnavailablePayload, ShutdownProgressPayload } from "../types";
import {
  getHideIpMode,
  onDeepLink,
  onGuardRecoveredToTrusted,
  onOpenPaymentCheck,
  onRouteRecovered,
  onRouteUnavailable,
  onShutdownProgress,
  takePendingDeepLink,
} from "../utils/api";
import { formatCountryWithCode } from "../shared/lib/country";
import { onQuitRequested } from "../utils/api/trayPopover";
import { processRouteUnavailableEvent } from "./routeUnavailableToast";

/** Clears `routeUnavailableBanner` when `route://recovered` matches its `route_id` (or no specific id). */
export function applyRouteRecovered(
  prev: RouteUnavailablePayload | null,
  recovered?: RouteRecoveredPayload | null,
): RouteUnavailablePayload | null {
  if (!prev) return null;
  if (!recovered?.route_id || prev.route_id === recovered.route_id) return null;
  return prev;
}

export interface UseAppShellEventsOptions {
  onIncomingDeepLink: (link: string) => void;
  showToast: ShowToast;
  dismissByPrefix?: (prefix: string) => void;
  refreshRoutes: () => Promise<unknown>;
  setRouteUnavailableBanner: Dispatch<SetStateAction<RouteUnavailablePayload | null>>;
  setHideIpPref: Dispatch<SetStateAction<boolean>>;
  setShutdownProgress: Dispatch<SetStateAction<ShutdownProgressPayload | null>>;
  setQuitModalOpen: Dispatch<SetStateAction<boolean>>;
  openCleanRoom: (tab?: CleanRoomTab, step?: number) => void;
}

/** Подписки главного окна на Tauri-события: deep-link, обрывы маршрутов, выход и оплата. */
export function useAppShellEvents({
  onIncomingDeepLink,
  showToast,
  dismissByPrefix,
  refreshRoutes,
  setRouteUnavailableBanner,
  setHideIpPref,
  setShutdownProgress,
  setQuitModalOpen,
  openCleanRoom,
}: UseAppShellEventsOptions): void {
  const routeToastAtRef = useRef<Map<string, number>>(new Map());

  useEffect(() => {
    takePendingDeepLink()
      .then((key) => {
        if (key) onIncomingDeepLink(key);
      })
      .catch((err) => {
        console.warn("Could not check pending deep link:", err);
      });

    let unlisten: (() => void) | undefined;
    onDeepLink((link) => {
      if (link) onIncomingDeepLink(link);
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch((err) => {
        console.warn("Failed to listen for deep link events:", err);
      });

    const onHashChange = () => {
      takePendingDeepLink()
        .then((key) => {
          if (key) onIncomingDeepLink(key);
        })
        .catch(() => {});
    };
    if (typeof window !== "undefined") {
      window.addEventListener("hashchange", onHashChange);
    }

    return () => {
      unlisten?.();
      if (typeof window !== "undefined") {
        window.removeEventListener("hashchange", onHashChange);
      }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    let active = true;
    let unlistenUnavailable: (() => void) | undefined;
    let unlistenRecovered: (() => void) | undefined;
    let unlistenGuardRecovered: (() => void) | undefined;

    onRouteUnavailable((info) => {
      if (!active) return;
      const { scopedInfo, toast } = processRouteUnavailableEvent(info, routeToastAtRef.current);
      setRouteUnavailableBanner(scopedInfo);
      if (toast) {
        showToast(
          toast.title,
          toast.text,
          "error",
          undefined,
          `route-unavailable:${info.route_id}:${info.provider}:${info.reason}`,
        );
      }
      refreshRoutes().catch(() => {});
    })
      .then((fn) => {
        if (active) unlistenUnavailable = fn;
        else fn();
      })
      .catch(() => {});

    onRouteRecovered((info) => {
      if (!active) return;
      setRouteUnavailableBanner((prev) => applyRouteRecovered(prev, info));
      dismissByPrefix?.("route-unavailable:");
      refreshRoutes().catch(() => {});
    })
      .then((fn) => {
        if (active) unlistenRecovered = fn;
        else fn();
      })
      .catch(() => {});

    onGuardRecoveredToTrusted((info) => {
      if (!active) return;
      const country = formatCountryWithCode(info.country);
      const text = country
        ? `Доверенный выход (${country}) снова активен — доступ открыт.`
        : "Доверенный выход снова активен — доступ открыт.";
      showToast("VPN вернулся — можно работать", text, "success", undefined, "guard-recovered");
      refreshRoutes().catch(() => {});
    })
      .then((fn) => {
        if (active) unlistenGuardRecovered = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      unlistenUnavailable?.();
      unlistenRecovered?.();
      unlistenGuardRecovered?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;
    let unlistenQuit: (() => void) | undefined;

    getHideIpMode()
      .then((enabled) => {
        if (active) setHideIpPref(enabled);
      })
      .catch(() => {});

    onShutdownProgress((payload) => {
      if (active) setShutdownProgress(payload);
    })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    onQuitRequested(() => {
      if (active) setQuitModalOpen(true);
    })
      .then((fn) => {
        if (active) unlistenQuit = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
      unlistenQuit?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    onOpenPaymentCheck((domain) => {
      if (!active) return;
      openCleanRoom("payment");
      if (domain) {
        showToast("Проверка оплаты", `Домен ${domain} приостановлен для проверки готовности.`, "info");
      }
    })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
}
