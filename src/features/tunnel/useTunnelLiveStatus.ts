import { useEffect, useState } from "react";
import type { TunnelStatusDto } from "../../types/tunnel";
import { getTunnelStatus, subscribeTunnelEvents } from "../../utils/api/tunnel";
import { isWaitingForSysextApproval } from "./tunnelHelpers";

export const TUNNEL_CONFLICT_POLL_MS = 5000;
export const SYSEXT_APPROVAL_POLL_MS = 2500;

export function shouldPollLiveTunnel(
  status: TunnelStatusDto | null | undefined,
  visible: boolean,
  paused: boolean,
): boolean {
  return Boolean(
    visible &&
      !paused &&
      status &&
      status.tunnel_mode === "full_vpn_except_ru" &&
      status.state === "running",
  );
}

export function resolveLiveTunnelPollMs(
  status: TunnelStatusDto | null | undefined,
  visible: boolean,
  paused: boolean,
): number | null {
  if (!shouldPollLiveTunnel(status, visible, paused)) {
    return null;
  }
  return isWaitingForSysextApproval(status)
    ? SYSEXT_APPROVAL_POLL_MS
    : TUNNEL_CONFLICT_POLL_MS;
}

export interface UseSysextAutoConnectOptions {
  status: TunnelStatusDto;
  onAutoConnect: () => void;
}

/** Однократно запускает startTunnel(), как только macos_sysext_enabled переходит false -> true. */
export function useSysextAutoConnect({
  status,
  onAutoConnect,
}: UseSysextAutoConnectOptions): void {
  const [sysextBox] = useState<{
    prevEnabled: boolean | null | undefined;
    fired: boolean;
  }>(() => ({
    prevEnabled: status.macos_sysext_enabled,
    fired: false,
  }));
  const [cbBox] = useState(() => ({ fn: onAutoConnect }));
  cbBox.fn = onAutoConnect;

  useEffect(() => {
    const curr = status.macos_sysext_enabled;
    const prev = sysextBox.prevEnabled;
    sysextBox.prevEnabled = curr;

    if (curr === false) {
      sysextBox.fired = false;
      return;
    }

    if (
      prev === false &&
      curr === true &&
      !sysextBox.fired &&
      status.tunnel_mode === "full_vpn_except_ru" &&
      !status.tun_elevated &&
      status.state !== "starting"
    ) {
      sysextBox.fired = true;
      cbBox.fn();
    }
  }, [
    status.macos_sysext_enabled,
    status.tunnel_mode,
    status.tun_elevated,
    status.state,
    sysextBox,
    cbBox,
  ]);
}

export interface UseTunnelLiveSyncOptions {
  enabled: boolean;
  visible?: boolean;
  paused?: boolean;
  refreshKey?: string | number | boolean;
  status: TunnelStatusDto | null | undefined;
  onRefresh: () => void;
}

/** Обновляет live-данные при показе экрана, фокусе окна и каждые 5с при активном full-VPN туннеле. */
export function useTunnelLiveSync({
  enabled,
  visible = true,
  paused = false,
  refreshKey,
  status,
  onRefresh,
}: UseTunnelLiveSyncOptions): void {
  const [docVisible, setDocVisible] = useState<boolean>(() =>
    typeof document === "undefined" ? true : document.visibilityState !== "hidden",
  );
  const [refreshBox] = useState(() => ({ fn: onRefresh }));
  refreshBox.fn = onRefresh;

  useEffect(() => {
    if (!enabled) return;
    const isDocVisible = () =>
      typeof document === "undefined" || document.visibilityState !== "hidden";

    if (visible && !paused && isDocVisible()) {
      refreshBox.fn();
    }

    const onFocus = () => {
      if (visible && !paused && isDocVisible()) {
        refreshBox.fn();
      }
    };
    const onVisibilityChange = () => {
      const nextVisible = isDocVisible();
      setDocVisible(nextVisible);
      if (nextVisible && visible && !paused) {
        refreshBox.fn();
      }
    };

    const hasWinEvents =
      typeof window !== "undefined" && typeof window.addEventListener === "function";
    const hasDocEvents =
      typeof document !== "undefined" && typeof document.addEventListener === "function";
    if (hasWinEvents) window.addEventListener("focus", onFocus);
    if (hasDocEvents) document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      if (hasWinEvents) window.removeEventListener("focus", onFocus);
      if (hasDocEvents) document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [enabled, visible, paused, refreshKey, refreshBox]);

  const pollMs = resolveLiveTunnelPollMs(status, visible && docVisible, paused);

  useEffect(() => {
    if (!enabled || pollMs === null) {
      return;
    }
    const timer = globalThis.setInterval(() => {
      refreshBox.fn();
    }, pollMs);
    return () => {
      globalThis.clearInterval(timer);
    };
  }, [enabled, pollMs, refreshBox]);
}

export interface UseTunnelLiveStatusOptions {
  initialStatus?: TunnelStatusDto | null;
  skipFetch?: boolean;
  refreshKey?: string | number | boolean;
  paused?: boolean;
}

/** Лёгкая подписка на живой статус туннеля с обновлением при переключении вкладок, фокусе и 5с-поллинге. */
export function useTunnelLiveStatus({
  initialStatus,
  skipFetch = false,
  refreshKey,
  paused = false,
}: UseTunnelLiveStatusOptions = {}): TunnelStatusDto | null {
  const [status, setStatus] = useState<TunnelStatusDto | null>(
    initialStatus ?? null,
  );
  const [mountedBox] = useState(() => ({ active: true }));

  useEffect(() => {
    mountedBox.active = true;
    return () => {
      mountedBox.active = false;
    };
  }, [mountedBox]);

  useEffect(() => {
    if (initialStatus !== undefined) {
      setStatus(initialStatus);
      return;
    }
    if (skipFetch) return;

    let active = true;
    let unlisten: (() => void) | null = null;

    subscribeTunnelEvents({
      onStatusChanged: (next) => {
        if (active) setStatus(next);
      },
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
  }, [initialStatus, skipFetch]);

  useTunnelLiveSync({
    enabled: initialStatus === undefined && !skipFetch,
    visible: true,
    paused,
    refreshKey,
    status,
    onRefresh: () => {
      void getTunnelStatus()
        .then((next) => {
          if (mountedBox.active) setStatus(next);
        })
        .catch(() => {});
    },
  });

  return initialStatus !== undefined ? initialStatus : status;
}
