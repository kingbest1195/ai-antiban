import { useEffect, useState } from "react";
import type { TunnelStatusDto } from "../../types/tunnel";
import { getTunnelStatus, subscribeTunnelEvents } from "../../utils/api/tunnel";

export interface UseTunnelLiveStatusOptions {
  initialStatus?: TunnelStatusDto | null;
  skipFetch?: boolean;
}

/** Лёгкая подписка на живой статус туннеля (F3) без поллинга и тяжёлых проверок. */
export function useTunnelLiveStatus({
  initialStatus,
  skipFetch = false,
}: UseTunnelLiveStatusOptions = {}): TunnelStatusDto | null {
  const [status, setStatus] = useState<TunnelStatusDto | null>(
    initialStatus ?? null,
  );

  useEffect(() => {
    if (initialStatus !== undefined) {
      setStatus(initialStatus);
      return;
    }
    if (skipFetch) return;

    let active = true;
    let unlisten: (() => void) | null = null;

    getTunnelStatus()
      .then((next) => {
        if (active) setStatus(next);
      })
      .catch(() => {});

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

  return initialStatus !== undefined ? initialStatus : status;
}
