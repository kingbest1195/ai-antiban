import { useCallback, useEffect, useState } from "react";
import type { GatewayStatsSnapshot } from "../../types";
import { getGatewayStats } from "../../utils/api";

/** Счётчики шлюза. Пока активен «Обзор», опрос раз в 2 секунды; при скрытом окне поллинг ставится на паузу. */
export function useGatewayStats(active: boolean) {
  const [gatewayStats, setGatewayStats] = useState<GatewayStatsSnapshot | null>(null);

  const refreshGatewayStats = useCallback(async () => {
    try {
      const stats = await getGatewayStats();
      setGatewayStats(stats);
    } catch (err) {
      console.warn("Could not fetch gateway stats:", err);
    }
  }, []);

  useEffect(() => {
    if (!active) return;

    let interval: ReturnType<typeof setInterval> | null = null;
    const isHidden = () => typeof document !== "undefined" && document.visibilityState === "hidden";

    const stopPolling = () => {
      if (interval !== null) {
        clearInterval(interval);
        interval = null;
      }
    };

    const startPolling = () => {
      stopPolling();
      if (isHidden()) return;
      void refreshGatewayStats();
      interval = setInterval(() => {
        if (!isHidden()) {
          void refreshGatewayStats();
        }
      }, 2000);
    };

    startPolling();

    const onVisibilityChange = () => {
      if (isHidden()) {
        stopPolling();
      } else {
        startPolling();
      }
    };

    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }

    return () => {
      stopPolling();
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
    };
  }, [active, refreshGatewayStats]);

  return { gatewayStats, refreshGatewayStats };
}
