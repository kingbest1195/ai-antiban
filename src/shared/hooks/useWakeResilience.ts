import { useEffect, useRef } from "react";
import type { MutableRefObject } from "react";
import type { GuardPauseStatus, ProviderId } from "../../types";
import { getGuardPauseStatus, getSysproxyStatus, onSystemWake } from "../../utils/api";
import { notifyQuarantineUpdated } from "../../features/subscription/useQuarantineGuard";
import { FOCUS_REFRESH_MS, shouldRefreshOnFocus } from "./gatewayReports";
import { refreshSharedOsTzStatus } from "./useTimezoneSync";

/** Максимальное время ожидания активного аудита до принудительного сброса при зависании IPC / после сна. */
export const WAKE_INFLIGHT_TIMEOUT_MS = 25_000;
const AGE_TICK_MS = 30_000;
const WATCHDOG_TICK_MS = 5_000;

/** Проверяет, завис ли счётчик активных запросов дольше thresholdMs. */
export function isInFlightStuck(
  inFlightCount: number,
  startedAtMs: number | null,
  nowMs = Date.now(),
  thresholdMs = WAKE_INFLIGHT_TIMEOUT_MS,
): boolean {
  return inFlightCount > 0 && startedAtMs !== null && nowMs - startedAtMs >= thresholdMs;
}

export interface UseWakeResilienceOptions {
  inFlightRef: MutableRefObject<number>;
  inFlightSinceRef: MutableRefObject<number | null>;
  forceResetInFlight: () => void;
  reportAtRef: MutableRefObject<number | null>;
  missingProvidersRef: MutableRefObject<ProviderId[]>;
  runFullAudit: (force?: boolean, silentError?: boolean) => Promise<void>;
  refreshMissingProviders: (providers: ProviderId[]) => Promise<void>;
  refreshState: () => Promise<unknown>;
  refreshRoutes: () => Promise<unknown>;
  setSysproxyActive: (active: boolean) => void;
  setGuardPauseStatus: (status: GuardPauseStatus) => void;
  onTickNow: (nowMs: number) => void;
  refreshQuarantine?: () => Promise<unknown> | void;
  targetTzRef?: MutableRefObject<string | undefined>;
}

function isHidden(): boolean {
  return typeof document !== "undefined" && document.visibilityState === "hidden";
}

function dispatchWindowWakeEvent(): void {
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
    window.dispatchEvent(new CustomEvent("zastava:system-wake"));
  }
}

/**
 * Устойчивость WebView к сну/пробуждению OS и App Nap:
 * - слушает `system://wake`, `focus` и `visibilitychange`;
 * - сбрасывает залипший `inFlight` (>25 с или по `system://wake`);
 * - по `system://wake` синхронизирует state/sysproxy/guard/routes/quarantine/osTz и форсирует аудит мимо `FOCUS_REFRESH_MS`;
 * - приостанавливает 30-секундный таймер возраста, когда вкладка скрыта (`hidden`).
 */
export function useWakeResilience(options: UseWakeResilienceOptions): void {
  const optRef = useRef(options);
  optRef.current = options;

  useEffect(() => {
    let ageTimer: ReturnType<typeof setInterval> | null = null;
    let watchdogTimer: ReturnType<typeof setInterval> | null = null;

    const resetIfStuck = (forceOnWake: boolean) => {
      const o = optRef.current;
      if (
        (forceOnWake && o.inFlightRef.current > 0) ||
        isInFlightStuck(o.inFlightRef.current, o.inFlightSinceRef.current, Date.now())
      ) {
        o.forceResetInFlight();
      }
    };

    const startTimers = () => {
      if (isHidden()) return;
      if (ageTimer === null) {
        ageTimer = setInterval(() => {
          if (!isHidden()) optRef.current.onTickNow(Date.now());
        }, AGE_TICK_MS);
      }
      if (watchdogTimer === null) {
        watchdogTimer = setInterval(() => {
          resetIfStuck(false);
        }, WATCHDOG_TICK_MS);
      }
    };

    const stopTimers = () => {
      if (ageTimer !== null) {
        clearInterval(ageTimer);
        ageTimer = null;
      }
      if (watchdogTimer !== null) {
        clearInterval(watchdogTimer);
        watchdogTimer = null;
      }
    };

    const maybeRefreshOnFocus = () => {
      if (isHidden()) return;
      const o = optRef.current;
      o.onTickNow(Date.now());
      resetIfStuck(false);
      if (o.inFlightRef.current > 0) return;
      const last = o.reportAtRef.current;
      const missing = o.missingProvidersRef.current;
      if (!shouldRefreshOnFocus(last, Date.now(), missing.length > 0)) return;
      if (last == null || Date.now() - last > FOCUS_REFRESH_MS) {
        void o.runFullAudit(false, true);
      } else {
        void o.refreshMissingProviders(missing);
      }
    };

    const handleSystemWake = () => {
      const o = optRef.current;
      o.onTickNow(Date.now());
      resetIfStuck(true);
      dispatchWindowWakeEvent();

      void o.refreshState().catch(() => {});
      void getSysproxyStatus()
        .then((active) => optRef.current.setSysproxyActive(active))
        .catch(() => {});
      void getGuardPauseStatus()
        .then((status) => optRef.current.setGuardPauseStatus(status))
        .catch(() => {});
      void o.refreshRoutes().catch(() => {});
      if (o.refreshQuarantine) {
        void Promise.resolve(o.refreshQuarantine()).catch(() => {});
      }
      notifyQuarantineUpdated();
      void refreshSharedOsTzStatus(o.targetTzRef?.current).catch(() => {});

      // На system://wake обходим 3-минутный cooldown FOCUS_REFRESH_MS и форсируем свежую перепроверку.
      void o.runFullAudit(true, true);
    };

    const onVisibility = () => {
      if (isHidden()) {
        stopTimers();
      } else {
        startTimers();
        maybeRefreshOnFocus();
      }
    };

    startTimers();

    if (typeof window !== "undefined") {
      window.addEventListener("focus", maybeRefreshOnFocus);
    }
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibility);
    }

    let cancelled = false;
    let offWake: (() => void) | undefined;
    void onSystemWake(handleSystemWake)
      .then((un) => {
        if (cancelled) un();
        else offWake = un;
      })
      .catch(() => {});

    return () => {
      cancelled = true;
      stopTimers();
      if (typeof window !== "undefined") {
        window.removeEventListener("focus", maybeRefreshOnFocus);
      }
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
      offWake?.();
    };
  }, []);
}
