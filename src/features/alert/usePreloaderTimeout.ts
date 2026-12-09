import { useCallback, useEffect, useRef, useState } from "react";
import type { AnimationEvent } from "react";
import { isTauri } from "@tauri-apps/api/core";
import type { RiskInterceptPayload } from "../../types";
import { hideAlertPopup } from "../../utils/api";
import { DETECTING_PRELOADER_TIMEOUT_MS, PRELOADER_EXIT_SAFETY_MS } from "./alertState";
import type { AlertEvent } from "./alertState";

export interface UsePreloaderTimeoutOptions {
  payload: RiskInterceptPayload | null;
  onHidePopup?: () => void;
}

/**
 * Управляет 5-секундным таймаутом визуального прелоадера (`phase === "detecting"`):
 * по истечении 5с запускает exit-анимацию `zp-out` и скрывает окно без отмены аудита;
 * при приходе `ready`/`failed` <= 5с (или во время 240ms ухода) отменяет уход;
 * при позднем `ready`/`failed` после скрытия увеличивает `reopenSeq` для повторного `zp-in`.
 */
export function usePreloaderTimeout({ payload, onHidePopup }: UsePreloaderTimeoutOptions) {
  const [preloaderExiting, setPreloaderExiting] = useState(false);
  const [preloaderTimedOutHidden, setPreloaderTimedOutHidden] = useState(false);
  const [reopenSeq, setReopenSeq] = useState(0);

  const preloaderExitingRef = useRef(false);
  preloaderExitingRef.current = preloaderExiting;
  const preloaderTimedOutHiddenRef = useRef(false);
  preloaderTimedOutHiddenRef.current = preloaderTimedOutHidden;
  const payloadPhaseRef = useRef<RiskInterceptPayload["phase"] | null>(payload?.phase ?? null);
  payloadPhaseRef.current = payload?.phase ?? null;
  const preloaderTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const exitSafetyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const onHidePopupRef = useRef(onHidePopup);
  onHidePopupRef.current = onHidePopup;

  const clearPreloaderTimers = useCallback(() => {
    if (preloaderTimerRef.current !== null) {
      clearTimeout(preloaderTimerRef.current);
      preloaderTimerRef.current = null;
    }
    if (exitSafetyTimerRef.current !== null) {
      clearTimeout(exitSafetyTimerRef.current);
      exitSafetyTimerRef.current = null;
    }
  }, []);

  const cancelPreloaderExit = useCallback(() => {
    clearPreloaderTimers();
    if (preloaderExitingRef.current) {
      preloaderExitingRef.current = false;
      setPreloaderExiting(false);
    }
  }, [clearPreloaderTimers]);

  const wakePreloaderIfHidden = useCallback(() => {
    if (!preloaderTimedOutHiddenRef.current) return;
    preloaderTimedOutHiddenRef.current = false;
    setPreloaderTimedOutHidden(false);
    setReopenSeq((n) => n + 1);
  }, []);

  const finishPreloaderTimeoutHide = useCallback(() => {
    clearPreloaderTimers();
    if (!preloaderExitingRef.current || payloadPhaseRef.current !== "detecting") return;
    preloaderExitingRef.current = false;
    preloaderTimedOutHiddenRef.current = true;
    setPreloaderExiting(false);
    setPreloaderTimedOutHidden(true);
    if (isTauri()) {
      onHidePopupRef.current?.();
      void Promise.resolve(hideAlertPopup()).catch(() => {});
    }
  }, [clearPreloaderTimers]);

  const syncPreloaderOnEvent = useCallback(
    (event: AlertEvent, prevId: string | null) => {
      if (event.type === "detected") {
        if (event.payload.phase !== "detecting" || (prevId !== null && prevId !== event.payload.id)) {
          payloadPhaseRef.current = event.payload.phase;
          cancelPreloaderExit();
          wakePreloaderIfHidden();
        } else if (prevId === null) {
          payloadPhaseRef.current = event.payload.phase;
        }
      } else if (event.type === "enriched") {
        if (prevId !== null && prevId === event.payload.id) {
          payloadPhaseRef.current = event.payload.phase;
          cancelPreloaderExit();
          wakePreloaderIfHidden();
        }
      } else if (event.type === "cleared") {
        payloadPhaseRef.current = null;
        cancelPreloaderExit();
        preloaderTimedOutHiddenRef.current = false;
        setPreloaderTimedOutHidden(false);
      }
    },
    [cancelPreloaderExit, wakePreloaderIfHidden],
  );

  useEffect(() => () => clearPreloaderTimers(), [clearPreloaderTimers]);

  useEffect(() => {
    if (!payload || payload.phase !== "detecting") {
      cancelPreloaderExit();
      if (payload && preloaderTimedOutHidden) {
        wakePreloaderIfHidden();
      }
      return;
    }
    if (preloaderTimedOutHidden || preloaderExitingRef.current) return;
    const timer = setTimeout(() => {
      preloaderTimerRef.current = null;
      if (payloadPhaseRef.current !== "detecting" || preloaderTimedOutHiddenRef.current) return;
      preloaderExitingRef.current = true;
      setPreloaderExiting(true);
      exitSafetyTimerRef.current = setTimeout(() => {
        finishPreloaderTimeoutHide();
      }, PRELOADER_EXIT_SAFETY_MS);
    }, DETECTING_PRELOADER_TIMEOUT_MS);
    preloaderTimerRef.current = timer;
    return () => {
      if (preloaderTimerRef.current === timer) {
        clearTimeout(timer);
        preloaderTimerRef.current = null;
      }
    };
  }, [
    payload,
    payload?.id,
    payload?.phase,
    preloaderTimedOutHidden,
    cancelPreloaderExit,
    wakePreloaderIfHidden,
    finishPreloaderTimeoutHide,
  ]);

  const handleDialogAnimationEnd = useCallback(
    (e: AnimationEvent<HTMLDivElement>) => {
      if (e.target !== e.currentTarget) return;
      if (e.animationName && e.animationName !== "zp-out" && e.animationName !== "zp-out-fade") return;
      finishPreloaderTimeoutHide();
    },
    [finishPreloaderTimeoutHide],
  );

  return {
    preloaderExiting,
    preloaderTimedOutHidden,
    reopenSeq,
    wakePreloaderIfHidden,
    syncPreloaderOnEvent,
    handleDialogAnimationEnd,
  };
}
