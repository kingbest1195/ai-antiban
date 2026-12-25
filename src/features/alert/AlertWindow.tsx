import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { isTauri } from "@tauri-apps/api/core";
import type { EnrichedPayload, GuardPauseStatus, GuardRecoveredPayload, InterceptionAction, InterceptorResolvedPayload, RiskInterceptPayload } from "../../types";
import {
  MOCK_ALERT_DETECTED_EVENT,
  MOCK_ALERT_ENRICHED_EVENT,
  getGuardPauseStatus,
  getHideIpMode,
  hideAlertPopup,
  resolveInterception,
  takePendingAlert,
} from "../../utils/api";
import { Banner, Dialog } from "../../ui";
import { alertReducer, allowErrorText, canAllow, classifyAllowError, initialAlertState } from "./alertState";
import type { AlertEvent, AlertState } from "./alertState";
import { alertDialog as copy } from "../../shared/copy/ru";
import { ErrorDetailsSpoiler, type CooldownOverrideInfo, parseCooldownOverrideError } from "../../shared/errors";
import { WatchdogMascot } from "../mascot";
import { AlertInlineConfirm, buildAlertCooldownActions, buildAlertPresentation } from "./alertPresentation";
import { CheckoutAlertView } from "./CheckoutAlertView";
import type { CheckoutResolutionAction } from "./CheckoutAlertView";
import { RecoveryToastView } from "./RecoveryToastView";
import { usePreloaderTimeout } from "./usePreloaderTimeout";
import "./alert.css";

type GuardPauseStatusPayload = GuardPauseStatus & { has_active_risk_alert?: boolean };

export type AlertResolutionAction = InterceptionAction | CheckoutResolutionAction;

export interface AlertWindowProps {
  initialPayload?: RiskInterceptPayload;
  hideIpMode?: boolean;
  onResolved?: (action?: AlertResolutionAction) => void;
}

/**
 * Диалог обрыва VPN (окно Tauri alert-popup и оверлей в браузере).
 * Клавиши совпадают с кнопками: 1 или Esc — держать на паузе до смены сети, 2 — разрешить принудительно.
 */
export function AlertWindow({ initialPayload, hideIpMode: propHideIpMode, onResolved }: AlertWindowProps) {
  const [state, dispatch] = useReducer(
    alertReducer,
    initialPayload,
    (initial): AlertState =>
      initial ? alertReducer(initialAlertState, { type: "detected", payload: initial }) : initialAlertState,
  );
  const [resolving, setResolving] = useState<boolean>(false);
  const [demoFeedback, setDemoFeedback] = useState<string | null>(null);
  const [allowError, setAllowError] = useState<string | null>(null);
  const [confirmForce, setConfirmForce] = useState<boolean>(false);
  const [persistException, setPersistException] = useState<boolean>(false);
  const [cooldownPrompt, setCooldownPrompt] = useState<CooldownOverrideInfo | null>(null);
  const [stateHideIpMode, setStateHideIpMode] = useState<boolean | null>(null);
  const [recoveryToast, setRecoveryToast] = useState<GuardRecoveredPayload | null>(null);
  const recoveryToastRef = useRef<GuardRecoveredPayload | null>(recoveryToast);
  recoveryToastRef.current = recoveryToast;
  const guardPausedRef = useRef<boolean>(false);
  const interactionLockRef = useRef<boolean>(false);
  interactionLockRef.current = confirmForce || resolving || Boolean(cooldownPrompt);
  const popupHiddenRef = useRef<boolean>(false);
  const hadVisibleContentRef = useRef<boolean>(false);

  const { payload } = state;
  const currentAlertIdRef = useRef<string | null>(payload?.id ?? null);
  currentAlertIdRef.current = payload?.id ?? null;

  const markPopupHidden = useCallback(() => {
    popupHiddenRef.current = true;
  }, []);

  const {
    preloaderExiting,
    preloaderTimedOutHidden,
    reopenSeq,
    wakePreloaderIfHidden,
    syncPreloaderOnEvent,
    handleDialogAnimationEnd,
  } = usePreloaderTimeout({ payload, onHidePopup: markPopupHidden });

  const dispatchAlert = useCallback(
    (event: AlertEvent) => {
      const prevId = currentAlertIdRef.current;
      if (event.type === "detected") {
        currentAlertIdRef.current = event.payload.id;
        popupHiddenRef.current = false;
      } else if (event.type === "enriched") {
        if (prevId !== null && prevId === event.payload.id) {
          popupHiddenRef.current = false;
        }
      } else if (event.type === "cleared") {
        currentAlertIdRef.current = null;
        dispatch(event);
        syncPreloaderOnEvent(event, prevId);
        return;
      }
      syncPreloaderOnEvent(event, prevId);
      dispatch(event);
    },
    [syncPreloaderOnEvent],
  );
  // Пока fetchAppState() не вернул настройку, маскируем IP по умолчанию, чтобы не было вспышки сырого IP.
  const effectiveHideIpMode = propHideIpMode ?? stateHideIpMode ?? true;

  useEffect(() => {
    if (propHideIpMode !== undefined) return;
    let cancelled = false;
    getHideIpMode()
      .then((hide) => {
        if (!cancelled) setStateHideIpMode(Boolean(hide));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [propHideIpMode]);

  useEffect(() => {
    let unlistenFns: Array<() => void> = [];
    let cancelled = false;
    const track = (p: Promise<() => void>) =>
      p.then((unlisten) => {
        if (cancelled) unlisten();
        else unlistenFns.push(unlisten);
      });

    const applyRiskDetected = (snapshot: RiskInterceptPayload) => {
      if (!snapshot.is_simulation) {
        guardPausedRef.current = false;
      }
      if (guardPausedRef.current && !snapshot.is_simulation) {
        return;
      }
      dispatchAlert({ type: "detected", payload: snapshot });
    };

    const syncPendingAlert = () => {
      takePendingAlert()
        .then((snapshot) => {
          if (cancelled || !snapshot) return;
          applyRiskDetected(snapshot);
        })
        .catch((err) => console.error("Failed to take pending alert:", err));
    };

    const syncPauseAndPendingAlert = () => {
      if (interactionLockRef.current) return;
      if (!isTauri()) {
        syncPendingAlert();
        return;
      }
      getGuardPauseStatus()
        .then((status) => {
          if (cancelled || interactionLockRef.current) return;
          guardPausedRef.current = Boolean(status?.paused);
          if (guardPausedRef.current) {
            dispatchAlert({ type: "cleared" });
            return;
          }
          syncPendingAlert();
        })
        .catch(() => {
          if (!interactionLockRef.current) syncPendingAlert();
        });
    };

    if (isTauri()) {
      track(listen<GuardPauseStatusPayload>("guard://pause-status-changed", (event) => {
        const paused = Boolean(event.payload?.paused);
        guardPausedRef.current = paused;
        if (paused) dispatchAlert({ type: "cleared" });
        if (event.payload?.has_active_risk_alert) syncPauseAndPendingAlert();
      }));
      getGuardPauseStatus()
        .then((status) => {
          if (cancelled) return;
          guardPausedRef.current = Boolean(status?.paused);
          if (guardPausedRef.current) dispatchAlert({ type: "cleared" });
        })
        .catch(() => {});
      track(listen<RiskInterceptPayload>("interceptor://risk-detected", (event) => {
        recoveryToastRef.current = null;
        setRecoveryToast(null);
        applyRiskDetected(event.payload);
      }));
      track(listen<GuardRecoveredPayload>("guard://recovered-to-trusted", (e) => {
        recoveryToastRef.current = e.payload;
        popupHiddenRef.current = false;
        setRecoveryToast(e.payload);
        dispatchAlert({ type: "cleared" });
      }));
      track(listen<InterceptorResolvedPayload | string | null | undefined>("interceptor://resolved", (event) => {
        const activeId = currentAlertIdRef.current;
        if (activeId === null) return;
        const p = event.payload;
        const resolvedId = typeof p === "string" ? p || null : p && typeof p === "object" && typeof p.id === "string" && p.id.length > 0 ? p.id : null;
        if (resolvedId === null || resolvedId === activeId) dispatchAlert({ type: "cleared" });
      }));
      track(listen<EnrichedPayload>("interceptor://enriched", (event) => {
        const matchesCurrentAlert = currentAlertIdRef.current !== null && currentAlertIdRef.current === event.payload.id;
        if (guardPausedRef.current && !matchesCurrentAlert) return;
        if (matchesCurrentAlert) guardPausedRef.current = false;
        dispatchAlert({ type: "enriched", payload: event.payload });
      }));
      track(listen("popup://shown", () => {
        popupHiddenRef.current = false;
        if (!recoveryToastRef.current && currentAlertIdRef.current !== null) wakePreloaderIfHidden();
      }));
      track(listen("system://wake", () => {
        if (typeof window !== "undefined" && typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
          window.dispatchEvent(new CustomEvent("zastava:system-wake"));
        }
        syncPauseAndPendingAlert();
      }));
    }

    // Холодный старт окна и пробуждение скрытого WebView при показе: берём актуальный снимок у бэкенда.
    syncPendingAlert();
    const hasDoc = typeof document !== "undefined";
    const onWakeSync = () => {
      if (hasDoc && document.visibilityState === "visible") syncPauseAndPendingAlert();
    };
    window.addEventListener("focus", syncPauseAndPendingAlert);
    if (hasDoc) document.addEventListener("visibilitychange", onWakeSync);

    // Мок в браузере (без Tauri): те же события, что шлёт бэкенд.
    const onMockDetected = (e: Event) =>
      dispatchAlert({ type: "detected", payload: (e as CustomEvent<RiskInterceptPayload>).detail });
    const onMockEnriched = (e: Event) =>
      dispatchAlert({ type: "enriched", payload: (e as CustomEvent<EnrichedPayload>).detail });
    window.addEventListener(MOCK_ALERT_DETECTED_EVENT, onMockDetected);
    window.addEventListener(MOCK_ALERT_ENRICHED_EVENT, onMockEnriched);

    return () => {
      cancelled = true;
      unlistenFns.forEach((u) => u());
      unlistenFns = [];
      window.removeEventListener("focus", syncPauseAndPendingAlert);
      if (hasDoc) document.removeEventListener("visibilitychange", onWakeSync);
      window.removeEventListener(MOCK_ALERT_DETECTED_EVENT, onMockDetected);
      window.removeEventListener(MOCK_ALERT_ENRICHED_EVENT, onMockEnriched);
    };
  }, [dispatchAlert, wakePreloaderIfHidden]);

  const dismissRecoveryToast = useCallback(() => {
    if (isTauri()) {
      popupHiddenRef.current = true;
      void Promise.resolve(hideAlertPopup()).catch(() => {});
    }
    recoveryToastRef.current = null;
    setRecoveryToast(null);
    onResolved?.();
  }, [onResolved]);

  const hasVisibleContent = Boolean(recoveryToast || (payload && !preloaderTimedOutHidden));

  useEffect(() => {
    if (!isTauri()) return;
    if (hasVisibleContent) {
      hadVisibleContentRef.current = true;
      popupHiddenRef.current = false;
      return;
    }
    const wasVisible = hadVisibleContentRef.current;
    hadVisibleContentRef.current = false;
    if (preloaderTimedOutHidden) {
      popupHiddenRef.current = true;
      return;
    }
    if (!wasVisible || popupHiddenRef.current) return;
    popupHiddenRef.current = true;
    void Promise.resolve(hideAlertPopup()).catch(() => {});
  }, [hasVisibleContent, preloaderTimedOutHidden]);
  useEffect(() => {
    setAllowError(null);
    setDemoFeedback(null);
    setConfirmForce(false);
    setPersistException(false);
    setCooldownPrompt(null);
  }, [state.generation]);

  const isDemo = Boolean(payload && (payload.is_simulation || payload.id.startsWith("sim-")));
  const ttl = payload?.ttl_seconds || 60;
  const allowEnabled = canAllow(state);

  const handleAction = useCallback(
    async (action: InterceptionAction, immediate = false, confirmCooldownOverride = false) => {
      if (resolving || !payload) return;
      if (action === "AllowSession" && !allowEnabled) return;
      setResolving(true);
      setAllowError(null);

      if (isDemo) {
        if (immediate) {
          try { await resolveInterception(payload.id, action, payload.provider, "simulation"); } catch (_) {}
          if (onResolved) onResolved(action);
          setResolving(false);
          return;
        }
        setDemoFeedback(action === "AllowSession" ? copy.feedbackAllow : copy.feedbackDefault);
        setTimeout(async () => {
          try { await resolveInterception(payload.id, action, payload.provider, "simulation"); }
          catch (err) { console.error("Failed to resolve demo interception:", err); }
          finally { if (onResolved) onResolved(action); setResolving(false); }
        }, 900);
        return;
      }

      try {
        const persist = action === "AllowSession" ? persistException : false;
        const applied = confirmCooldownOverride
          ? await resolveInterception(payload.id, action, payload.provider, payload.scope, persist, true)
          : await resolveInterception(payload.id, action, payload.provider, payload.scope, persist);
        if (action === "BlockUntilNetworkChange") {
          if (!applied && payload.id) {
            await resolveInterception("", action, payload.provider, payload.scope, false).catch(() => false);
          }
          guardPausedRef.current = true;
          dispatchAlert({ type: "cleared" });
        } else if (action === "AllowSession") {
          setCooldownPrompt(null);
          dispatchAlert({ type: "cleared" });
        }
        onResolved?.(action);
      } catch (err) {
        console.error("Failed to resolve interception:", err);
        if (action === "AllowSession") {
          const cooldown = parseCooldownOverrideError(err);
          if (cooldown) { setCooldownPrompt(cooldown); return; }
          setCooldownPrompt(null);
          setAllowError(allowErrorText(classifyAllowError(err)));
        } else {
          if (action === "BlockUntilNetworkChange") {
            if (payload.id) await resolveInterception("", action, payload.provider, payload.scope, false).catch(() => false);
            guardPausedRef.current = true;
            dispatchAlert({ type: "cleared" });
          }
          onResolved?.(action);
        }
      } finally {
        setResolving(false);
      }
    },
    [resolving, isDemo, payload, allowEnabled, persistException, onResolved, dispatchAlert],
  );

  // Таймер дошёл до нуля: блокируем до смены сети.
  const handleTimeout = useCallback(() => {
    if (!payload) return;
    if (isDemo) {
      resolveInterception(payload.id, "BlockUntilNetworkChange", payload.provider, "simulation").catch(() => {});
      if (onResolved) onResolved("BlockUntilNetworkChange");
    } else {
      handleAction("BlockUntilNetworkChange");
    }
  }, [isDemo, payload, onResolved, handleAction]);

  const handleClose = () => {
    handleAction("BlockUntilNetworkChange", true);
    if (onResolved) onResolved("BlockUntilNetworkChange");
  };

  // Esc — то же, что закрытие окна. Клавиши 1, 2 обрабатывает сам Dialog.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (resolving || !payload || preloaderTimedOutHidden || e.key !== "Escape") return;
      e.preventDefault();
      if (cooldownPrompt) { setCooldownPrompt(null); return; }
      handleAction("BlockUntilNetworkChange", true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [resolving, payload, preloaderTimedOutHidden, cooldownPrompt, handleAction]);

  // До первого события нечего показывать: ни демо-данных, ни пустого диалога.
  if (!payload && recoveryToast) {
    return <RecoveryToastView payload={recoveryToast} hideIpMode={effectiveHideIpMode} onDismiss={dismissRecoveryToast} />;
  }
  if (!payload || preloaderTimedOutHidden) return null;

  if (payload.scope === "checkout" || payload.checkout_risk) {
    return (
      <CheckoutAlertView
        payload={payload}
        hideIpMode={effectiveHideIpMode}
        onResolved={(action) => onResolved?.(action)}
      />
    );
  }

  const {
    detecting,
    highRisk,
    previousIp,
    previousCountry,
    currentIpNode,
    currentCountryCode,
    countryNode,
    service,
    text,
    rawDetailLines,
  } = buildAlertPresentation(state, payload, effectiveHideIpMode, isDemo, demoFeedback, allowError);

  const locked = resolving || Boolean(demoFeedback);
  const inlineConfirm = confirmForce ? (
    <AlertInlineConfirm
      persistException={persistException}
      locked={locked}
      onTogglePersist={setPersistException}
      onCancel={() => setConfirmForce(false)}
      onConfirm={() => {
        setConfirmForce(false);
        void handleAction("AllowSession");
      }}
    />
  ) : undefined;
  const dialogMountKey = state.dialogMountKey + reopenSeq;

  const cooldownView = cooldownPrompt
    ? buildAlertCooldownActions(
        cooldownPrompt,
        resolving,
        () => setCooldownPrompt(null),
        () => void handleAction("AllowSession", false, true),
      )
    : null;

  return (
    <Dialog
      key={dialogMountKey}
      className={preloaderExiting ? "za-pop zs-dialog--exiting" : "za-pop"}
      onAnimationEnd={handleDialogAnimationEnd}
      mascot={<WatchdogMascot state={detecting ? "scanning" : "alert"} reactions={detecting ? ["scan"] : highRisk ? ["alert"] : ["warn"]} size={40} variant="v4" decorative />}
      title={cooldownView ? cooldownView.title : copy.title}
      text={cooldownView ? cooldownView.text : text}
      banner={
        allowError ? (
          <Banner tone="danger" role="alert" title={copy.allowRefused}>
            {allowError}
          </Banner>
        ) : undefined
      }
      service={service}
      ip={currentIpNode}
      country={countryNode}
      countryTone={detecting && !currentCountryCode ? "neutral" : highRisk ? "danger" : "warn"}
      previous={previousIp ? { ip: previousIp, country: previousCountry, label: copy.was } : null}
      currentLabel={copy.became}
      unknownCountryLabel={copy.unknownCountry}
      demo={isDemo}
      seconds={ttl}
      hotkeys={!confirmForce && !cooldownPrompt}
      onTimeout={handleTimeout}
      onClose={cooldownPrompt ? () => setCooldownPrompt(null) : handleClose}
      closeLabel={copy.closeLabel}
      inlineConfirm={cooldownPrompt ? undefined : inlineConfirm}
      details={rawDetailLines ? <ErrorDetailsSpoiler rawDetail={rawDetailLines} hideIpMode={effectiveHideIpMode} title={copy.title} /> : undefined}
      footerNote={<><span>Esc — закрыть, запросы останутся на паузе</span><span>{service}</span></>}
      secondaryDisabledNote={detecting ? copy.secondaryDisabledNote : undefined}
      actions={
        cooldownView
          ? cooldownView.actions
          : [
              { label: copy.block, disabled: locked, onSelect: () => handleAction("BlockUntilNetworkChange") },
              {
                label: copy.allow,
                variant: highRisk ? "danger" : "secondary",
                disabled: locked || !allowEnabled,
                onSelect: () => { if (highRisk) setConfirmForce(true); else void handleAction("AllowSession"); },
              },
            ]
      }
    />
  );
}

/** Страница окна alert-popup: Dialog на прозрачном фоне с полем под тень. */
export function AlertWindowPage() {
  return (
    <div className="zs-root zs-alert-win">
      <AlertWindow />
    </div>
  );
}

/** Оверлей поверх страницы для превью в браузере (без Tauri). */
export function AlertOverlay({ initialPayload, hideIpMode, onResolved }: AlertWindowProps) {
  return (
    <div className="zs-root zs-alert-overlay">
      <AlertWindow initialPayload={initialPayload} hideIpMode={hideIpMode} onResolved={onResolved} />
    </div>
  );
}
