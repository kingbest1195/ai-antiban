import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import type { ReactNode } from "react";
import { listen } from "@tauri-apps/api/event";
import { isTauri } from "@tauri-apps/api/core";
import type { EnrichedPayload, GuardPauseStatus, GuardRecoveredPayload, InterceptionAction, RiskInterceptPayload } from "../../types";
import {
  MOCK_ALERT_DETECTED_EVENT,
  MOCK_ALERT_ENRICHED_EVENT,
  getGuardPauseStatus,
  getHideIpMode,
  resolveInterception,
  takePendingAlert,
} from "../../utils/api";
import { formatIp, maskIpsInText } from "../../shared/lib/format";
import { Banner, Button, Dialog } from "../../ui";
import {
  alertReducer,
  allowErrorText,
  canAllow,
  classifyAllowError,
  formatAffectedServices,
  initialAlertState,
  isDetecting,
  isFailed,
  isHighRiskAlert,
} from "./alertState";
import type { AlertEvent, AlertState } from "./alertState";
import { alertDialog as copy, providers as providerCopy } from "../../shared/copy/ru";
import { formatCountryWithCode } from "../../shared/lib/country";
import { ErrorDetailsSpoiler } from "../../shared/errors";
import { WatchdogMascot } from "../mascot";
import { CheckoutAlertView } from "./CheckoutAlertView";
import type { CheckoutResolutionAction } from "./CheckoutAlertView";
import { RecoveryToastView } from "./RecoveryToastView";
import { isRedundantAlertReason, sanitizeGateReason } from "./alertReason";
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
  const [stateHideIpMode, setStateHideIpMode] = useState<boolean | null>(null);
  const [openSeq, setOpenSeq] = useState(0);
  const [recoveryToast, setRecoveryToast] = useState<GuardRecoveredPayload | null>(null);
  const guardPausedRef = useRef<boolean>(false);
  const interactionLockRef = useRef<boolean>(false);
  interactionLockRef.current = confirmForce || resolving;

  const { payload } = state;
  const currentAlertIdRef = useRef<string | null>(payload?.id ?? null);
  currentAlertIdRef.current = payload?.id ?? null;
  const dispatchAlert = useCallback((event: AlertEvent) => {
    if (event.type === "detected") {
      currentAlertIdRef.current = event.payload.id;
    } else if (event.type === "cleared") {
      currentAlertIdRef.current = null;
    }
    dispatch(event);
  }, []);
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
        setRecoveryToast(null);
        applyRiskDetected(event.payload);
      }));
      track(listen<GuardRecoveredPayload>("guard://recovered-to-trusted", (e) => setRecoveryToast(e.payload)));
      track(listen<EnrichedPayload>("interceptor://enriched", (event) => {
        const matchesCurrentAlert = currentAlertIdRef.current !== null && currentAlertIdRef.current === event.payload.id;
        if (guardPausedRef.current && !matchesCurrentAlert) return;
        if (matchesCurrentAlert) guardPausedRef.current = false;
        dispatchAlert({ type: "enriched", payload: event.payload });
      }));
      track(listen("popup://shown", () => setOpenSeq((n) => n + 1)));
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
  }, [dispatchAlert]);

  const dismissRecoveryToast = useCallback(() => {
    setRecoveryToast(null);
    if (isTauri()) {
      import("@tauri-apps/api/window").then(({ getCurrentWindow }) => getCurrentWindow().hide()).catch(() => {});
    }
    onResolved?.();
  }, [onResolved]);
  useEffect(() => {
    setAllowError(null);
    setDemoFeedback(null);
    setConfirmForce(false);
    setPersistException(false);
  }, [state.generation]);

  const isDemo = Boolean(payload && (payload.is_simulation || payload.id.startsWith("sim-")));
  const ttl = payload?.ttl_seconds || 60;
  const allowEnabled = canAllow(state);

  const handleAction = useCallback(
    async (action: InterceptionAction, immediate: boolean = false) => {
      if (resolving || !payload) return;
      if (action === "AllowSession" && !allowEnabled) return;
      setResolving(true);
      setAllowError(null);

      if (isDemo) {
        if (immediate) {
          try {
            await resolveInterception(payload.id, action, payload.provider, "simulation");
          } catch (_) {}
          if (onResolved) onResolved(action);
          setResolving(false);
          return;
        }

        setDemoFeedback(action === "AllowSession" ? copy.feedbackAllow : copy.feedbackDefault);

        setTimeout(async () => {
          try {
            await resolveInterception(payload.id, action, payload.provider, "simulation");
          } catch (err) {
            console.error("Failed to resolve demo interception:", err);
          } finally {
            if (onResolved) onResolved(action);
            setResolving(false);
          }
        }, 900);
        return;
      }

      try {
        const applied = await resolveInterception(
          payload.id,
          action,
          payload.provider,
          payload.scope,
          action === "AllowSession" ? persistException : false,
        );
        if (action === "BlockUntilNetworkChange") {
          if (!applied && payload.id) {
            await resolveInterception("", action, payload.provider, payload.scope, false).catch(() => false);
          }
          guardPausedRef.current = true;
          dispatchAlert({ type: "cleared" });
        } else if (action === "AllowSession") {
          dispatchAlert({ type: "cleared" });
        }
        onResolved?.(action);
      } catch (err) {
        console.error("Failed to resolve interception:", err);
        if (action === "AllowSession") {
          // Бэкенд отказал (алерт устарел или проверка не завершена): окно остаётся, запросы остановлены.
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
      if (resolving || !payload || e.key !== "Escape") return;
      e.preventDefault();
      handleAction("BlockUntilNetworkChange", true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [resolving, payload, handleAction]);

  // До первого события нечего показывать: ни демо-данных, ни пустого диалога.
  if (!payload && recoveryToast) {
    return <RecoveryToastView payload={recoveryToast} hideIpMode={effectiveHideIpMode} onDismiss={dismissRecoveryToast} />;
  }
  if (!payload) return null;

  if (payload.scope === "checkout" || payload.checkout_risk) {
    return (
      <CheckoutAlertView
        payload={payload}
        hideIpMode={effectiveHideIpMode}
        onResolved={(action) => onResolved?.(action)}
      />
    );
  }

  const { report, network_change } = payload;
  const detecting = isDetecting(state);
  const failed = isFailed(state);
  const highRisk = isHighRiskAlert(payload);
  const previousIpRaw = network_change?.old_ip;
  const previousCountry = formatCountryWithCode(network_change?.old_country) || copy.unknownCountry;
  const currentIpRaw = network_change?.new_ip || report?.telemetry?.ip;
  const currentIpNode: ReactNode = currentIpRaw
    ? formatIp(currentIpRaw, effectiveHideIpMode)
    : detecting
      ? <span className="zp-shimmer">{copy.detectingIp}</span>
      : copy.unknownIp;
  const previousIp = previousIpRaw ? formatIp(previousIpRaw, effectiveHideIpMode) : null;
  const currentCountryCode = network_change?.new_country || report?.telemetry?.country_code || null;
  const service = formatAffectedServices(payload, providerCopy);
  const countryNode: ReactNode = currentCountryCode
    ? formatCountryWithCode(currentCountryCode) || currentCountryCode
    : detecting
      ? copy.detectingBadge
      : copy.unknownCountry;

  const reason = isDemo
    ? copy.textDemo
    : previousIp
      ? copy.textDrop
      : currentCountryCode === "RU" || currentCountryCode === "BY"
        ? copy.textRegion
        : copy.textRisk;

  const incomplete = !detecting && !failed && Boolean(report?.incomplete);
  const base = failed ? copy.failedText : detecting ? copy.textDetecting : reason;
  const textBody = incomplete ? `${base} ${copy.textIncomplete}` : base;
  const gateReasonRaw = !failed && !detecting && payload.gate_reason?.trim() ? payload.gate_reason.trim() : null;
  const gateReasonSanitized = gateReasonRaw ? sanitizeGateReason(maskIpsInText(gateReasonRaw, effectiveHideIpMode)) : null;
  const gateReason =
    gateReasonSanitized && !isRedundantAlertReason(gateReasonSanitized, textBody) ? gateReasonSanitized : null;
  const text: ReactNode =
    demoFeedback ??
    (gateReason ? (
      <>
        <span className="zs-alert-reason">
          {copy.gateReasonPrefix} {gateReason}
        </span>
        {textBody}
      </>
    ) : (
      textBody
    ));

  const locked = resolving || Boolean(demoFeedback);
  const rawDetailLines = [
    `provider: ${payload.provider} (${payload.scope})`,
    previousIpRaw ? `prev: ${previousIpRaw} (${network_change?.old_country ?? "?"})` : null,
    currentIpRaw ? `now: ${currentIpRaw} (${currentCountryCode ?? "?"})` : null,
    gateReasonRaw ? `gate: ${gateReasonRaw}` : null,
    allowError ? `error: ${allowError}` : null,
  ].filter(Boolean).join("\n");

  const inlineConfirm = confirmForce ? (
    <>
      <p className="zs-dialog__confirm-text">{copy.confirmForceText}</p>
      <label className="zs-dialog__confirm-text mt-2 flex items-start gap-2 cursor-pointer">
        <input
          type="checkbox"
          checked={persistException}
          disabled={locked}
          onChange={(e) => setPersistException(e.target.checked)}
        />
        <span>{copy.persistExceptionLabel}</span>
      </label>
      <div className="zs-dialog__confirm-actions">
        <Button size="md" onClick={() => setConfirmForce(false)} disabled={locked}>
          {copy.confirmForceCancel}
        </Button>
        <Button
          variant="danger-solid"
          size="md"
          disabled={locked}
          onClick={() => {
            setConfirmForce(false);
            void handleAction("AllowSession");
          }}
        >
          {copy.confirmForceAccept}
        </Button>
      </div>
    </>
  ) : undefined;

  return (
    <Dialog
      key={`${payload.id}:${openSeq}`}
      className="za-pop"
      mascot={<WatchdogMascot state={detecting ? "scanning" : "alert"} reactions={detecting ? ["scan"] : highRisk ? ["alert"] : ["warn"]} size={40} variant="v4" decorative />}
      title={copy.title}
      text={text}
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
      hotkeys={!confirmForce}
      onTimeout={handleTimeout}
      onClose={handleClose}
      closeLabel={copy.closeLabel}
      inlineConfirm={inlineConfirm}
      details={rawDetailLines ? <ErrorDetailsSpoiler rawDetail={rawDetailLines} hideIpMode={effectiveHideIpMode} title={copy.title} /> : undefined}
      footerNote={<><span>Esc — закрыть, запросы останутся на паузе</span><span>{service}</span></>}
      secondaryDisabledNote={detecting ? copy.secondaryDisabledNote : undefined}
      actions={[
        { label: copy.block, disabled: locked, onSelect: () => handleAction("BlockUntilNetworkChange") },
        {
          label: copy.allow,
          variant: highRisk ? "danger" : "secondary",
          disabled: locked || !allowEnabled,
          onSelect: () => {
            if (highRisk) setConfirmForce(true);
            else void handleAction("AllowSession");
          },
        },
      ]}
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
