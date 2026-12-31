import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { isTauri } from "@tauri-apps/api/core";
import type {
  EnrichedPayload,
  GuardPauseStatus,
  GuardRecoveredPayload,
  InterceptionAction,
  InterceptorResolvedPayload,
  RiskInterceptPayload,
} from "../../types";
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
import { WatchdogMascot, WatchdogPaws } from "../mascot";
import { AlertV51Header } from "./AlertV51Header";
import { AlertInlineConfirm, buildAlertCooldownActions, buildAlertPresentation } from "./alertPresentation";
import { CheckoutAlertView, type CheckoutResolutionAction } from "./CheckoutAlertView";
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

function getQaDemoAlertPayload(): RiskInterceptPayload | undefined {
  if (isTauri() || typeof window === "undefined") return undefined;
  if (new URLSearchParams(window.location.search).get("demo") !== "1") return undefined;
  const nowSec = Math.floor(Date.now() / 1000);
  const ok = (code: string, message: string) => ({ status: "ok" as const, code, message, guide_ref: null });
  return {
    id: "sim-qa-demo",
    provider: "anthropic",
    host: "api.anthropic.com:443",
    ttl_seconds: 60,
    scope: "provider",
    gate_reason: "vpn_dropped",
    is_simulation: true,
    detected_at_ms: Date.now(),
    phase: "ready",
    network_change: {
      old_ip: "185.212.102.40",
      old_country: "NL",
      new_ip: "91.198.174.192",
      new_country: "RU",
    },
    report: {
      provider: "anthropic",
      overall_status: "red",
      trust_score: 18,
      telemetry: {
        ip: "91.198.174.192",
        country_code: "RU",
        asn: 12345,
        org: "Demo ISP",
        timezone: "Europe/Moscow",
        resolved_at: nowSec,
      },
      geo_result: { status: "critical", code: "GEO_HIGH_RISK_RU", message: "Локация RU не поддерживается.", guide_ref: "01-personal-vpn-15min" },
      pinning_result: { status: "warning", code: "PINNED_IP_NOT_CONFIGURED", message: "Адрес изменился.", guide_ref: "01-personal-vpn-15min" },
      travel_result: ok("TRAVEL_NORMAL", "Конфликтов перемещения нет."),
      dnsbl_result: ok("DNSBL_CLEAN", "В спам-базах не числится."),
      dnsbl_clean_count: "4/4 Чисто",
      asn_result: ok("ASN_CLEAN", "Чистая автономная система."),
      ipv6_result: ok("IPV6_SAFE", "Утечек IPv6 нет."),
      timezone_result: ok("TIMEZONE_OK", "Часовой пояс согласован."),
      checks: [],
    },
  };
}

/**
 * Диалог обрыва VPN (окно Tauri alert-popup 500×620 DS v5.1 и оверлей в браузере).
 * Клавиши 1 или Esc — всегда оставить ИИ на паузе до смены сети; 2 — разрешить принудительно.
 */
export function AlertWindow({ initialPayload, hideIpMode: propHideIpMode, onResolved }: AlertWindowProps) {
  const effectiveInitialPayload = initialPayload ?? getQaDemoAlertPayload();
  const [state, dispatch] = useReducer(
    alertReducer,
    effectiveInitialPayload,
    (initial): AlertState =>
      initial ? alertReducer(initialAlertState, { type: "detected", payload: initial }) : initialAlertState,
  );
  const [resolving, setResolving] = useState(false);
  const [demoFeedback, setDemoFeedback] = useState<string | null>(null);
  const [allowError, setAllowError] = useState<string | null>(null);
  const [confirmForce, setConfirmForce] = useState(false);
  const [persistException, setPersistException] = useState(false);
  const [cooldownPrompt, setCooldownPrompt] = useState<CooldownOverrideInfo | null>(null);
  const [stateHideIpMode, setStateHideIpMode] = useState<boolean | null>(null);
  const [recoveryToast, setRecoveryToast] = useState<GuardRecoveredPayload | null>(null);

  const recoveryToastRef = useRef<GuardRecoveredPayload | null>(recoveryToast);
  recoveryToastRef.current = recoveryToast;
  const guardPausedRef = useRef(false);
  const interactionLockRef = useRef(false);
  interactionLockRef.current = confirmForce || resolving || Boolean(cooldownPrompt);
  const popupHiddenRef = useRef(false);
  const hadVisibleContentRef = useRef(false);

  const { payload } = state;
  const currentAlertIdRef = useRef<string | null>(payload?.id ?? null);
  currentAlertIdRef.current = payload?.id ?? null;

  const markPopupHidden = useCallback(() => { popupHiddenRef.current = true; }, []);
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
      } else if (event.type === "enriched" && prevId !== null && prevId === event.payload.id) {
        popupHiddenRef.current = false;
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

  // До получения настройки маскируем IP по умолчанию, чтобы избежать вспышки сырого IP.
  const effectiveHideIpMode = propHideIpMode ?? stateHideIpMode ?? true;

  useEffect(() => {
    if (propHideIpMode !== undefined) return;
    let cancelled = false;
    getHideIpMode().then((hide) => { if (!cancelled) setStateHideIpMode(Boolean(hide)); }).catch(() => {});
    return () => { cancelled = true; };
  }, [propHideIpMode]);

  const dispatchAlertRef = useRef(dispatchAlert);
  dispatchAlertRef.current = dispatchAlert;
  const wakePreloaderIfHiddenRef = useRef(wakePreloaderIfHidden);
  wakePreloaderIfHiddenRef.current = wakePreloaderIfHidden;

  useEffect(() => {
    const unlistenFns: Array<() => void> = [];
    let cancelled = false;
    const safeCallUnlisten = (u: () => void | Promise<void>) => {
      try { void Promise.resolve(u()).catch(() => {}); } catch { /* webview already closed */ }
    };
    const track = (p: Promise<() => void>) =>
      p.then((u) => { if (cancelled) safeCallUnlisten(u); else unlistenFns.push(u); }).catch(() => {});

    const emitAlert = (event: AlertEvent) => dispatchAlertRef.current(event);
    const applyRiskDetected = (snapshot: RiskInterceptPayload) => {
      if (!snapshot.is_simulation) guardPausedRef.current = false;
      if (guardPausedRef.current && !snapshot.is_simulation) return;
      emitAlert({ type: "detected", payload: snapshot });
    };
    const syncPendingAlert = () => {
      takePendingAlert()
        .then((snap) => { if (!cancelled && snap) applyRiskDetected(snap); })
        .catch((err) => console.error("Failed to take pending alert:", err));
    };
    const syncPauseAndPendingAlert = () => {
      if (interactionLockRef.current) return;
      if (!isTauri()) { syncPendingAlert(); return; }
      getGuardPauseStatus()
        .then((status) => {
          if (cancelled || interactionLockRef.current) return;
          guardPausedRef.current = Boolean(status?.paused);
          if (guardPausedRef.current) { emitAlert({ type: "cleared" }); return; }
          syncPendingAlert();
        })
        .catch(() => { if (!interactionLockRef.current) syncPendingAlert(); });
    };

    if (isTauri()) {
      track(listen<GuardPauseStatusPayload>("guard://pause-status-changed", (event) => {
        if (cancelled) return;
        guardPausedRef.current = Boolean(event.payload?.paused);
        if (guardPausedRef.current) emitAlert({ type: "cleared" });
        if (event.payload?.has_active_risk_alert) syncPauseAndPendingAlert();
      }));
      getGuardPauseStatus()
        .then((status) => {
          if (cancelled) return;
          guardPausedRef.current = Boolean(status?.paused);
          if (guardPausedRef.current) emitAlert({ type: "cleared" });
        })
        .catch(() => {});
      track(listen<RiskInterceptPayload>("interceptor://risk-detected", (event) => {
        if (cancelled) return;
        recoveryToastRef.current = null;
        setRecoveryToast(null);
        applyRiskDetected(event.payload);
      }));
      track(listen<GuardRecoveredPayload>("guard://recovered-to-trusted", (e) => {
        if (cancelled) return;
        recoveryToastRef.current = e.payload;
        popupHiddenRef.current = false;
        setRecoveryToast(e.payload);
        emitAlert({ type: "cleared" });
      }));
      track(listen<InterceptorResolvedPayload | string | null | undefined>("interceptor://resolved", (event) => {
        if (cancelled) return;
        const activeId = currentAlertIdRef.current;
        if (activeId === null) return;
        const p = event.payload;
        const resolvedId = typeof p === "string" ? p || null : p && typeof p === "object" && typeof p.id === "string" && p.id.length > 0 ? p.id : null;
        if (resolvedId === null || resolvedId === activeId) emitAlert({ type: "cleared" });
      }));
      track(listen<EnrichedPayload>("interceptor://enriched", (event) => {
        if (cancelled) return;
        const matchesCurrent = currentAlertIdRef.current !== null && currentAlertIdRef.current === event.payload.id;
        if (guardPausedRef.current && !matchesCurrent) return;
        if (matchesCurrent) guardPausedRef.current = false;
        emitAlert({ type: "enriched", payload: event.payload });
      }));
      track(listen("popup://shown", () => {
        if (cancelled) return;
        popupHiddenRef.current = false;
        if (!recoveryToastRef.current && currentAlertIdRef.current !== null) wakePreloaderIfHiddenRef.current();
      }));
      track(listen("system://wake", () => {
        if (cancelled) return;
        if (typeof window !== "undefined" && typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") {
          window.dispatchEvent(new CustomEvent("zastava:system-wake"));
        }
        syncPauseAndPendingAlert();
      }));
    }

    syncPendingAlert();
    const hasDoc = typeof document !== "undefined";
    const onWakeSync = () => { if (hasDoc && document.visibilityState === "visible") syncPauseAndPendingAlert(); };
    const onMockDetected = (e: Event) => emitAlert({ type: "detected", payload: (e as CustomEvent<RiskInterceptPayload>).detail });
    const onMockEnriched = (e: Event) => emitAlert({ type: "enriched", payload: (e as CustomEvent<EnrichedPayload>).detail });
    window.addEventListener("focus", syncPauseAndPendingAlert);
    if (hasDoc) document.addEventListener("visibilitychange", onWakeSync);
    window.addEventListener(MOCK_ALERT_DETECTED_EVENT, onMockDetected);
    window.addEventListener(MOCK_ALERT_ENRICHED_EVENT, onMockEnriched);

    return () => {
      cancelled = true;
      const toUnlisten = unlistenFns.splice(0, unlistenFns.length);
      toUnlisten.forEach(safeCallUnlisten);
      window.removeEventListener("focus", syncPauseAndPendingAlert);
      if (hasDoc) document.removeEventListener("visibilitychange", onWakeSync);
      window.removeEventListener(MOCK_ALERT_DETECTED_EVENT, onMockDetected);
      window.removeEventListener(MOCK_ALERT_ENRICHED_EVENT, onMockEnriched);
    };
  }, []);

  const dismissRecoveryToast = useCallback(() => {
    if (isTauri()) { popupHiddenRef.current = true; void Promise.resolve(hideAlertPopup()).catch(() => {}); }
    recoveryToastRef.current = null;
    setRecoveryToast(null);
    onResolved?.();
  }, [onResolved]);

  const hasVisibleContent = Boolean(recoveryToast || (payload && !preloaderTimedOutHidden));
  useEffect(() => {
    if (!isTauri()) return;
    if (hasVisibleContent) { hadVisibleContentRef.current = true; popupHiddenRef.current = false; return; }
    const wasVisible = hadVisibleContentRef.current;
    hadVisibleContentRef.current = false;
    if (preloaderTimedOutHidden) { popupHiddenRef.current = true; return; }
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
          onResolved?.(action);
          setResolving(false);
          return;
        }
        setDemoFeedback(action === "AllowSession" ? copy.feedbackAllow : copy.feedbackDefault);
        setTimeout(async () => {
          try { await resolveInterception(payload.id, action, payload.provider, "simulation"); }
          catch (err) { console.error("Failed to resolve demo interception:", err); }
          finally { onResolved?.(action); setResolving(false); }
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
          if (payload.id) await resolveInterception("", action, payload.provider, payload.scope, false).catch(() => false);
          guardPausedRef.current = true;
          dispatchAlert({ type: "cleared" });
          onResolved?.(action);
        }
      } finally {
        setResolving(false);
      }
    },
    [resolving, isDemo, payload, allowEnabled, persistException, onResolved, dispatchAlert],
  );

  const handleTimeout = useCallback(() => {
    if (!payload) return;
    if (isDemo) {
      resolveInterception(payload.id, "BlockUntilNetworkChange", payload.provider, "simulation").catch(() => {});
      onResolved?.("BlockUntilNetworkChange");
    } else {
      void handleAction("BlockUntilNetworkChange");
    }
  }, [isDemo, payload, onResolved, handleAction]);

  const handleClose = () => {
    void handleAction("BlockUntilNetworkChange", true);
    onResolved?.("BlockUntilNetworkChange");
  };

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (resolving || !payload || preloaderTimedOutHidden || e.key !== "Escape") return;
      e.preventDefault();
      if (cooldownPrompt) { setCooldownPrompt(null); return; }
      void handleAction("BlockUntilNetworkChange", true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [resolving, payload, preloaderTimedOutHidden, cooldownPrompt, handleAction]);

  if (!payload && recoveryToast) {
    return <RecoveryToastView payload={recoveryToast} hideIpMode={effectiveHideIpMode} onDismiss={dismissRecoveryToast} />;
  }
  if (!payload || preloaderTimedOutHidden) return null;

  if (payload.scope === "checkout" || payload.checkout_risk) {
    return <CheckoutAlertView payload={payload} hideIpMode={effectiveHideIpMode} onResolved={(a) => onResolved?.(a)} />;
  }

  const p = buildAlertPresentation(state, payload, effectiveHideIpMode, isDemo, demoFeedback, allowError);
  const locked = resolving || Boolean(demoFeedback);
  const inlineConfirm = confirmForce ? (
    <AlertInlineConfirm
      persistException={persistException}
      locked={locked}
      onTogglePersist={setPersistException}
      onCancel={() => setConfirmForce(false)}
      onConfirm={() => { setConfirmForce(false); void handleAction("AllowSession"); }}
    />
  ) : undefined;
  const cooldownView = cooldownPrompt
    ? buildAlertCooldownActions(cooldownPrompt, resolving, () => setCooldownPrompt(null), () => void handleAction("AllowSession", false, true))
    : null;

  return (
    <section
      className={`za5-alert-dlg za5-ton ${cooldownView ? "is-wrn" : p.toneClass}${preloaderExiting ? " zs-dialog--exiting" : ""}`}
      aria-label="Запросы к ИИ на паузе"
    >
      <AlertV51Header
        title={cooldownView ? cooldownView.title : p.headerTitle}
        subtitle={cooldownView ? cooldownView.text : p.headerSubtitle}
        mood={cooldownView ? "m-ask" : p.mascotMood}
      />
      <div className="za5-db">
        <div className="za5-dpw">
          <WatchdogPaws mood="m-on" />
        </div>
        <Dialog
          key={state.dialogMountKey + reopenSeq}
          className={preloaderExiting ? "za-pop zs-dialog--exiting" : "za-pop"}
          onAnimationEnd={handleDialogAnimationEnd}
          mascot={<WatchdogMascot state={p.detecting ? "scanning" : "alert"} mood={p.mascotMood} size={40} variant="v51" decorative />}
          title={cooldownView ? cooldownView.title : copy.title}
          text={cooldownView ? cooldownView.text : p.text}
          banner={allowError ? <Banner tone="danger" role="alert" title={copy.allowRefused}>{allowError}</Banner> : undefined}
          service={p.service}
          ip={p.currentIpNode}
          country={p.countryNode}
          countryTone={p.detecting && !p.currentCountryCode ? "neutral" : p.highRisk ? "danger" : "warn"}
          previous={p.previousIp ? { ip: p.previousIp, country: p.previousCountry, label: copy.was } : null}
          currentLabel={copy.became}
          unknownCountryLabel={copy.unknownCountry}
          demo={isDemo}
          seconds={ttl}
          hotkeys={!confirmForce && !cooldownPrompt}
          onTimeout={handleTimeout}
          onClose={cooldownPrompt ? () => setCooldownPrompt(null) : handleClose}
          closeLabel={copy.closeLabel}
          inlineConfirm={cooldownPrompt ? undefined : inlineConfirm}
          details={p.rawDetailLines ? <ErrorDetailsSpoiler rawDetail={p.rawDetailLines} hideIpMode={effectiveHideIpMode} title={copy.title} /> : undefined}
          footerNote={<span>Esc: оставить на паузе</span>}
          secondaryDisabledNote={p.detecting ? copy.secondaryDisabledNote : undefined}
          actions={
            cooldownView
              ? cooldownView.actions
              : [
                  { label: copy.block, disabled: locked, onSelect: () => handleAction("BlockUntilNetworkChange") },
                  {
                    label: copy.allow,
                    variant: p.highRisk ? "danger" : "secondary",
                    disabled: locked || !allowEnabled,
                    onSelect: () => { if (p.highRisk) setConfirmForce(true); else void handleAction("AllowSession"); },
                  },
                ]
          }
        />
      </div>
    </section>
  );
}

/** Страница окна alert-popup: DS v5.1 Dialog на прозрачном фоне с полем под тень. */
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
