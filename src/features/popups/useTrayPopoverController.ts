import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { isTauri } from "@tauri-apps/api/core";
import { auditConnection } from "../../utils/api/audit";
import { getGuardBridgeStatus, onGuardBridgeChanged } from "../../utils/api/guardBridge";
import {
  confirmAppShutdown,
  getTrayPopoverState,
  hideTrayPopover,
  showMainWindow,
  type TrayPopoverState,
} from "../../utils/api/trayPopover";
import { humanizeErrorText } from "../../shared/errors";
import { useDocumentVisible } from "../../shared/hooks/useDocumentVisible";
import { launchCleanBrowser } from "../../utils/api/cleanRoom";
import { toggleClaudeTelemetry } from "../../utils/api/claudeTelemetry";
import { toggleNetworkKillswitch } from "../../utils/api/interception";
import {
  QUOTA_MODE_EVENT,
  QUOTA_MODE_STORAGE_KEY,
  readQuotaDisplayMode,
  type QuotaDisplayMode,
} from "../../utils/api/quotaCockpit";
import { getV33State } from "../../utils/api/supporter";
import { syncOsTimezone, toggleSysproxy } from "../../utils/api/sysproxy";
import {
  DEFAULT_TRAY_STATE,
  countsFromReport,
  formatTimeParts,
  resolvePrimaryProvider,
  resolveTelegramRadioMeta,
  resolveTrayDisplayLabels,
  resolveTrayStatusMeta,
} from "./trayPopoverModel";
import { shouldHandleTrayOpen, useTrayPopoverAutoSize } from "./trayPopoverSize";

export interface UseTrayPopoverOptions {
  initialState?: TrayPopoverState;
  isGuardianProp?: boolean;
  telegramConnectedProp?: boolean;
  checksPassed?: number;
  checksTotal?: number;
  onToggleProtection?: (next: boolean) => Promise<void> | void;
  onSyncTz?: () => Promise<void> | void;
  onToggleSilence?: (next: boolean) => Promise<void> | void;
  onRunChecks?: () => Promise<void> | void;
  onOpenMain?: () => Promise<void> | void;
  onOpenQuotaCockpit?: () => Promise<void> | void;
  onOpenTelegramGuard?: () => Promise<void> | void;
  onOpenCleanRoom?: () => Promise<void> | void;
  onLaunchSandbox?: (profileId: string) => Promise<void> | void;
  onToggleStopAi?: (stop: boolean) => Promise<void> | void;
  onQuitApp?: () => Promise<void> | void;
}

export function useTrayPopoverController({
  initialState,
  isGuardianProp,
  telegramConnectedProp,
  checksPassed,
  checksTotal,
  onToggleProtection,
  onSyncTz,
  onToggleSilence,
  onRunChecks,
  onOpenMain,
  onOpenQuotaCockpit,
  onOpenTelegramGuard,
  onOpenCleanRoom,
  onLaunchSandbox,
  onToggleStopAi,
  onQuitApp,
}: UseTrayPopoverOptions) {
  const [state, setState] = useState<TrayPopoverState>(initialState ?? DEFAULT_TRAY_STATE);
  const [supporterGuardian, setSupporterGuardian] = useState<boolean>(Boolean(isGuardianProp));
  const [guardConnected, setGuardConnected] = useState<boolean>(Boolean(telegramConnectedProp));
  const [liveChecks, setLiveChecks] = useState<{ passed: number; total: number } | null>(() =>
    typeof initialState?.checks_passed === "number" && typeof initialState?.checks_total === "number"
      ? { passed: initialState.checks_passed, total: initialState.checks_total }
      : null,
  );
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [sandboxLaunching, setSandboxLaunching] = useState(false);
  const [sandboxError, setSandboxError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [quotaMode, setQuotaMode] = useState<QuotaDisplayMode>(() => readQuotaDisplayMode());
  const [openSeq, setOpenSeq] = useState(0);
  const lastOpenAtRef = useRef<number | null>(null);
  const sectionRef = useRef<HTMLElement | null>(null);

  const refresh = useCallback(async () => {
    void getV33State()
      .then((v33) => setSupporterGuardian(Boolean(v33.supporter)))
      .catch(() => {});
    if (telegramConnectedProp === undefined) {
      void getGuardBridgeStatus()
        .then((gb) => setGuardConnected(Boolean(gb?.connected)))
        .catch(() => {});
    }
    try {
      const next = await getTrayPopoverState();
      setState(next);
      if (typeof next.checks_passed === "number" && typeof next.checks_total === "number") {
        setLiveChecks({ passed: next.checks_passed, total: next.checks_total });
      }
      return next;
    } catch {
      return null;
    }
  }, [telegramConnectedProp]);

  useEffect(() => {
    if (initialState) {
      setState(initialState);
      if (typeof initialState.checks_passed === "number" && typeof initialState.checks_total === "number") {
        setLiveChecks({ passed: initialState.checks_passed, total: initialState.checks_total });
      }
      return;
    }
    let active = true;
    void refresh().then(async (next) => {
      if (!active) return;
      if (next && typeof next.checks_passed === "number" && typeof next.checks_total === "number") return;
      try {
        const report = await auditConnection(resolvePrimaryProvider(next?.primary_provider), false);
        if (active) setLiveChecks(countsFromReport(report));
      } catch {
        // Нет данных до явной перепроверки.
      }
    });
    return () => {
      active = false;
    };
  }, [initialState, refresh]);

  useEffect(() => {
    if (initialState) return;
    let cancelled = false;
    const unlistenFns: Array<() => void> = [];
    const onRefresh = () => {
      if (!cancelled) {
        setQuotaMode(readQuotaDisplayMode());
        void refresh();
      }
    };
    const onOpen = () => {
      if (cancelled) return;
      const now = Date.now();
      if (!shouldHandleTrayOpen(lastOpenAtRef.current, now)) return;
      lastOpenAtRef.current = now;
      setQuotaMode(readQuotaDisplayMode());
      setOpenSeq((n) => n + 1);
      setNowMs(now);
      setState((prev) => (prev.popover_visible ? prev : { ...prev, popover_visible: true }));
      void refresh();
    };
    const onQuotaModeEvent = (ev: Event) => {
      const next = (ev as CustomEvent<{ mode?: QuotaDisplayMode }>).detail?.mode;
      if (!cancelled && (next === "used" || next === "remaining")) setQuotaMode(next);
    };
    const onQuotaStorage = (ev: StorageEvent) => {
      if (!cancelled && ev.key === QUOTA_MODE_STORAGE_KEY && (ev.newValue === "used" || ev.newValue === "remaining")) {
        setQuotaMode(ev.newValue);
      }
    };
    const onVisibility = () => {
      if (typeof document === "undefined" || document.visibilityState === "visible") onOpen();
    };

    const tauriEnv = isTauri();
    window.addEventListener("focus", onRefresh);
    window.addEventListener(QUOTA_MODE_EVENT, onQuotaModeEvent);
    window.addEventListener("storage", onQuotaStorage);
    if (!tauriEnv && typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibility);
    }

    if (tauriEnv) {
      const track = (p: Promise<() => void>) =>
        p.then((u) => {
          if (cancelled) u();
          else unlistenFns.push(u);
        });
      track(onGuardBridgeChanged((gb) => { if (!cancelled && gb) setGuardConnected(Boolean(gb.connected)); }));
      track(listen("tray://popover-opened", onOpen));
      for (const ev of [
        "tray://state-changed",
        "tray://killswitch-toggled",
        "guard://pause-status-changed",
        "network://changed",
        "sysproxy://changed",
        "interceptor://resolved",
      ]) {
        track(listen(ev, onRefresh));
      }
    }

    return () => {
      cancelled = true;
      window.removeEventListener("focus", onRefresh);
      window.removeEventListener(QUOTA_MODE_EVENT, onQuotaModeEvent);
      window.removeEventListener("storage", onQuotaStorage);
      if (!tauriEnv && typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
      unlistenFns.forEach((u) => u());
    };
  }, [initialState, refresh]);

  const syncNowMs = useCallback(() => setNowMs(Date.now()), []);
  const isVisible = useDocumentVisible({
    externalVisible: initialState || isTauri() ? state.popover_visible : true,
    onResume: syncNowMs,
  });

  useEffect(() => {
    if (!isVisible) return;
    setNowMs(Date.now());
    const id = window.setInterval(() => setNowMs(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, [isVisible]);

  useTrayPopoverAutoSize(sectionRef, !initialState, openSeq);

  const isStopped = state.manual_killswitch || state.paused;
  const isOn = state.protection_active;
  const statusKind: "off" | "alert" | "ok" = !isOn ? "off" : isStopped ? "alert" : "ok";

  const statusMeta = useMemo(
    () => resolveTrayStatusMeta(statusKind, state),
    [statusKind, state],
  );

  const realClock = useMemo(() => {
    if (state.real_time && /^\d{1,2}:\d{2}$/.test(state.real_time)) {
      const [hh, mm] = state.real_time.split(":");
      return { hh: hh.padStart(2, "0"), mm };
    }
    return formatTimeParts(state.home_tz, nowMs);
  }, [state.real_time, state.home_tz, nowMs]);

  const sysClock = useMemo(
    () => formatTimeParts(state.synced_target_tz ?? state.home_tz, nowMs),
    [state.synced_target_tz, state.home_tz, nowMs],
  );

  const handleToggleProtection = async (next: boolean) => {
    if (busy) return;
    setBusy(true);
    setState((prev) => ({ ...prev, protection_active: next, manual_killswitch: false }));
    try {
      if (onToggleProtection) await onToggleProtection(next);
      else await toggleSysproxy(next);
    } finally {
      setBusy(false);
    }
  };

  const handleSyncTz = async () => {
    if (busy) return;
    setBusy(true);
    try {
      if (onSyncTz) await onSyncTz();
      else await syncOsTimezone();
      setState((prev) => ({ ...prev, tz_synced: true }));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleSilence = async (next: boolean) => {
    if (busy) return;
    setBusy(true);
    setState((prev) => ({ ...prev, claude_telemetry_active: next }));
    try {
      if (onToggleSilence) await onToggleSilence(next);
      else {
        const res = await toggleClaudeTelemetry(next);
        setState((prev) => ({ ...prev, claude_telemetry_active: res.profile !== "off" }));
      }
    } catch {
      await refresh();
    } finally {
      setBusy(false);
    }
  };

  const handleRunChecks = async () => {
    if (checking) return;
    setChecking(true);
    try {
      if (onRunChecks) await onRunChecks();
      else {
        const report = await auditConnection(resolvePrimaryProvider(state.primary_provider), true);
        setLiveChecks(countsFromReport(report));
        await refresh();
      }
    } catch {
      await refresh();
    } finally {
      setChecking(false);
    }
  };

  const handleOpenMain = async () => {
    if (onOpenMain) return await onOpenMain();
    await showMainWindow();
    await hideTrayPopover();
  };

  const handleOpenQuotaCockpit = async () => {
    if (onOpenQuotaCockpit) return await onOpenQuotaCockpit();
    await showMainWindow("overview:quota");
    await hideTrayPopover();
  };

  const handleOpenTelegramGuard = async () => {
    if (onOpenTelegramGuard) return await onOpenTelegramGuard();
    await showMainWindow("telegram");
    await hideTrayPopover();
  };

  const handleOpenCleanRoom = async () => {
    if (onOpenCleanRoom) return await onOpenCleanRoom();
    await showMainWindow("cleanroom");
    await hideTrayPopover();
  };

  const handleQuitApp = async () => {
    if (onQuitApp) return await onQuitApp();
    await hideTrayPopover();
    await confirmAppShutdown();
  };

  const handleLaunchSandbox = async (profileId: string) => {
    if (sandboxLaunching) return;
    setSandboxLaunching(true);
    setSandboxError(null);
    try {
      if (onLaunchSandbox) await onLaunchSandbox(profileId);
      else {
        await launchCleanBrowser(profileId);
        await refresh();
      }
    } catch (err) {
      setSandboxError(humanizeErrorText(err));
    } finally {
      setSandboxLaunching(false);
    }
  };

  const handleStopOrResume = async () => {
    if (busy) return;
    if (!isOn) return await handleToggleProtection(true);
    const nextStop = !isStopped;
    setBusy(true);
    setState((prev) => ({ ...prev, manual_killswitch: nextStop, paused: nextStop }));
    try {
      if (onToggleStopAi) await onToggleStopAi(nextStop);
      else await toggleNetworkKillswitch(nextStop);
    } finally {
      setBusy(false);
    }
  };

  const resolvedChecksPassed = checksPassed ?? liveChecks?.passed ?? state.checks_passed ?? null;
  const resolvedChecksTotal = checksTotal ?? liveChecks?.total ?? state.checks_total ?? null;
  const labels = resolveTrayDisplayLabels(
    state,
    statusKind,
    resolvedChecksPassed,
    resolvedChecksTotal,
    quotaMode,
  );
  const telegramMeta = resolveTelegramRadioMeta(telegramConnectedProp ?? guardConnected);

  return {
    state,
    sectionRef,
    openSeq,
    isVisible,
    checking,
    busy,
    sandboxLaunching,
    sandboxError,
    isOn,
    statusKind,
    statusMeta,
    realClock,
    sysClock,
    silenceOn: state.claude_telemetry_active,
    resolvedGuardian: isGuardianProp ?? supporterGuardian,
    telegramMeta,
    ...labels,
    handleToggleProtection,
    handleSyncTz,
    handleToggleSilence,
    handleRunChecks,
    handleOpenMain,
    handleOpenQuotaCockpit,
    handleOpenTelegramGuard,
    handleOpenCleanRoom,
    handleQuitApp,
    handleLaunchSandbox,
    handleStopOrResume,
  };
}
