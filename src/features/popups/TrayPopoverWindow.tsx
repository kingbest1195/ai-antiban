import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { isTauri } from "@tauri-apps/api/core";
import type { ProviderId, RiskReport } from "../../types";
import { Button, Icon, Switch, cx } from "../../ui";
import { countChecks } from "../checks/checksModel";
import { WatchdogMascot } from "../mascot";
import { auditConnection } from "../../utils/api/audit";
import {
  formatTzCity,
  getTrayPopoverState,
  hideTrayPopover,
  showMainWindow,
  type TrayPopoverState,
} from "../../utils/api/trayPopover";
import { shouldHandleTrayOpen, useTrayPopoverAutoSize } from "./trayPopoverSize";
import { toggleClaudeTelemetry } from "../../utils/api/claudeTelemetry";
import { toggleNetworkKillswitch } from "../../utils/api/interception";
import { syncOsTimezone, toggleSysproxy } from "../../utils/api/sysproxy";
import "./popups.css";

export interface TrayPopoverWindowProps {
  /** Начальное состояние (для предпросмотра и тестов). */
  initialState?: TrayPopoverState;
  /** Счётчики проверок (переопределяют данные из getTrayPopoverState / auditConnection). */
  checksPassed?: number;
  checksTotal?: number;
  /** Колбэки (при отсутствии вызываются нативные API из utils/api). */
  onToggleProtection?: (next: boolean) => Promise<void> | void;
  onSyncTz?: () => Promise<void> | void;
  onToggleSilence?: (next: boolean) => Promise<void> | void;
  onRunChecks?: () => Promise<void> | void;
  onOpenMain?: () => Promise<void> | void;
  onToggleStopAi?: (stop: boolean) => Promise<void> | void;
}

function resolvePrimaryProvider(raw?: string | null): ProviderId {
  if (raw === "anthropic" || raw === "openai" || raw === "gemini" || raw === "antigravity") {
    return raw;
  }
  return "anthropic";
}

function countsFromReport(report: RiskReport): { passed: number; total: number } {
  const counts = countChecks(report.checks ?? []);
  const total = Math.max(counts.applicable, report.applicable_count ?? 0);
  return { passed: counts.ok, total };
}

const DEFAULT_TRAY_STATE: TrayPopoverState = {
  protection_active: true,
  manual_killswitch: false,
  paused: false,
  gate: "open",
  gate_reason: null,
  tz_synced: false,
  home_tz: null,
  home_tz_label: null,
  synced_target_tz: null,
  current_os_tz: null,
  tz_matches_exit: false,
  real_time: null,
  hour: null,
  keep_system_tz_on_exit: false,
  claude_telemetry_active: false,
  protected_requests: 0,
  intercepted_leaks: 0,
  direct_bypassed_requests: 0,
  popover_visible: true,
};

function formatTimeParts(timeZone: string | null | undefined, nowMs: number): { hh: string; mm: string } {
  try {
    const parts = new Intl.DateTimeFormat("ru-RU", {
      ...(timeZone ? { timeZone } : {}),
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).formatToParts(new Date(nowMs));
    const hh = parts.find((p) => p.type === "hour")?.value ?? "00";
    const mm = parts.find((p) => p.type === "minute")?.value ?? "00";
    return { hh, mm };
  } catch {
    return { hh: "00", mm: "00" };
  }
}

/** Поповер трея DS v4 (`?window=tray-popover` и `Popups kind="tray"`). */
export function TrayPopoverWindow({
  initialState,
  checksPassed,
  checksTotal,
  onToggleProtection,
  onSyncTz,
  onToggleSilence,
  onRunChecks,
  onOpenMain,
  onToggleStopAi,
}: TrayPopoverWindowProps) {
  const [state, setState] = useState<TrayPopoverState>(initialState ?? DEFAULT_TRAY_STATE);
  const [liveChecks, setLiveChecks] = useState<{ passed: number; total: number } | null>(() =>
    typeof initialState?.checks_passed === "number" && typeof initialState?.checks_total === "number"
      ? { passed: initialState.checks_passed, total: initialState.checks_total }
      : null,
  );
  const [checking, setChecking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [openSeq, setOpenSeq] = useState(0);
  const lastOpenAtRef = useRef<number | null>(null);
  const sectionRef = useRef<HTMLElement | null>(null);

  const refresh = useCallback(async () => {
    try {
      const next = await getTrayPopoverState();
      setState(next);
      if (typeof next.checks_passed === "number" && typeof next.checks_total === "number") {
        setLiveChecks({ passed: next.checks_passed, total: next.checks_total });
      }
      return next;
    } catch {
      // Тихий fallback при отсутствии бэкенда в превью.
      return null;
    }
  }, []);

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
      if (next && typeof next.checks_passed === "number" && typeof next.checks_total === "number") {
        return;
      }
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

  // Реактивное обновление и повтор macOS-анимации при каждом открытии скрытого WebView.
  useEffect(() => {
    if (initialState) return;
    let cancelled = false;
    const unlistenFns: Array<() => void> = [];
    const onRefresh = () => {
      if (!cancelled) void refresh();
    };
    const onOpen = () => {
      if (cancelled) return;
      const now = Date.now();
      if (!shouldHandleTrayOpen(lastOpenAtRef.current, now)) return;
      lastOpenAtRef.current = now;
      setOpenSeq((n) => n + 1);
      void refresh();
    };
    const onVisibility = () => {
      if (typeof document === "undefined" || document.visibilityState === "visible") {
        onOpen();
      }
    };

    const tauriEnv = isTauri();
    window.addEventListener("focus", onRefresh);
    if (!tauriEnv && typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibility);
    }

    if (tauriEnv) {
      const track = (p: Promise<() => void>) =>
        p.then((u) => {
          if (cancelled) u();
          else unlistenFns.push(u);
        });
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
      if (!tauriEnv && typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
      unlistenFns.forEach((u) => u());
    };
  }, [initialState, refresh]);

  // Обновление часов раз в минуту (на границе минуты).
  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, []);

  // Подгоняем высоту окна `tray-popover` под содержимое + отступ тени без лишнего пустого хвоста.
  useTrayPopoverAutoSize(sectionRef, !initialState, openSeq);

  const isStopped = state.manual_killswitch || state.paused;
  const isOn = state.protection_active;
  const statusKind = !isOn ? "off" : isStopped ? "alert" : "ok";

  const statusMeta = useMemo(() => {
    if (statusKind === "off") {
      return {
        title: "Защита выключена",
        sub: "Запросы к ИИ идут напрямую",
        mascot: "sleep" as const,
        titleColor: "var(--danger-text)",
        stopLabel: "Включить защиту",
        stopVariant: "primary" as const,
      };
    }
    if (statusKind === "alert") {
      return {
        title: "Трафик к ИИ остановлен",
        sub: "Обычные сайты работают",
        mascot: "alert" as const,
        titleColor: "var(--danger-text)",
        stopLabel: "Возобновить",
        stopVariant: "primary" as const,
      };
    }
    return {
      title: "Защита активна",
      sub: state.synced_target_tz ? `Выход: ${state.synced_target_tz}` : "Шлюз контролирует запросы к ИИ",
      mascot: "protected" as const,
      titleColor: "var(--ink)",
      stopLabel: "Остановить ИИ",
      stopVariant: "danger" as const,
    };
  }, [statusKind, state.synced_target_tz]);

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
      if (onToggleSilence) {
        await onToggleSilence(next);
      } else {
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
      if (onRunChecks) {
        await onRunChecks();
      } else {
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
    if (onOpenMain) {
      await onOpenMain();
      return;
    }
    await showMainWindow();
    await hideTrayPopover();
  };

  const handleStopOrResume = async () => {
    if (busy) return;
    if (!isOn) {
      await handleToggleProtection(true);
      return;
    }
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

  const silenceOn = state.claude_telemetry_active;
  const resolvedChecksPassed = checksPassed ?? liveChecks?.passed ?? state.checks_passed ?? null;
  const resolvedChecksTotal = checksTotal ?? liveChecks?.total ?? state.checks_total ?? null;
  const checksSummary =
    resolvedChecksPassed !== null && resolvedChecksTotal !== null
      ? `${resolvedChecksPassed} из ${resolvedChecksTotal}`
      : "Нет данных";
  const hasRealHome = Boolean(state.home_tz_label || state.home_tz || state.current_os_tz);
  const homeLabel = state.home_tz_label || state.current_os_tz || state.home_tz || "Исходный пояс";
  const targetLabel = state.synced_target_tz || "пояс выхода";
  const matchedCityLabel = formatTzCity(state.current_os_tz || state.synced_target_tz);
  const tzMatched = !state.tz_synced && Boolean(state.tz_matches_exit);
  const tzMismatchText =
    hasRealHome && state.synced_target_tz
      ? `${homeLabel} вместо ${state.synced_target_tz}`
      : hasRealHome
        ? `${homeLabel} (не синхронизирован с выходом)`
        : "Пояс ОС не синхронизирован с выходом";
  const feedText =
    statusKind === "ok"
      ? `${state.protected_requests} защищено · ${state.intercepted_leaks} сбоев · ${state.direct_bypassed_requests} напрямую`
      : "Запросы к ИИ ждут";

  return (
    <section
      ref={sectionRef}
      key={openSeq}
      className="zp-win zp-win--tray zp-tray"
      aria-label="Застава в трее"
    >
      <div className="zp-tray__head">
        <WatchdogMascot state={statusMeta.mascot} size={32} variant="v4" decorative />
        <div className="zp-tray__st">
          <b style={{ color: statusMeta.titleColor }}>{statusMeta.title}</b>
          <span>{statusMeta.sub}</span>
        </div>
        <Switch checked={isOn} disabled={busy} aria-label="Защита" onChange={handleToggleProtection} />
      </div>

      {state.tz_synced && (
        <div className="zp-time" data-testid="tray-real-time">
          <div>
            <p className="zp-row__s">Ваше время</p>
            <p className="zp-time__big">
              {realClock.hh}
              <em>:</em>
              {realClock.mm}
            </p>
          </div>
          <div className="zp-time__meta">
            <b>{homeLabel}</b>
            Часы компьютера показывают {sysClock.hh}:{sysClock.mm} — это {targetLabel}, так нужно для защиты
          </div>
        </div>
      )}

      <div className="zp-rows">
        {!state.tz_synced && tzMatched && (
          <div className="zp-row" data-testid="tray-tz-matched">
            <span style={{ color: "var(--brand-text)", display: "inline-flex" }}>
              <Icon name="check" size={16} />
            </span>
            <div className="zp-row__b">
              <p className="zp-row__t">Часовой пояс</p>
              <p className="zp-row__s" style={{ color: "var(--brand-text)" }}>
                {matchedCityLabel} · совпадает с выходом
              </p>
            </div>
          </div>
        )}

        {!state.tz_synced && !tzMatched && (
          <div className="zp-row" data-testid="tray-tz-unsynced">
            <Icon name="info" size={16} />
            <div className="zp-row__b">
              <p className="zp-row__t">Часовой пояс</p>
              <p className="zp-row__s">{tzMismatchText}</p>
            </div>
            <Button size="sm" disabled={busy} onClick={() => void handleSyncTz()}>
              Синхронизировать
            </Button>
          </div>
        )}

        <div className="zp-row">
          <Icon name="shield" size={16} />
          <div className="zp-row__b">
            <p className="zp-row__t">Тишина Claude</p>
            <p className="zp-row__s">{silenceOn ? "Отчёты отключены" : "Отчёты отправляются"}</p>
          </div>
          <Switch checked={silenceOn} disabled={busy} aria-label="Тишина Claude" onChange={handleToggleSilence} />
        </div>

        <div className="zp-row">
          <Icon name="pulse" size={16} />
          <div className="zp-row__b">
            <p className="zp-row__t">Проверки</p>
            <p className="zp-row__s">{checking ? "Проверяем…" : checksSummary}</p>
          </div>
          {checking ? (
            <span className="zp-mini-spin" aria-hidden="true" />
          ) : (
            <Button size="sm" variant="quiet" onClick={() => void handleRunChecks()}>
              Ещё раз
            </Button>
          )}
        </div>

        <div className="zp-row">
          <Icon name="zap" size={16} />
          <div className="zp-row__b">
            <p className="zp-row__t">Лента шлюза</p>
            <p className="zp-row__s">{feedText}</p>
          </div>
        </div>
      </div>

      <div className="zp-tray__foot">
        <Button size="sm" onClick={() => void handleOpenMain()}>
          Открыть Заставу
        </Button>
        <Button
          size="sm"
          variant={statusMeta.stopVariant}
          disabled={busy}
          className={cx(statusKind === "ok" && "zs-btn--danger")}
          onClick={() => void handleStopOrResume()}
        >
          {statusMeta.stopLabel}
        </Button>
      </div>
    </section>
  );
}

/** Страница отдельного окна `?window=tray-popover`. */
export function TrayPopoverPage(props: TrayPopoverWindowProps) {
  return (
    <div className="zs-root zp-tray-win">
      <TrayPopoverWindow {...props} />
    </div>
  );
}
