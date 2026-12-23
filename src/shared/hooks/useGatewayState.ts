import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { humanizeErrorText } from "../errors";
import type {
  AppStateData, CoverageSnapshot, GuardPauseStatus, PartialAudit,
  ProviderId, RiskReport, RoutesSnapshot, StartupSnapshot,
} from "../../types";
import {
  auditConnection, fetchAppState, getCoverageSnapshot, getGuardPauseStatus,
  getRoutesSnapshot, getStartupState, getSysproxyStatus, onAuditProgress,
  onAuditRefreshed, onGuardPauseStatusChanged, onStartupChanged,
} from "../../utils/api";
import { toast as t } from "../copy/ru";
import {
  CHECK_SLOTS, FOCUS_REFRESH_MS, STALE_REPORT_MS, applyBatchStaleOnError,
  applyProgress, clearBatchPartials, clearProviderPartial, dataAge, emptyPartial,
  fetchMissingProviderReports, invalidateStaleReports, isValidGatewayLatency,
  mergeBatchReports, mergeFreshProviderUpdates, mergeProviderReport,
  needsStartupSelfHeal, pickActiveReport, resetInvalidatedPartials,
  runConcurrentFullAudit, shouldInvalidateOnPauseStatus, shouldSuppressSelfHeal,
} from "./gatewayReports";
import type { ShowToast } from "./useToasts";
import { useDocumentVisible } from "./useDocumentVisible";
import { refreshSharedOsTzStatus } from "./useTimezoneSync";
import { useWakeResilience } from "./useWakeResilience";
import { pickWorstReport } from "../../features/checks/checksModel";

export const COVERAGE_POLL_MS = 15_000;

export {
  CHECK_SLOTS, FOCUS_REFRESH_MS, STALE_REPORT_MS, applyProgress, dataAge, emptyPartial,
  invalidateStaleReports, mergeProviderReport, shouldInvalidateOnPauseStatus, shouldSuppressSelfHeal,
};

interface Options {
  showToast: ShowToast;
  dismissByPrefix?: (prefix: string) => void;
  refreshGatewayStats: () => Promise<void>;
  onManualKillswitchChange?: (frozen: boolean) => void;
}

/**
 * Состояние шлюза: AppStateData, отчёты аудита по трём сервисам, статус системного прокси, задержка проверки.
 * Здесь же стартовый аудит и «самолечение» — повторный опрос, пока не определились IP и провайдер.
 */
export function useGatewayState({ showToast, dismissByPrefix, refreshGatewayStats, onManualKillswitchChange }: Options) {
  const [state, setState] = useState<AppStateData | null>(null);
  const [reports, setReports] = useState<Partial<Record<ProviderId, RiskReport>>>({});
  const [staleOnError, setStaleOnError] = useState<Partial<Record<ProviderId, string>>>({});
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [scanLatencyMs, setScanLatencyMs] = useState<number>(38);
  const [sysproxyActive, setSysproxyActive] = useState<boolean>(false);
  const [autoUpdateEnabled, setAutoUpdateEnabled] = useState<boolean>(true);
  /** Текст последней ошибки аудита; сбрасывается при успешном проходе. Нужен экрану «нет сети». */
  const [auditError, setAuditError] = useState<string | null>(null);
  const [routesSnapshot, setRoutesSnapshot] = useState<RoutesSnapshot | null>(null);
  const [coverageSnapshot, setCoverageSnapshot] = useState<CoverageSnapshot | null>(null);
  const [guardPauseStatus, setGuardPauseStatus] = useState<GuardPauseStatus | null>(null);
  const routesSnapshotRef = useRef<RoutesSnapshot | null>(null);
  routesSnapshotRef.current = routesSnapshot;
  /** Когда пришёл последний успешный отчёт (мс) и «сейчас» для пересчёта возраста. */
  const [reportAt, setReportAt] = useState<number | null>(null);
  const [now, setNow] = useState<number>(() => Date.now());
  /** Фоновый запуск шлюза: пока `starting`, защита ещё не включена и её состояние не известно. */
  const [startup, setStartup] = useState<StartupSnapshot>({ phase: "starting" });
  const startupPending = startup.phase === "starting";
  /** Что уже готово в идущем первом аудите: показываем по мере прихода, не дожидаясь отчёта. */
  const [partials, setPartials] = useState<Partial<Record<ProviderId, PartialAudit>>>({});
  const runSeq = useRef(0);
  /** Монотонный epoch аудитов и инвалидаций: устаревшие ответы/retry старой сети отбрасываются. */
  const auditEpochRef = useRef(0);
  /** Текущий запуск по сервису: события других запусков (самолечение, повтор) игнорируются. */
  const activeRuns = useRef<Partial<Record<ProviderId, string>>>({});
  /** Сколько аудитов идёт прямо сейчас: самолечение не плодит параллельные запуски. */
  const inFlight = useRef(0);
  const inFlightSinceRef = useRef<number | null>(null);
  const inFlightResetGenRef = useRef(0);
  const reportAtRef = useRef<number | null>(null);
  reportAtRef.current = reportAt;

  const forceResetInFlight = useCallback(() => {
    inFlightResetGenRef.current += 1;
    auditEpochRef.current += 1;
    inFlight.current = 0;
    inFlightSinceRef.current = null;
    setRefreshing(false);
  }, []);

  /** Получить актуальный снимок покрытия приложений и цепочки PAC. */
  const refreshCoverage = useCallback(async () => {
    try {
      const snap = await getCoverageSnapshot();
      setCoverageSnapshot(snap);
      return snap;
    } catch (err) {
      console.warn("Could not fetch coverage snapshot:", err);
      return null;
    }
  }, []);

  /** Получить актуальный снимок маршрутов. */
  const refreshRoutes = useCallback(async () => {
    try {
      const snap = await getRoutesSnapshot();
      setRoutesSnapshot(snap);
      return snap;
    } catch (err) {
      console.warn("Could not fetch routes snapshot:", err);
      return null;
    }
  }, []);

  /** Инвалидирует устаревшие отчёты (по умолчанию — только unrouted-сервисы при смене сети). */
  const invalidateReports = useCallback((onlyProviders?: string[], includeAll = false) => {
    auditEpochRef.current += 1;
    setPartials((prev) =>
      resetInvalidatedPartials(prev, activeRuns.current, onlyProviders, includeAll),
    );
    setReports((prev) =>
      invalidateStaleReports(prev, routesSnapshotRef.current, onlyProviders, includeAll),
    );
  }, []);

  /** Перечитать AppStateData, маршруты, статус шлюза и покрытие без аудита. */
  const refreshState = useCallback(async () => {
    const [st, , , pauseSnap] = await Promise.all([
      fetchAppState(),
      refreshRoutes(),
      refreshCoverage(),
      getGuardPauseStatus().catch(() => null),
    ]);
    setState(st);
    if (pauseSnap) setGuardPauseStatus(pauseSnap);
    return st;
  }, [refreshRoutes, refreshCoverage]);

  /** Начинает запуск аудита сервиса и отдаёт его id для событий прогресса. */
  const beginRun = useCallback((provider: ProviderId) => {
    const runId = `${Date.now().toString(36)}-${++runSeq.current}`;
    activeRuns.current[provider] = runId;
    setPartials((prev) => ({ ...prev, [provider]: emptyPartial(provider, runId) }));
    return runId;
  }, []);

  const applyAppState = useCallback((st: AppStateData) => {
    setState(st);
    if (st.auto_update_enabled !== undefined) setAutoUpdateEnabled(st.auto_update_enabled);
  }, []);

  const finishAuditSuccess = useCallback(
    async (latencyMs: number | null, isStale: () => boolean) => {
      setAuditError(null);
      dismissByPrefix?.("audit-error");
      const refreshedAt = Date.now();
      reportAtRef.current = refreshedAt;
      setReportAt(refreshedAt);
      if (latencyMs !== null) setScanLatencyMs(latencyMs);
      try {
        const freshState = await fetchAppState();
        if (!isStale()) applyAppState(freshState);
      } catch {}
      if (!isStale()) await refreshGatewayStats();
    },
    [applyAppState, dismissByPrefix, refreshGatewayStats],
  );

  const runFullAudit = useCallback(
    async (force: boolean = false, silentError: boolean = false) => {
      const epoch = ++auditEpochRef.current;
      const resetGen = inFlightResetGenRef.current;
      const isStale = () => epoch !== auditEpochRef.current;
      const startTime = performance.now();
      setRefreshing(true);
      inFlight.current += 1;
      if (inFlightSinceRef.current === null) inFlightSinceRef.current = Date.now();

      try {
        // Сопутствующие чтения идут рядом с аудитом, а не перед ним: ни одно из них не задерживает проверки.
        const sideReads = Promise.allSettled([
          fetchAppState().then((st) => { if (!isStale()) applyAppState(st); }),
          getSysproxyStatus().then((active) => { if (!isStale()) setSysproxyActive(active); }),
          getGuardPauseStatus().then((snap) => { if (!isStale()) setGuardPauseStatus(snap); }),
          refreshRoutes(),
          refreshCoverage(),
        ]);

        const auditResult = await runConcurrentFullAudit(
          force,
          auditConnection,
          beginRun,
          600,
          isStale,
        );
        setPartials((prev) => clearBatchPartials(prev, auditResult.runIds));
        if (isStale()) return;
        setStaleOnError((prev) => applyBatchStaleOnError(prev, auditResult.updates, auditResult.failedProviders));
        if (auditResult.error) throw auditResult.error;

        // Атомарно сливаем свежие отчёты: при фоновом обновлении валидные отчёты не сбрасываются в undefined.
        setReports((prev) => mergeBatchReports(prev, auditResult.updates));
        const elapsed = Math.round(performance.now() - startTime);
        const latencyMs = auditResult.primaryLatencyMs !== null ? auditResult.primaryLatencyMs : Math.max(18, elapsed);
        await sideReads;
        if (isStale()) return;
        await finishAuditSuccess(latencyMs, isStale);
      } catch (err: any) {
        if (isStale()) return;
        console.error("Failed to run audit:", err);
        const errMsg = humanizeErrorText(err);
        setAuditError(errMsg);
        if (!silentError) showToast(t.auditError, errMsg, "error", undefined, "audit-error");
      } finally {
        if (resetGen === inFlightResetGenRef.current) {
          inFlight.current = Math.max(0, inFlight.current - 1);
          if (inFlight.current <= 0) { inFlightSinceRef.current = null; setRefreshing(false); }
        }
        refreshGatewayStats();
      }
    },
    [applyAppState, finishAuditSuccess, showToast, refreshGatewayStats, beginRun, refreshRoutes, refreshCoverage],
  );

  /** Точечный аудит одного сервиса: обновляет только его отчёт, не трогая остальные. */
  const runProviderAudit = useCallback(
    async (providerId: ProviderId, forceRefresh: boolean = true) => {
      const epoch = auditEpochRef.current;
      const resetGen = inFlightResetGenRef.current;
      const runId = beginRun(providerId);
      const isStale = () => epoch !== auditEpochRef.current || activeRuns.current[providerId] !== runId;
      setRefreshing(true);
      inFlight.current += 1;
      if (inFlightSinceRef.current === null) inFlightSinceRef.current = Date.now();
      try {
        void getGuardPauseStatus().then((snap) => { if (!isStale()) setGuardPauseStatus(snap); }).catch(() => {});
        const report = await auditConnection(providerId, forceRefresh, runId);
        setPartials((prev) => clearProviderPartial(prev, providerId, runId));
        if (isStale()) return;
        setStaleOnError((prev) => applyBatchStaleOnError(prev, { [providerId]: report }));
        setReports((prev) => mergeProviderReport(prev, providerId, report));
        const latencyMs = isValidGatewayLatency(report.gateway_latency_ms) ? Math.round(report.gateway_latency_ms) : null;
        await finishAuditSuccess(latencyMs, isStale);
      } catch (err: any) {
        setPartials((prev) => clearProviderPartial(prev, providerId, runId));
        if (isStale()) return;
        console.error(`Failed to run audit for ${providerId}:`, err);
        const errMsg = humanizeErrorText(err);
        setStaleOnError((prev) => ({ ...prev, [providerId]: errMsg }));
        setAuditError(errMsg);
        showToast(t.auditError, errMsg, "error", undefined, "audit-error");
      } finally {
        if (resetGen === inFlightResetGenRef.current) {
          inFlight.current = Math.max(0, inFlight.current - 1);
          if (inFlight.current <= 0) { inFlightSinceRef.current = null; setRefreshing(false); }
        }
        refreshGatewayStats();
      }
    },
    [finishAuditSuccess, showToast, refreshGatewayStats, beginRun],
  );

  // Куски идущего аудита: адрес выхода и каждая проверка приходят, как только готовы.
  useEffect(() => {
    let off: (() => void) | undefined;
    let cancelled = false;
    onAuditProgress((event) => {
      if (activeRuns.current[event.provider] !== event.run_id) return;
      setPartials((prev) => {
        const next = applyProgress(prev[event.provider], event);
        return next === prev[event.provider] ? prev : { ...prev, [event.provider]: next };
      });
    })
      .then((un) => (cancelled ? un() : (off = un)))
      .catch(() => {});
    return () => {
      cancelled = true;
      off?.();
    };
  }, []);

  const onManualKillswitchChangeRef = useRef(onManualKillswitchChange);
  onManualKillswitchChangeRef.current = onManualKillswitchChange;

  // Подписка на смену gate/паузы шлюза: при pending (без паузы/блокировки) сбрасываем устаревшие отчёты.
  useEffect(() => {
    let off: (() => void) | undefined;
    let cancelled = false;
    let pauseSeq = 0;
    getGuardPauseStatus()
      .then((snap) => {
        if (cancelled) return;
        setGuardPauseStatus(snap);
        onManualKillswitchChangeRef.current?.(Boolean(snap.manual_killswitch));
      })
      .catch(() => {});
    onGuardPauseStatusChanged((snap) => {
      const seq = ++pauseSeq;
      setGuardPauseStatus(snap);
      onManualKillswitchChangeRef.current?.(Boolean(snap.manual_killswitch));
      setState((prev) =>
        prev
          ? { ...prev, manual_killswitch: snap.manual_killswitch, blocked_providers: snap.blocked_providers ?? prev.blocked_providers }
          : prev,
      );
      const decision = shouldInvalidateOnPauseStatus(snap);
      if (decision.invalidate) {
        invalidateReports(decision.onlyProviders, decision.includeAll);
      }
      fetchAppState()
        .then((st) => {
          if (!cancelled && seq === pauseSeq) setState(st);
        })
        .catch(() => {});
    })
      .then((un) => (cancelled ? un() : (off = un)))
      .catch(() => {});
    return () => {
      cancelled = true;
      off?.();
    };
  }, [invalidateReports]);

  // Фоновый запуск шлюза: узнаём стартовое состояние и ловим его окончание.
  useEffect(() => {
    let off: (() => void) | undefined;
    let cancelled = false;
    onStartupChanged((snapshot) => setStartup(snapshot))
      .then((un) => (cancelled ? un() : (off = un)))
      .catch(() => {});
    getStartupState()
      .then((snapshot) => setStartup((prev) => (prev.phase === "ready" ? prev : snapshot)))
      // Не смогли спросить: считаем, что запуск закончен, а не держим «Проверяем…» вечно.
      .catch(() => setStartup({ phase: "ready" }));
    return () => {
      cancelled = true;
      off?.();
    };
  }, []);

  const targetTzRef = useRef<string | undefined>(undefined);
  const guardSuppressedRef = useRef(false);
  guardSuppressedRef.current = shouldSuppressSelfHeal(guardPauseStatus);
  const runFullAuditRef = useRef(runFullAudit);
  runFullAuditRef.current = runFullAudit;
  const wasStartupPendingRef = useRef(startupPending);

  // Запуск закончился: защита уже включена (или нет), перечитываем то, что до этого описывало «ещё не включено».
  useEffect(() => {
    const wasStartupPending = wasStartupPendingRef.current;
    wasStartupPendingRef.current = startupPending;
    if (startupPending) return;
    getSysproxyStatus().then(setSysproxyActive).catch(() => {});
    const willRunFullAudit = wasStartupPending && inFlight.current === 0 && !guardSuppressedRef.current;
    if (!willRunFullAudit) refreshCoverage();
    if (wasStartupPending) void refreshSharedOsTzStatus(targetTzRef.current);
    if (willRunFullAudit) void runFullAuditRef.current(false, true);
  }, [startupPending, refreshCoverage]);

  const refreshCoverageRef = useRef(refreshCoverage);
  refreshCoverageRef.current = refreshCoverage;
  const isDocumentVisible = useDocumentVisible({
    onResume: () => {
      if (!startupPending) void refreshCoverageRef.current();
    },
  });

  // Видимость-зависимый фоновый опрос покрытия для ActiveAppsStrip (пауза при скрытом окне по F0.3).
  useEffect(() => {
    if (startupPending || !isDocumentVisible) return;
    const timer = globalThis.setInterval(() => {
      void refreshCoverageRef.current();
    }, COVERAGE_POLL_MS);
    return () => globalThis.clearInterval(timer);
  }, [startupPending, isDocumentVisible]);

  // Стартовый аудит.
  useEffect(() => {
    runFullAudit(true, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const activeReport = useMemo(() => pickActiveReport(reports, state?.disabled_providers), [reports, state?.disabled_providers]);
  /** Худший из трёх отчётов: его показывает «Проверки» без выбранного сервиса, по нему считается бейдж вкладки. */
  const checksReport = useMemo(() => pickWorstReport(reports, state?.disabled_providers)?.report ?? null, [reports, state?.disabled_providers]);

  const selfHealPlan = useMemo(() => needsStartupSelfHeal(activeReport, reports, state?.disabled_providers), [activeReport, reports, state?.disabled_providers]);
  const missingProvidersRef = useRef<ProviderId[]>([]);
  missingProvidersRef.current = selfHealPlan.missingProviders;
  const missingProvidersKey = selfHealPlan.missingProviders.join(",");

  const refreshMissingProviders = useCallback(async (providers: ProviderId[]) => {
    if (providers.length === 0) return;
    const epoch = auditEpochRef.current;
    const resetGen = inFlightResetGenRef.current;
    const prevRuns = { ...activeRuns.current };
    inFlight.current += 1;
    if (inFlightSinceRef.current === null) inFlightSinceRef.current = Date.now();
    setRefreshing(true);
    try {
      const updates = await fetchMissingProviderReports(providers, auditConnection);
      if (epoch !== auditEpochRef.current || updates.length === 0) return;
      setReports((prev) => mergeFreshProviderUpdates(prev, updates, activeRuns.current, prevRuns));
    } finally {
      if (resetGen === inFlightResetGenRef.current) {
        inFlight.current = Math.max(0, inFlight.current - 1);
        if (inFlight.current <= 0) {
          inFlightSinceRef.current = null;
          setRefreshing(false);
        }
      }
    }
  }, []);

  // Самолечение на старте: добираем IP/провайдера И недостающие отчёты любых включённых провайдеров.
  useEffect(() => {
    if (shouldSuppressSelfHeal(guardPauseStatus) || !selfHealPlan.needed) return;
    let attempts = 0;
    const timer = setInterval(() => {
      if (inFlight.current > 0 || guardSuppressedRef.current) return;
      if (++attempts > 6) { clearInterval(timer); return; }
      if (selfHealPlan.missingIpOrProvider) void runFullAudit(true, true);
      else void refreshMissingProviders(missingProvidersRef.current);
    }, 1500);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selfHealPlan.needed, selfHealPlan.missingIpOrProvider, missingProvidersKey, guardPauseStatus?.gate, guardPauseStatus?.paused]);

  targetTzRef.current = activeReport?.telemetry?.timezone;

  // Устойчивость к сну/пробуждению (system://wake, сброс залипшего inFlight, пауза при hidden).
  useWakeResilience({
    inFlightRef: inFlight,
    inFlightSinceRef,
    forceResetInFlight,
    reportAtRef,
    missingProvidersRef,
    runFullAudit,
    refreshMissingProviders,
    refreshState,
    refreshRoutes,
    setSysproxyActive,
    setGuardPauseStatus,
    onTickNow: setNow,
    targetTzRef,
  });

  // Фоновое обновление отчёта из стража/трея: сбрасывает возраст данных и подтягивает свежий отчёт.
  useEffect(() => {
    let off: (() => void) | undefined;
    let cancelled = false;
    onAuditRefreshed((report) => {
      const provider = report.provider || "anthropic";
      setReports((prev) => ({ ...prev, [provider]: report }));
      if (isValidGatewayLatency(report.gateway_latency_ms)) {
        setScanLatencyMs(Math.round(report.gateway_latency_ms));
      }
      setAuditError(null);
      const ts = Date.now();
      reportAtRef.current = ts;
      setReportAt(ts);
      fetchAppState()
        .then((st) => {
          setState(st);
          if (st.auto_update_enabled !== undefined) setAutoUpdateEnabled(st.auto_update_enabled);
        })
        .catch(() => {});
    })
      .then((un) => (cancelled ? un() : (off = un)))
      .catch(() => {});
    return () => {
      cancelled = true;
      off?.();
    };
  }, []);

  /** «Данные N мин назад»: показываем только при ошибке обновления или если отчёт старше 15 минут. */
  const dataAgeMinutes = useMemo<number | null>(() => {
    if (!activeReport || reportAt == null) return null;
    return dataAge(now - reportAt, auditError != null);
  }, [activeReport, reportAt, now, auditError]);

  /** Что уже известно о первом аудите, пока отчёта нет (для экранов «Обзор» и «Проверки»). */
  const partialAudit = !activeReport ? (partials.anthropic ?? null) : null;

  const currentIp = activeReport?.telemetry.ip || "--";
  const currentCountry = activeReport?.telemetry.country_code || "--";
  const trustScore = activeReport?.trust_score ?? 100;

  return {
    state, setState, reports, refreshing, scanLatencyMs,
    sysproxyActive, setSysproxyActive, autoUpdateEnabled, setAutoUpdateEnabled,
    auditError, staleOnError, startupPending, partialAudit, dataAgeMinutes,
    activeReport, checksReport, currentIp, currentCountry, trustScore,
    routesSnapshot, setRoutesSnapshot, refreshRoutes, runFullAudit, runProviderAudit,
    refreshState, coverageSnapshot, setCoverageSnapshot, refreshCoverage,
    guardPauseStatus, setGuardPauseStatus, invalidateReports,
  };
}

export type GatewayState = ReturnType<typeof useGatewayState>;
