import { useEffect, useMemo, useRef, useState } from "react";
import type { MenuEntry } from "../ui";
import { shell as copy, toast as toastCopy } from "../shared/copy/ru";
import { humanizeErrorText } from "../shared/errors";
import { APP_VERSION } from "../shared/version";
import { useCoworkGuardWatcher } from "../shared/hooks/useCoworkGuardWatcher";
import {
  useClaudeBackup,
  useGatewayState,
  useGatewayStats,
  useInterception,
  useMockScenario,
  useNavigation,
  usePinning,
  useProtectionToggles,
  useTimezoneSync,
  useToasts,
  useTrayEvents,
  useUpdater,
} from "../shared/hooks";
import { DEFAULT_GUIDE } from "../shared/hooks/useNavigation";
import type {
  PersonaRiskReport,
  ProviderId,
  RouteUnavailablePayload,
  ShutdownProgressPayload,
} from "../types";
import type { CleanRoomTab } from "../features/clean-room";
import type { ShellV4SectionId } from "../features/shell-v4";
import type { SosBranchId } from "../features/sos";
import { openTelegramSupport } from "../utils/opener";
import {
  bindUpstreamToClaudeProfile,
  dismissHint,
  getPersonaRiskReport,
  markWhatsNewV3Seen,
  setHideIpMode,
  upsertRoute,
} from "../utils/api";
import { isTauri } from "../utils/api/client";
import { getAntigravityShieldStatus } from "../utils/api/antigravityShield";
import { scanAgentHygiene, type AgentHygieneReport } from "../utils/api/agentHygiene";
import { getBunkerStatus } from "../utils/api/bunker";
import { getClaudeTelemetryStatus } from "../utils/api/claudeTelemetry";
import { getProStatus } from "../utils/api/pro";
import { runPreflightGuard, type PreflightReport } from "../utils/api/preflight";
import { useOnboarding } from "../features/onboarding";
import type { OnboardingGoal } from "../features/onboarding";
import { useV33ShellController } from "../features/supporter";
import { useTunnelLiveStatus } from "../features/tunnel";
import { useV4Tour } from "../features/tour";
import type { DeepLinkConfirmOptions } from "./DeepLinkModal";
import { isValidV4Section, readInitialV4Section } from "./shellV4Status";
import { applyRouteRecovered, useAppShellEvents } from "./useAppShellEvents";

export { applyRouteRecovered };

export function useAppShellController() {
  const nav = useNavigation();
  const { toasts, showToast, dismissToast, dismissByPrefix, clearAll } = useToasts();

  const [section, setSection] = useState<ShellV4SectionId>(readInitialV4Section);
  const [cleanRoomTab, setCleanRoomTab] = useState<CleanRoomTab>("launchpad");
  const [cleanRoomStep, setCleanRoomStep] = useState<number | undefined>(undefined);
  const [cleanRoomNavKey, setCleanRoomNavKey] = useState(0);
  const [sosBranch, setSosBranch] = useState<SosBranchId>("persona");
  const [sosNavKey, setSosNavKey] = useState(0);
  const [guideTarget, setGuideTarget] = useState<string>(DEFAULT_GUIDE);
  const [guideNavKey, setGuideNavKey] = useState(0);
  const [checksProvider, setChecksProvider] = useState<ProviderId | undefined>(undefined);
  const [quitModalOpen, setQuitModalOpen] = useState(false);
  const [telegramModalSeq, setTelegramModalSeq] = useState(0);

  const [settingsOpen, setSettingsOpen] = useState(false);
  const [crashTestOpen, setCrashTestOpen] = useState(false);
  const [timezoneOpen, setTimezoneOpen] = useState(false);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [eventsOpen, setEventsOpen] = useState(false);
  const [bugReportOpen, setBugReportOpen] = useState(false);
  const [browserSimulation, setBrowserSimulation] = useState(false);
  const [pendingDeepLinkKey, setPendingDeepLinkKey] = useState<string | null>(null);
  const [submittingDeepLink, setSubmittingDeepLink] = useState(false);
  const [routeUnavailableBanner, setRouteUnavailableBanner] = useState<RouteUnavailablePayload | null>(null);
  const [shutdownProgress, setShutdownProgress] = useState<ShutdownProgressPayload | null>(null);
  const [hideIpPref, setHideIpPref] = useState<boolean>(false);
  const [profileRefreshKey, setProfileRefreshKey] = useState(0);
  const [personaRisk, setPersonaRisk] = useState<PersonaRiskReport | null>(null);
  const [claudeSilenceOn, setClaudeSilenceOn] = useState<boolean | undefined>(undefined);
  const [antigravityConfigured, setAntigravityConfigured] = useState<boolean | undefined>(undefined);
  const [bunkerLastBackupAt, setBunkerLastBackupAt] = useState<number | null>(null);
  const [agentHygieneReport, setAgentHygieneReport] = useState<AgentHygieneReport | null>(null);
  const [preflightReport, setPreflightReport] = useState<PreflightReport | null>(null);
  const [proActive, setProActive] = useState(false);
  const [whatsNewBusy, setWhatsNewBusy] = useState(false);
  const checksAuditAttemptedRef = useRef(false);
  const preflightWarmedRef = useRef(false);
  const coworkGuard = useCoworkGuardWatcher();
  const stats = useGatewayStats(section === "overview" || nav.currentRoute.page === "home" || nav.currentRoute.page === "stats");
  const gw = useGatewayState({ showToast, dismissByPrefix, refreshGatewayStats: stats.refreshGatewayStats });
  const { runFullAudit, refreshState } = gw;
  const v33 = useV33ShellController({
    showToast,
    onRouteKey: setPendingDeepLinkKey,
    onPresetApplied: refreshState,
    onSetupBundleChanged: async () => {
      await gw.refreshRoutes();
      await refreshState();
    },
  });
  const toggles = useProtectionToggles({
    sysproxyActive: gw.sysproxyActive,
    setSysproxyActive: gw.setSysproxyActive,
    showToast,
    startupPending: gw.startupPending,
  });
  useEffect(() => {
    if (gw.guardPauseStatus != null) {
      toggles.setKillswitchFrozen(Boolean(gw.guardPauseStatus.manual_killswitch));
    }
  }, [gw.guardPauseStatus?.manual_killswitch, toggles.setKillswitchFrozen]);
  const hideIpMode = gw.state?.hide_ip_mode ?? hideIpPref;
  const pinning = usePinning({
    state: gw.state,
    refreshState,
    runFullAudit,
    showToast,
    currentIp: gw.currentIp,
    hideIpMode,
  });
  const tz = useTimezoneSync({
    activeReport: gw.activeReport,
    runFullAudit,
    showToast,
    startupPending: gw.startupPending,
  });
  const updater = useUpdater({
    showToast,
    setAutoUpdateEnabled: gw.setAutoUpdateEnabled,
    startupPending: gw.startupPending,
  });
  const intercept = useInterception({
    runFullAudit,
    showToast,
    onSimulateInBrowser: () => setBrowserSimulation(true),
  });
  const backup = useClaudeBackup(showToast);
  const mock = useMockScenario(runFullAudit);

  const selectSection = (next: ShellV4SectionId) => {
    setSection(next);
  };

  const openCleanRoom = (tab: CleanRoomTab = "launchpad", step?: number) => {
    setCleanRoomTab(tab); setCleanRoomStep(step); setCleanRoomNavKey((k) => k + 1); setSection("cleanroom");
  };

  const openGuide = (guideId?: string) => {
    if (guideId) setGuideTarget(guideId);
    setGuideNavKey((k) => k + 1); setSection("guides");
  };

  const openChecks = (provider?: ProviderId) => {
    setChecksProvider(provider);
    setSection("checks");
  };

  const openSos = (branch: SosBranchId = "persona") => {
    setSosBranch(branch); setSosNavKey((k) => k + 1); setSection("sos");
  };

  const onboarding = useOnboarding({ onboardingDone: gw.state?.onboarding_v3_done });
  const welcomeOpen = Boolean(onboarding.open);
  const openWelcome = onboarding.start;
  const closeWelcome = () => {
    if (onboarding.dismiss) onboarding.dismiss();
    else void onboarding.finish();
  };

  const hasActiveAlertWindow = isTauri() && Boolean(intercept.interceptPayload);
  const showWhatsNew = Boolean(
    gw.state && gw.state.onboarding_v3_done && !gw.state.whats_new_v3_seen && !welcomeOpen,
  );
  const hasBlockingModal = Boolean(
    quitModalOpen ||
      shutdownProgress ||
      pendingDeepLinkKey ||
      v33.presetDeepLink ||
      v33.setupDeepLink ||
      updater.showUpdateModal ||
      showWhatsNew ||
      crashTestOpen ||
      timezoneOpen ||
      aboutOpen ||
      eventsOpen ||
      bugReportOpen ||
      v33.supporterOpen ||
      v33.supporterDeepLink ||
      v33.aiRhythmOpen ||
      browserSimulation || intercept.interceptPayload || pinning.cooldownPrompt || intercept.cooldownPrompt,
  );
  const tunnelStatus = useTunnelLiveStatus({ refreshKey: section, paused: hasBlockingModal });
  const tourCrisis = Boolean(
    hasActiveAlertWindow ||
      routeUnavailableBanner ||
      toggles.killswitchFrozen ||
      gw.guardPauseStatus?.gate === "blocked",
  );
  const tour = useV4Tour({
    section,
    onSelectSection: selectSection,
    welcomeOpen,
    isCrisis: tourCrisis,
    hasBlockingModal,
    onboardingDone: Boolean(gw.state?.onboarding_v3_done),
  });

  useTrayEvents({
    showToast,
    openGuide,
    openBackup: () => selectSection("bunker"),
    navigateSection: (next) => {
      if (next === "cleanroom") openCleanRoom();
      else if (next === "telegram") setTelegramModalSeq((n) => n + 1);
      else if (next === "overview:quota") {
        selectSection("overview");
        if (typeof window !== "undefined") {
          window.setTimeout(() => {
            document
              .querySelector('[data-testid="quota-cockpit-card"]')
              ?.scrollIntoView({ behavior: "smooth", block: "center" });
          }, 80);
        }
      } else if (isValidV4Section(next)) selectSection(next);
    },
    runFullAudit,
    refreshState,
    pinCurrentIp: (ip) => pinning.handlePinIp(ip),
    refreshRoutes: gw.refreshRoutes,
    syncProtectionStatus: toggles.syncProtectionStatus,
    refreshProfiles: () => setProfileRefreshKey((n) => n + 1),
    checkUpdates: updater.handleCheckUpdates,
    syncTimezone: () => tz.handleSyncTz(),
    exportClaude: backup.handleExportClaude,
    openCrashTest: () => setCrashTestOpen(true),
    setKillswitchFrozen: toggles.setKillswitchFrozen,
    setInterceptPayload: intercept.setInterceptPayload,
    setGuardPauseStatus: gw.setGuardPauseStatus,
    enableSysproxyPrivileged: toggles.protection?.enableSysproxyPrivileged,
    onAdminAuthRequired: toggles.notifyAdminAuthRequired,
    guardPauseStatus: gw.guardPauseStatus,
    currentIp: gw.currentIp,
    invalidateReports: gw.invalidateReports,
    applyUpdateProgress: updater.applyUpdateProgress,
    applyUpdateAvailable: updater.applyUpdateAvailable,
    applyUpdateStatus: updater.applyUpdateStatus,
  });

  useEffect(() => {
    const needsSummary = section === "bunker" || section === "accounts" || section === "claude";
    if (needsSummary && !backup.claudeSummary) {
      backup.loadClaudeSummary();
    }
    if (section !== "checks") {
      checksAuditAttemptedRef.current = false;
    } else if (!gw.reports.anthropic && !gw.refreshing && !gw.auditError && !checksAuditAttemptedRef.current) {
      checksAuditAttemptedRef.current = true;
      runFullAudit(true, true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [section, backup.claudeSummary, gw.reports.anthropic, gw.refreshing, gw.auditError]);

  useEffect(() => {
    if (gw.startupPending) return;
    getPersonaRiskReport()
      .then(setPersonaRisk)
      .catch(() => {});
  }, [
    gw.startupPending,
    gw.state?.ip_change_cooldown_until,
    gw.state?.pinned_ip,
    gw.state?.sync_ai_tz_enabled,
    gw.activeReport?.telemetry?.ip,
    section,
  ]);

  useEffect(() => {
    if (gw.startupPending) return;
    let cancelled = false;
    getClaudeTelemetryStatus()
      .then((s) => {
        if (!cancelled) setClaudeSilenceOn(s.profile !== "off");
      })
      .catch(() => {});
    getAntigravityShieldStatus()
      .then((r) => {
        if (!cancelled) setAntigravityConfigured(Boolean(r.antigravityFullActive));
      })
      .catch(() => {});
    getBunkerStatus()
      .then((b) => { if (!cancelled) setBunkerLastBackupAt(b.settings.last_backup_at ?? b.latest_snapshot?.created_at ?? null); })
      .catch(() => {});
    scanAgentHygiene().then((h) => { if (!cancelled) setAgentHygieneReport(h); }).catch(() => {});
    getProStatus().then((p) => { if (!cancelled) setProActive(p.status === "active"); }).catch(() => {});
    if (!preflightWarmedRef.current) {
      preflightWarmedRef.current = true;
      runPreflightGuard("claude", false, false).then((p) => { if (!cancelled) setPreflightReport(p); }).catch(() => {});
    }
    return () => {
      cancelled = true;
    };
  }, [gw.startupPending, section, profileRefreshKey]);

  const version = (isTauri() && updater.updateInfo?.current_version) || APP_VERSION;

  useAppShellEvents({
    onIncomingDeepLink: v33.handleIncomingDeepLink,
    showToast,
    dismissByPrefix,
    refreshRoutes: gw.refreshRoutes,
    setRouteUnavailableBanner,
    setHideIpPref,
    setShutdownProgress,
    setQuitModalOpen,
    openCleanRoom,
  });

  useEffect(() => {
    if (updater.updaterStatus?.stage === "failed") {
      setShutdownProgress(null);
    }
  }, [updater.updaterStatus?.stage]);

  const prevRefreshingRef = useRef(gw.refreshing);
  useEffect(() => {
    const wasRefreshing = prevRefreshingRef.current;
    prevRefreshingRef.current = gw.refreshing;
    if (wasRefreshing && !gw.refreshing && gw.activeReport && gw.auditError === null) {
      setRouteUnavailableBanner((prev) => (prev ? null : prev));
      dismissByPrefix("route-unavailable:");
    }
  }, [gw.refreshing, gw.activeReport, gw.auditError, dismissByPrefix]);

  const handleToggleHideIp = async () => {
    const next = !hideIpMode;
    setHideIpPref(next);
    try {
      await setHideIpMode(next);
      await refreshState();
      showToast(next ? copy.hideIp.onToast : copy.hideIp.offToast, undefined, "info");
    } catch (err: unknown) {
      setHideIpPref(!next);
      showToast(toastCopy.genericError, humanizeErrorText(err), "error");
    }
  };

  const handleConfirmDeepLink = async ({ scope, profileId }: DeepLinkConfirmOptions) => {
    if (!pendingDeepLinkKey) return;
    const key = pendingDeepLinkKey;
    setSubmittingDeepLink(true);
    try {
      if (scope === "profile") {
        await bindUpstreamToClaudeProfile(profileId || "default", key);
        selectSection("claude");
        showToast("VPN привязан к профилю", "VPN Заставы привязан только к выбранному профилю Claude.", "success");
      } else {
        const setAsDefault = scope === "all";
        await upsertRoute(key, null, setAsDefault);
        selectSection("connect");
        showToast(
          "Ключ подключён",
          setAsDefault
            ? "Маршрут Заставы добавлен и назначен основным для всех ИИ-сервисов."
            : "Маршрут Заставы сохранён в списке без изменения текущего подключения.",
          "success",
        );
      }
      await gw.refreshRoutes();
      await refreshState();
      setPendingDeepLinkKey(null);
    } catch (err: any) {
      console.error("Failed to add deep-link route:", err);
      showToast("Ошибка подключения ключа", humanizeErrorText(err), "error");
    } finally {
      setSubmittingDeepLink(false);
    }
  };

  const handleCancelDeepLink = () => setPendingDeepLinkKey(null);

  const handleOpenSupport = async () => {
    showToast(copy.toast.supportTitle, copy.toast.supportText, "info");
    await openTelegramSupport();
  };

  const handleOpenOsClock = async () => {
    await tz.openOsClock();
    setTimezoneOpen(false);
    nav.openGuide("03-os-privacy-setup");
  };

  const handleAcknowledgeWhatsNew = async () => {
    setWhatsNewBusy(true);
    try {
      await markWhatsNewV3Seen();
      await refreshState();
    } catch {
      // ignore
    } finally {
      setWhatsNewBusy(false);
    }
  };

  const handleRestartOnboardingFromWhatsNew = async () => {
    await handleAcknowledgeWhatsNew();
    onboarding.start();
  };

  const handleDismissHint = async (hintId: string) => {
    try {
      await dismissHint(hintId);
      await refreshState();
    } catch {
      // ignore
    }
  };

  const handleOnboardingGoal = (goal?: OnboardingGoal) => {
    if (goal === "clean_room") nav.reset({ page: "clean-room", cleanRoomTab: "launchpad" });
    else if (goal === "sos") nav.reset({ page: "backup" });
    else nav.goHome();
  };

  const menuItems = useMemo<MenuEntry[]>(() => {
    const items: MenuEntry[] = [
      { id: "subscription", label: copy.menu.subscription, onSelect: nav.openSubscription },
      { id: "settings", label: copy.menu.settings, onSelect: () => setSettingsOpen(true) },
      { id: "sep-1", type: "separator" },
      { id: "events", label: copy.menu.events, onSelect: () => setEventsOpen(true) },
      { id: "rescan", label: copy.menu.rescan, disabled: gw.refreshing, onSelect: () => runFullAudit(true) },
      { id: "timezone", label: copy.menu.syncTimezone, onSelect: () => setTimezoneOpen(true) },
      {
        id: "updates",
        label: updater.checkingUpdate
          ? copy.menu.checkingUpdates
          : updater.updateInfo?.update_available
            ? copy.menu.updateTo(updater.updateInfo.latest_version)
            : copy.menu.checkUpdates,
        badge: updater.updateInfo?.update_available ? "Доступно" : undefined,
        disabled: updater.checkingUpdate,
        onSelect: () => {
          if (updater.updateInfo?.update_available) updater.setShowUpdateModal(true);
          else updater.handleCheckUpdates(false);
        },
      },
      { id: "sep-2", type: "separator" },
      { id: "ai-rhythm", label: "Ваша неделя в ИИ / AI-ритм", onSelect: () => v33.setAiRhythmOpen(true) },
      { id: "supporter", label: "Поддержать проект", onSelect: () => v33.setSupporterOpen(true) },
      { id: "onboarding", label: copy.menu.onboarding, onSelect: onboarding.start },
      { id: "support", label: copy.menu.support, onSelect: handleOpenSupport },
      { id: "about", label: copy.menu.about, onSelect: () => setAboutOpen(true) },
    ];
    if (!isTauri()) {
      items.push(
        { id: "sep-3", type: "separator" },
        { id: "sc-clean", label: copy.menu.scenarioNl, disabled: mock.scenario === "clean", onSelect: () => mock.handleSwitchScenario("clean") },
        { id: "sc-turkey", label: copy.menu.scenarioTr, disabled: mock.scenario === "turkey", onSelect: () => mock.handleSwitchScenario("turkey") },
        { id: "sc-ru", label: copy.menu.scenarioRu, disabled: mock.scenario === "ru", onSelect: () => mock.handleSwitchScenario("ru") },
      );
    }
    return items;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [gw.refreshing, updater.checkingUpdate, updater.updateInfo, mock.scenario, runFullAudit, nav.openSubscription, onboarding.start]);

  return {
    nav, onboarding, tour, toasts, showToast, dismissToast, dismissByPrefix, clearAll,
    section, selectSection, cleanRoomTab, cleanRoomStep, cleanRoomNavKey,
    sosBranch, sosNavKey, guideTarget, guideNavKey, checksProvider,
    openCleanRoom, openGuide, openChecks, openSos,
    quitModalOpen, setQuitModalOpen, telegramModalSeq, welcomeOpen, openWelcome, closeWelcome,
    hasActiveAlertWindow, settingsOpen, setSettingsOpen, crashTestOpen, setCrashTestOpen,
    timezoneOpen, setTimezoneOpen, aboutOpen, setAboutOpen, eventsOpen, setEventsOpen,
    bugReportOpen, setBugReportOpen, hasBlockingModal,
    browserSimulation, setBrowserSimulation, pendingDeepLinkKey, submittingDeepLink,
    routeUnavailableBanner, setRouteUnavailableBanner, shutdownProgress, profileRefreshKey,
    stats, gw, toggles, coworkGuard, personaRisk, whatsNewBusy, pinning, tz, updater,
    claudeSilenceOn, antigravityConfigured, bunkerLastBackupAt, tunnelStatus, proActive,
    agentHygieneReport, setAgentHygieneReport, preflightReport, setPreflightReport,
    hideIpMode, intercept, backup, version, menuItems, v33,
    handleToggleHideIp, handleConfirmDeepLink, handleCancelDeepLink, handleOpenSupport,
    handleOpenOsClock, handleAcknowledgeWhatsNew, handleRestartOnboardingFromWhatsNew,
    handleDismissHint, handleOnboardingGoal,
  };
}
