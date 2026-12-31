import { Suspense, lazy, useEffect, useMemo, useState } from "react";
import { WebviewWindow } from "@tauri-apps/api/webviewWindow";
import { Button, ErrorBoundary } from "../ui";
import { isTauri } from "../utils/api/client";
import { openExternal } from "../utils/opener";
import { resolvePinnedIp } from "../shared/lib/format";
const ConnectV4Screen = lazy(() => import("../features/connect/ConnectV4Screen").then((m) => ({ default: m.ConnectV4Screen })));
import { OverviewV4Screen } from "../features/overview/OverviewV4Screen";
import type { OverviewScreenProps } from "../features/overview/OverviewScreen";
import { ToastsOverlay } from "../features/popups";
import { ShellV4Layout } from "../features/shell-v4";
import type { ShellV4SectionId } from "../features/shell-v4";
import { TourOverlay } from "../features/tour";
import { AppShellDialogs } from "./AppShellDialogs";
import { buildShellQuickActions, buildShellV4Status, routePersonaFixTarget } from "./shellV4Status";

const AntigravityV4Screen = lazy(() => import("../features/antigravity/AntigravityV4Screen").then((m) => ({ default: m.AntigravityV4Screen })));
const BunkerV4Screen = lazy(() => import("../features/bunker/BunkerV4Screen").then((m) => ({ default: m.BunkerV4Screen })));
const AccountsRiskV4Screen = lazy(() => import("../features/checks/AccountsRiskV4Screen").then((m) => ({ default: m.AccountsRiskV4Screen })));
const ChecksV4Screen = lazy(() => import("../features/checks/ChecksV4Screen").then((m) => ({ default: m.ChecksV4Screen })));
const ClaudeV4Screen = lazy(() => import("../features/claude-telemetry/ClaudeV4Screen").then((m) => ({ default: m.ClaudeV4Screen })));
const CleanRoomV4Screen = lazy(() => import("../features/clean-room/CleanRoomV4Screen").then((m) => ({ default: m.CleanRoomV4Screen })));
const ProgramsV4Screen = lazy(() => import("../features/coverage/ProgramsV4Screen").then((m) => ({ default: m.ProgramsV4Screen })));
const GuidesV4Screen = lazy(() => import("../features/guides/GuidesV4Screen").then((m) => ({ default: m.GuidesV4Screen })));
const SettingsV4Screen = lazy(() => import("../features/settings/SettingsV4Screen").then((m) => ({ default: m.SettingsV4Screen })));
const SosV4Screen = lazy(() => import("../features/sos/SosV4Screen").then((m) => ({ default: m.SosV4Screen })));

export { routePersonaFixTarget };
import { useAppShellController } from "./useAppShellController";
import "./shell.css";

const GITHUB_REPO_URL = "https://github.com/kingbest1195/ai-antiban/releases/latest";

/** Главная оболочка приложения DS v4: 12 разделов с ленивым монтированием, Sidebar, Topbar, ⌘K и листы. */
export function AppShell() {
  const ctrl = useAppShellController();
  const {
    section,
    selectSection,
    cleanRoomTab,
    cleanRoomStep,
    cleanRoomNavKey,
    sosBranch,
    sosNavKey,
    guideTarget, guideNavKey, checksProvider, openCleanRoom, openGuide, openChecks, openSos, openWelcome,
    tour, toasts, showToast, dismissToast, dismissByPrefix, clearAll,
    setCrashTestOpen, setTimezoneOpen, setAboutOpen, routeUnavailableBanner, profileRefreshKey, personaRisk, stats,
    gw,
    toggles,
    pinning,
    tz,
    updater,
    hideIpMode,
    intercept,
    backup,
    version,
    v33,
    handleToggleHideIp,
    handleDismissHint,
    handleOpenOsClock,
  } = ctrl;

  const { runFullAudit, refreshState } = gw;
  const payload = intercept.interceptPayload;
  const hasActiveAlertWindow = isTauri() && Boolean(payload);

  const [visitedPages, setVisitedPages] = useState<Set<ShellV4SectionId>>(() => new Set([section]));
  const [connectKeyFocusSeq, setConnectKeyFocusSeq] = useState(0);
  useEffect(() => {
    setVisitedPages((prev) => {
      if (prev.has(section)) return prev;
      const next = new Set(prev);
      next.add(section);
      return next;
    });
  }, [section]);

  const overviewProps: OverviewScreenProps = {
    reports: gw.reports,
    activeReport: gw.activeReport,
    state: gw.state,
    refreshing: gw.refreshing,
    auditError: gw.auditError,
    startupPending: gw.startupPending,
    partial: gw.partialAudit,
    currentIp: gw.currentIp,
    trustScore: gw.trustScore,
    gatewayStats: stats.gatewayStats,
    updateInfo: updater.updateInfo,
    coverageSnapshot: gw.coverageSnapshot,
    onCoverageSnapshot: gw.setCoverageSnapshot,
    routesSnapshot: gw.routesSnapshot,
    guardPauseStatus: gw.guardPauseStatus,
    routeUnavailableBanner,
    hideIpMode,
    dataAgeMinutes: gw.dataAgeMinutes,
    sysproxyActive: gw.sysproxyActive,
    cliProtected: toggles.cliProtected,
    killswitchFrozen: toggles.killswitchFrozen,
    onToggleSysproxy: toggles.handleToggleSysproxy,
    onToggleCli: toggles.handleToggleCliProtection,
    protection: toggles.protection,
    onToggleKillswitch: toggles.handleToggleKillswitch,
    onToast: showToast,
    onCopyIp: pinning.handleCopyIp,
    onPinIp: pinning.handlePinIp,
    onUnpinIp: pinning.handleUnpinIp,
    onToggleStrict: pinning.handleToggleStrict,
    onAllowProvider: pinning.handleAllowProvider,
    onUnblockProvider: pinning.handleUnblockProvider,
    onVerifyAndUnblockProvider: pinning.handleVerifyAndUnblockProvider,
    onRetry: () => runFullAudit(true),
    onOpenChecks: () => openChecks(),
    onFixService: (provider) => openChecks(provider),
    onOpenTimezone: () => setTimezoneOpen(true),
    onOpenUpdate: () => updater.setShowUpdateModal(true),
    onOpenCrashTest: () => setCrashTestOpen(true),
    onOpenConnect: () => selectSection("connect"),
  };

  const shellStatus = buildShellV4Status({
    sysproxyActive: gw.sysproxyActive,
    routeUnavailableBanner,
    killswitchFrozen: toggles.killswitchFrozen,
    refreshing: gw.refreshing,
    activeReport: gw.activeReport,
    partialAudit: gw.partialAudit,
    state: gw.state,
    isGuardian: v33.isGuardian,
    proActive: ctrl.proActive,
    version,
    updateInfo: updater.updateInfo,
    currentIp: gw.currentIp,
    currentCountry: gw.currentCountry,
    scanLatencyMs: gw.scanLatencyMs,
    claudeSilenceOn: ctrl.claudeSilenceOn,
    antigravityConfigured: ctrl.antigravityConfigured,
    coverageSnapshot: gw.coverageSnapshot,
    bunkerLastBackupAt: ctrl.bunkerLastBackupAt,
    routesSnapshot: gw.routesSnapshot,
    reports: gw.reports,
    tunnelStatus: ctrl.tunnelStatus,
    agentHygieneReport: ctrl.agentHygieneReport,
    guardPauseStatus: gw.guardPauseStatus,
    auditError: gw.auditError,
    staleOnError: gw.staleOnError,
    startupPending: gw.startupPending,
    trustScore: gw.trustScore,
  });

  const quickActions = useMemo(
    () =>
      buildShellQuickActions({
        hideIpMode,
        onToggleHideIp: () => void handleToggleHideIp(),
        onOpenTimezone: () => setTimezoneOpen(true),
        onOpenCrashTest: () => setCrashTestOpen(true),
        onOpenWeekInAi: () => v33.setAiRhythmOpen(true),
        onOpenAbout: () => setAboutOpen(true),
      }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [hideIpMode],
  );

  const pinned = Boolean(resolvePinnedIp(gw.state));
  const resolvedCountry =
    gw.currentCountry && gw.currentCountry !== "--"
      ? gw.currentCountry
      : gw.activeReport?.telemetry?.country_code && gw.activeReport.telemetry.country_code !== "--"
        ? gw.activeReport.telemetry.country_code
        : undefined;

  return (
    <div className="zs-root">
      <ShellV4Layout
        section={section}
        onSelectSection={selectSection}
        status={shellStatus}
        explainContext={{
          protectionOn: gw.sysproxyActive,
          pinned,
        }}
        quickActions={quickActions}
        onRefresh={() => void runFullAudit(true)}
        refreshing={gw.refreshing}
        onOpenBugReport={() => ctrl.setBugReportOpen(true)}
        onOpenSupport={() => v33.setSupporterOpen(true)}
        onOpenGithub={() => void openExternal(GITHUB_REPO_URL)}
        onTogglePower={() => void toggles.handleToggleSysproxy()}
        onCheckUpdates={() => void updater.handleCheckUpdates(false)}
        onOpenGuide={openGuide}
        onOpenSos={openSos}
        onOpenCleanRoom={openCleanRoom}
        onFocusConnectKey={() => { selectSection("connect"); setConnectKeyFocusSeq((n) => n + 1); }}
        onToast={showToast}
        onRefreshState={() => refreshState().catch(() => {})}
        openTelegramModalSeq={ctrl.telegramModalSeq}
        modalOpen={ctrl.hasBlockingModal}
        hasAlertAnchor={hasActiveAlertWindow}
        tourOpen={tour?.tourOpen}
        onStartTour={() => tour?.startTour()}
        tourOverlay={
          tour ? (
            <TourOverlay
              open={tour.tourOpen}
              step={tour.currentStep}
              stepIndex={tour.stepIndex}
              totalSteps={tour.totalSteps}
              onPrev={tour.prevStep}
              onNext={tour.nextStep}
              onSkip={tour.skipTour}
            />
          ) : null
        }
      >
        {hasActiveAlertWindow && (
          <div className="zs-alert-anchor" role="status">
            <span>Окно проверки открыто и ждёт вашего решения</span>
            <Button
              size="sm"
              variant="quiet"
              onClick={() => {
                if (!isTauri()) return;
                void WebviewWindow.getByLabel("alert-popup").then((w) => w?.setFocus());
              }}
            >
              Показать
            </Button>
          </div>
        )}

        <ErrorBoundary resetKey={section} onGoOverview={() => selectSection("overview")}>
          {visitedPages.has("overview") && (
          <div hidden={section !== "overview"}>
            <OverviewV4Screen
              {...overviewProps}
              hasActiveAlertWindow={hasActiveAlertWindow}
              v33State={v33.v33State}
              initialTunnelStatus={ctrl.tunnelStatus}
              onStarPromptDismiss={v33.handleStarPromptDismiss}
              onToggleHideIp={() => void handleToggleHideIp()}
              onOpenClaudeSection={() => selectSection("claude")}
              onOpenWeekSheet={() => v33.setAiRhythmOpen(true)}
              onRefreshRoutes={gw.refreshRoutes}
              onRefreshState={refreshState}
            />
          </div>
        )}
        <Suspense fallback={null}>
        {visitedPages.has("connect") && (
          <div hidden={section !== "connect"}>
            <ConnectV4Screen
              state={gw.state} routesSnapshot={gw.routesSnapshot} initialTunnelStatus={ctrl.tunnelStatus}
              visible={section === "connect"} paused={ctrl.hasBlockingModal}
              currentIp={gw.currentIp} currentCountry={gw.currentCountry} hideIpMode={hideIpMode}
              onRefreshState={refreshState} onRefreshRoutes={gw.refreshRoutes}
              onAuditRefresh={(providerId) => (providerId ? gw.runProviderAudit(providerId, true) : runFullAudit(true))}
              onOpenGuide={openGuide} onToast={showToast} onDismissToasts={dismissByPrefix} onDismissHint={handleDismissHint} focusKeySeq={connectKeyFocusSeq}
            />
          </div>
        )}
        {visitedPages.has("apps") && <div hidden={section !== "apps"}><ProgramsV4Screen overview={overviewProps} onRefreshState={refreshState} /></div>}

        {visitedPages.has("claude") && (
          <div hidden={section !== "claude"}>
            <ClaudeV4Screen
              currentIp={gw.currentIp}
              currentCountry={gw.currentCountry}
              hideIpMode={hideIpMode}
              routesSnapshot={gw.routesSnapshot}
              refreshTrigger={profileRefreshKey}
              visible={section === "claude"}
              onRoutesUpdated={() => gw.refreshRoutes()}
              onProfileSwitched={async () => {
                await Promise.all([refreshState(), gw.refreshRoutes()]);
                await runFullAudit(false);
              }}
              onToast={showToast}
            />
          </div>
        )}

        {visitedPages.has("antigravity") && (
          <div hidden={section !== "antigravity"}>
            <AntigravityV4Screen
              onToast={showToast}
              coverageSnapshot={gw.coverageSnapshot}
              onNavigateToPrograms={() => {
                selectSection("apps");
                requestAnimationFrame(() => requestAnimationFrame(() => {
                  document.getElementById("programs-terminal-section")?.scrollIntoView?.({ behavior: "smooth", block: "start" });
                }));
              }}
            />
          </div>
        )}

        {visitedPages.has("cleanroom") && (
          <div hidden={section !== "cleanroom"}>
            <CleanRoomV4Screen
              state={gw.state}
              report={gw.activeReport}
              routesSnapshot={gw.routesSnapshot}
              hideIpMode={hideIpMode}
              initialTab={cleanRoomTab}
              initialStep={cleanRoomStep}
              navKey={cleanRoomNavKey}
              manualKillswitch={toggles.killswitchFrozen}
              onNavigateToGuide={openGuide}
              onNavigateToConnect={() => selectSection("connect")}
              onStateUpdated={refreshState}
              onDismissHint={handleDismissHint}
              toast={showToast}
            />
          </div>
        )}

        {visitedPages.has("accounts") && (
          <div hidden={section !== "accounts"}>
            <AccountsRiskV4Screen
              initialReport={personaRisk}
              tunnelStatus={ctrl.tunnelStatus}
              backup={backup}
              visible={section === "accounts"}
              refreshKey={personaRisk?.evaluated_at ?? 0}
              onToast={showToast}
              onFixTarget={(target) =>
                routePersonaFixTarget(target, {
                  currentIp: gw.currentIp,
                  openCleanRoom: () => openCleanRoom("launchpad", 1),
                  openConnect: () => selectSection("connect"),
                  openChecks: () => openChecks(),
                  openClaude: () => selectSection("claude"),
                  openBunker: () => selectSection("bunker"),
                  pinIp: (ip) => void pinning.handlePinIp(ip),
                  openTimezone: () => setTimezoneOpen(true),
                })
              }
              onNavigateToCleanRoom={(step) => openCleanRoom("launchpad", step)}
              onNavigateToBunker={() => selectSection("bunker")}
              onNavigateToSos={() => openSos("persona")}
              onProfileSwitched={async () => {
                await Promise.all([refreshState(), gw.refreshRoutes()]);
                await runFullAudit(false);
              }}
            />
          </div>
        )}

        {visitedPages.has("bunker") && (
          <div hidden={section !== "bunker"}>
            <BunkerV4Screen backup={backup} onToast={showToast} refreshTrigger={profileRefreshKey} />
          </div>
        )}

        {visitedPages.has("checks") && (
          <div hidden={section !== "checks"}>
            <ChecksV4Screen
              report={(checksProvider && gw.reports[checksProvider]) || gw.checksReport}
              reports={gw.reports}
              partial={gw.partialAudit}
              auditError={gw.auditError}
              startupPending={gw.startupPending}
              provider={checksProvider}
              state={gw.state}
              coverageSnapshot={gw.coverageSnapshot}
              onCoverageSnapshot={gw.setCoverageSnapshot}
              hideIpMode={hideIpMode}
              protection={toggles.protection}
              onToast={showToast}
              onNavigateToGuide={openGuide}
              onSimulate={intercept.handleSimulate}
              onPinCurrentIp={pinning.handlePinIp}
              onUnpinIp={pinning.handleUnpinIp}
              onToggleStrict={pinning.handleToggleStrict}
              onSyncTimezone={() => tz.handleSyncTz()}
              syncingTimezone={tz.syncingTz}
              osTzStatus={tz.osTzStatus}
              osTzLoading={tz.osTzLoading}
              osTzError={tz.osTzError}
              onSyncOsTimezone={() => tz.syncOsTimezone(gw.activeReport?.telemetry?.timezone)}
              onRestoreOsTimezone={tz.restoreOsTimezone}
              onOpenCrashTest={() => setCrashTestOpen(true)}
              onRecheck={() => runFullAudit(true)}
              rechecking={gw.refreshing}
              dataAgeMinutes={gw.dataAgeMinutes}
              onDismissHint={handleDismissHint}
              initialPreflightReport={ctrl.preflightReport}
              onPreflightReportChange={ctrl.setPreflightReport}
              initialHygieneReport={ctrl.agentHygieneReport}
              onHygieneReportChange={ctrl.setAgentHygieneReport}
            />
          </div>
        )}

        {visitedPages.has("settings") && (
          <div hidden={section !== "settings"}>
            <SettingsV4Screen
              autoUpdateEnabled={gw.autoUpdateEnabled}
              onToggleAutoUpdate={updater.handleToggleAutoUpdate}
              hideIpMode={hideIpMode}
              onToggleHideIpMode={() => void handleToggleHideIp()}
              interceptionBehavior={gw.state?.interception_behavior}
              popupPosition={gw.state?.popup_position}
              strictPinningEnabled={gw.state?.strict_pinning_enabled}
              pinnedIp={gw.state?.pinned_ip}
              pinnedIps={gw.state?.pinned_ips}
              customAiDomains={gw.state?.custom_ai_domains}
              disabledProviders={gw.state?.disabled_providers}
              trustedExceptions={gw.state?.trusted_exceptions}
              onStateUpdated={() => refreshState().catch(() => {})}
              onToast={showToast}
              appVersion={version}
              rollbackReleases={updater.rollbackReleases}
              rollbackLoading={updater.rollbackLoading}
              rollbackLoaded={updater.rollbackLoaded}
              rollbackError={updater.rollbackError}
              rollingBackVersion={updater.rollingBackVersion}
              installingUpdate={updater.installingUpdate}
              updateProgress={updater.updateProgress}
              updaterStatus={updater.updaterStatus}
              onLoadRollbackVersions={updater.handleLoadRollbackVersions}
              onInstallRollback={updater.handleInstallRollback}
              checkingUpdate={updater.checkingUpdate}
              updateInfo={updater.updateInfo}
              lastCheckError={updater.lastCheckError}
              onCheckUpdates={() => void updater.handleCheckUpdates(false)}
              onOpenUpdateModal={() => updater.setShowUpdateModal(true)}
              onReplayOnboarding={openWelcome}
              onStartTour={() => tour?.resetAllTours()}
              onOpenOsClock={handleOpenOsClock}
              isGuardian={v33.isGuardian}
              onOpenAiRhythm={() => v33.setAiRhythmOpen(true)}
              onOpenSupporter={() => v33.setSupporterOpen(true)}
              onOpenAbout={() => setAboutOpen(true)}
            />
          </div>
        )}

        {visitedPages.has("guides") && (
          <div hidden={section !== "guides"}>
            <GuidesV4Screen
              initialGuide={guideTarget}
              navKey={guideNavKey}
              currentIp={gw.currentIp}
              hideIpMode={hideIpMode}
              currentCountry={resolvedCountry}
              currentTimezone={gw.activeReport?.telemetry?.timezone}
              onPinIp={pinning.handlePinIp}
              onSyncTimezone={() => tz.handleSyncTz()}
              onNavigateToApps={() => selectSection("apps")}
              onNavigateToChecks={() => openChecks()}
              onNavigateToConnect={() => selectSection("connect")}
              onNavigateToCleanRoom={(step) => openCleanRoom("launchpad", step)}
              onOpenPaymentTools={() => openCleanRoom("payment")}
              onToast={showToast}
            />
          </div>
        )}

        {visitedPages.has("sos") && (
          <div hidden={section !== "sos"}>
            <SosV4Screen
              initialBranch={sosBranch}
              navKey={sosNavKey}
              currentCountry={resolvedCountry}
              onNavigateToCleanRoom={(step) => openCleanRoom("launchpad", step)}
              onNavigateToPaymentGuide={() => openGuide("02-safe-payment-cards")}
              onNavigateToSmsGuide={() => openGuide("sms")}
              onNavigateToBunker={() => selectSection("bunker")}
              onOpenBugReport={() => ctrl.setBugReportOpen(true)}
              onToast={showToast}
            />
          </div>
        )}
        </Suspense>
        </ErrorBoundary>
      </ShellV4Layout>

      <ToastsOverlay toasts={toasts} onDismiss={dismissToast} onClearAll={clearAll} />
      <AppShellDialogs ctrl={ctrl} />
    </div>
  );
}
