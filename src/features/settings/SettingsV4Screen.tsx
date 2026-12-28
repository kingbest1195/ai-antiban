import { useState } from "react";
import type {
  InterceptionBehavior,
  PopupPosition,
  RollbackReleaseInfo,
  UpdateCheckResult,
  UpdateProgressPayload,
  UpdateStatusPayload,
} from "../../types";
import type { ShowToast } from "../../shared/hooks";
import { APP_VERSION } from "../../shared/version";
import { ConfirmModal } from "../../ui";
import { settings as copy } from "../../shared/copy/ru";
import { AboutModal } from "../../app/AboutModal";
import { AutostartV4Section } from "./sections/AutostartV4Section";
import { BehaviorV4Section } from "./sections/BehaviorV4Section";
import { CommunityV4Section } from "./sections/CommunityV4Section";
import { MonitoringSection } from "./sections/MonitoringSection";
import { SystemGuardSection } from "./sections/SystemGuardSection";
import { SystemV4Section } from "./sections/SystemV4Section";
import { TelegramGuardRow } from "./sections/TelegramGuardRow";
import { ProQuotaSection } from "./sections/ProQuotaSection";
import { UpdatesSection } from "./sections/UpdatesSection";
import { SettingsDevicesCard } from "./SettingsDevicesCard";
import { useSettingsController } from "./useSettingsController";
import { useSettingsV4State } from "./useSettingsV4State";
import "../../styles/za-v51-sections.css";
import "./settings.css";

export interface SettingsV4ScreenProps {
  autoUpdateEnabled: boolean;
  onToggleAutoUpdate: (enabled: boolean) => Promise<void>;
  hideIpMode?: boolean;
  onToggleHideIpMode?: () => void;
  interceptionBehavior?: InterceptionBehavior;
  popupPosition?: PopupPosition;
  strictPinningEnabled?: boolean;
  pinnedIp?: string | null;
  pinnedIps?: Record<string, string>;
  customAiDomains?: string[];
  disabledProviders?: string[];
  trustedExceptions?: Record<string, string[]>;
  onStateUpdated?: () => Promise<unknown> | void;
  onToast?: ShowToast;
  appVersion?: string;
  rollbackReleases?: RollbackReleaseInfo[];
  rollbackLoading?: boolean;
  rollbackLoaded?: boolean;
  rollbackError?: string | null;
  rollingBackVersion?: string | null;
  installingUpdate?: boolean;
  updateProgress?: UpdateProgressPayload | null;
  updaterStatus?: UpdateStatusPayload | null;
  onLoadRollbackVersions?: () => Promise<void>;
  onInstallRollback?: (version: string) => Promise<void>;
  checkingUpdate?: boolean;
  updateInfo?: UpdateCheckResult | null;
  lastCheckError?: string | null;
  onCheckUpdates?: () => Promise<void> | void;
  onOpenUpdateModal?: () => void;
  onReplayOnboarding?: () => void;
  onStartTour?: () => void;
  onOpenOsClock?: () => void;
  isGuardian?: boolean;
  onOpenAiRhythm?: () => void;
  onOpenSupporter?: () => void;
  onOpenAbout?: () => void;
}

/** Экран «Настройки» DS v5.1: тёмный верх + лист с секциями, «Устройства» (при сигнале iOS) и Zero-Regression §11.5 #1–#10. */
export function SettingsV4Screen({
  autoUpdateEnabled,
  onToggleAutoUpdate,
  hideIpMode = false,
  onToggleHideIpMode,
  interceptionBehavior: propBehavior,
  popupPosition: propPosition,
  strictPinningEnabled: propStrictPinningEnabled,
  pinnedIp: propPinnedIp,
  pinnedIps: propPinnedIps,
  customAiDomains: propCustomDomains,
  disabledProviders: propDisabledProviders,
  trustedExceptions: propTrustedExceptions,
  onStateUpdated,
  onToast,
  appVersion = APP_VERSION,
  rollbackReleases = [],
  rollbackLoading = false,
  rollbackLoaded = false,
  rollbackError = null,
  rollingBackVersion = null,
  installingUpdate = false,
  updateProgress = null,
  updaterStatus = null,
  onLoadRollbackVersions,
  onInstallRollback,
  checkingUpdate = false,
  updateInfo = null,
  lastCheckError = null,
  onCheckUpdates,
  onOpenUpdateModal,
  onReplayOnboarding,
  onStartTour,
  onOpenOsClock,
  isGuardian = false,
  onOpenAiRhythm,
  onOpenSupporter,
  onOpenAbout,
}: SettingsV4ScreenProps) {
  const [aboutOpen, setAboutOpen] = useState(false);

  const ctrl = useSettingsController({
    open: true,
    autoUpdateEnabled,
    onToggleAutoUpdate,
    hideIpMode,
    propBehavior,
    propPosition,
    propStrictPinningEnabled,
    propPinnedIp,
    propPinnedIps,
    propCustomDomains,
    propDisabledProviders,
    propTrustedExceptions,
    onStateUpdated,
    onToast,
    rollbackLoaded,
    rollbackLoading,
    onLoadRollbackVersions,
  });

  const v4State = useSettingsV4State({ onToast });

  return (
    <div className="za5-scr" data-testid="settings-v4-screen">
      <section className="za5-hero za5-ton za5-settings-hero" aria-label="Настройки">
        <div className="za5-hero-in">
          <h1 className="za5-d2">Настройки</h1>
          <p className="za5-sub">
            Застава {appVersion}. Чаты не читает, на наши серверы ничего не шлёт
          </p>
        </div>
      </section>

      <div className="za5-sheet za-page">
        <div data-tour="settings-behavior">
          <BehaviorV4Section
            behavior={ctrl.behavior}
            windowCorner={v4State.windowCorner}
            strictPinningEnabled={ctrl.strictPinningEnabled}
            strictPinningBusy={ctrl.strictPinningBusy}
            hasAnyPinnedIp={ctrl.hasAnyPinnedIp}
            onBehaviorChange={ctrl.handleBehaviorChange}
            onWindowCornerChange={v4State.setWindowCorner}
            onToggleStrictPinning={ctrl.handleToggleStrictPinning}
          />
        </div>

        <AutostartV4Section
          autostartStatus={ctrl.autostartStatus}
          autostartBusy={ctrl.autostartBusy}
          onToggleAutostart={ctrl.handleToggleAutostart}
          coworkStatus={ctrl.coworkStatus}
          coworkBusy={ctrl.coworkBusy}
          onRefreshCoworkGuard={ctrl.handleRefreshCoworkGuard}
          onToast={onToast}
        />

        <SystemV4Section
          cliMode={ctrl.cliMode}
          terminalBusy={ctrl.terminalBusy}
          onCliModeChange={ctrl.handleCliModeChange}
          editorTz={ctrl.syncTz}
          editorTzBusy={ctrl.terminalBusy}
          onToggleEditorTz={ctrl.handleToggleSyncTz}
          keepTzOnExit={ctrl.keepOsTzOnExit}
          keepTzBusy={ctrl.keepOsTzBusy}
          onToggleKeepTzOnExit={ctrl.handleToggleKeepOsTzOnExit}
          osTzStatus={ctrl.osTz.osTzStatus}
          osTzLoading={ctrl.osTz.osTzLoading}
          osTzError={ctrl.osTz.osTzError}
          onSyncOsTimezone={ctrl.osTz.syncOsTimezone}
          onRestoreOsTimezone={ctrl.osTz.restoreOsTimezone}
          onOpenOsClock={onOpenOsClock}
          splitVpn={ctrl.splitTunnelMode}
          splitVpnBusy={ctrl.splitTunnelBusy}
          onToggleSplitVpn={ctrl.handleToggleSplitTunnel}
          hideIpMode={hideIpMode}
          onToggleHideIpMode={onToggleHideIpMode}
          cleaningProxy={ctrl.cleaningProxy}
          proxyResult={ctrl.proxyResult}
          onRequestCleanProxy={() => ctrl.setConfirmProxy(true)}
        />

        <section className="za-settings-group">
          <h2 className="za5-t1">{copy.updates.section}</h2>
          <div className="zs-card">
            <UpdatesSection
              appVersion={appVersion}
              autoUpdateEnabled={autoUpdateEnabled}
              updatingToggle={ctrl.updatingToggle}
              onToggleAutoUpdate={ctrl.handleToggleAutoUpdate}
              rollbackReleases={rollbackReleases}
              rollbackLoading={rollbackLoading}
              rollbackLoaded={rollbackLoaded}
              rollbackError={rollbackError}
              rollingBackVersion={rollingBackVersion}
              installingUpdate={installingUpdate}
              updateProgress={updateProgress}
              updaterStatus={updaterStatus}
              confirmRollbackVersion={ctrl.confirmRollbackVersion}
              setConfirmRollbackVersion={ctrl.setConfirmRollbackVersion}
              onLoadRollbackVersions={onLoadRollbackVersions}
              onInstallRollback={onInstallRollback}
              checkingUpdate={checkingUpdate}
              updateInfo={updateInfo}
              lastCheckError={lastCheckError}
              onCheckUpdates={onCheckUpdates}
              onOpenUpdateModal={onOpenUpdateModal}
            />
          </div>
        </section>

        <TelegramGuardRow onToast={onToast} onStateUpdated={onStateUpdated} />

        <ProQuotaSection onToast={onToast} />

        <SettingsDevicesCard onToast={onToast} />

        <section className="za-settings-group">
          <h2 className="za5-t1">Под капотом: служба, подсказки и диагностика</h2>
          <div className="zs-card">
            <SystemGuardSection
              autoUpdateEnabled={autoUpdateEnabled}
              coworkStatus={ctrl.coworkStatus}
              coworkBusy={ctrl.coworkBusy}
              coworkError={ctrl.coworkError}
              onInstallCoworkGuard={ctrl.handleInstallCoworkGuard}
              onRefreshCoworkGuard={ctrl.handleRefreshCoworkGuard}
              exportBusy={ctrl.exportBusy}
              onExportDiagnostics={ctrl.handleExportDiagnostics}
              previewItems={ctrl.previewItems}
              previewLoading={ctrl.previewLoading}
              previewError={ctrl.previewError}
              previewOpen={ctrl.previewOpen}
              onTogglePreview={() => ctrl.setPreviewOpen((v) => !v)}
              hintsResetBusy={ctrl.hintsResetBusy}
              onResetDismissedHints={ctrl.handleResetDismissedHints}
              onReplayOnboarding={onReplayOnboarding}
              onStartTour={onStartTour}
            />
          </div>
        </section>

        <section className="za-settings-group">
          <h2 className="za5-t1">Сервисы под наблюдением и исключения</h2>
          <div className="zs-card">
            <MonitoringSection
              disabledSet={ctrl.disabledSet}
              monitoringBusy={ctrl.monitoringBusy}
              exceptionEntries={ctrl.exceptionEntries}
              exceptionsBusy={ctrl.exceptionsBusy}
              hideIpMode={hideIpMode}
              customDomains={ctrl.customDomains}
              newDomainInput={ctrl.newDomainInput}
              domainBusy={ctrl.domainBusy}
              proxyGithubOauth={ctrl.proxyGithubOauth}
              proxyGithubOauthBusy={ctrl.proxyGithubOauthBusy}
              proxyXOauth={ctrl.proxyXOauth}
              proxyXOauthBusy={ctrl.proxyXOauthBusy}
              providerLabel={ctrl.providerLabel}
              onToggleProviderMonitoring={ctrl.handleToggleProviderMonitoring}
              onToggleProxyGithubOauth={ctrl.handleToggleProxyGithubOauth}
              onToggleProxyXOauth={ctrl.handleToggleProxyXOauth}
              onRemoveTrustedException={ctrl.handleRemoveTrustedException}
              onClearTrustedExceptions={ctrl.handleClearTrustedExceptions}
              onNewDomainInputChange={ctrl.setNewDomainInput}
              onAddDomain={ctrl.handleAddDomain}
              onRemoveDomain={ctrl.handleRemoveDomain}
            />
          </div>
        </section>

        <CommunityV4Section
          appVersion={appVersion}
          isGuardian={isGuardian}
          onOpenAiRhythm={onOpenAiRhythm}
          onOpenSupporter={onOpenSupporter}
          onOpenAbout={onOpenAbout ?? (() => setAboutOpen(true))}
        />
      </div>

      <ConfirmModal
        open={ctrl.confirmGlobal}
        title={copy.terminal.mode.confirmTitle}
        confirmLabel={copy.terminal.mode.confirmAction}
        busy={ctrl.terminalBusy}
        onConfirm={async () => {
          await ctrl.applyCliMode("global_terminal");
          ctrl.setConfirmGlobal(false);
        }}
        onCancel={() => ctrl.setConfirmGlobal(false)}
      >
        {copy.terminal.mode.confirmText}
      </ConfirmModal>

      <ConfirmModal
        open={ctrl.confirmProxy}
        title={copy.proxy.confirmTitle}
        confirmLabel={copy.proxy.confirmAction}
        busy={ctrl.cleaningProxy}
        busyLabel={copy.proxy.working}
        onConfirm={ctrl.handleCleanOsProxy}
        onCancel={() => ctrl.setConfirmProxy(false)}
      >
        {copy.proxy.confirmText}
      </ConfirmModal>

      {!onOpenAbout && (
        <AboutModal
          open={aboutOpen}
          onClose={() => setAboutOpen(false)}
          version={appVersion}
          onSupport={() => {
            setAboutOpen(false);
            onOpenSupporter?.();
          }}
          isGuardian={isGuardian}
          onOpenAiRhythm={onOpenAiRhythm}
          onOpenSupporter={onOpenSupporter}
        />
      )}
    </div>
  );
}
