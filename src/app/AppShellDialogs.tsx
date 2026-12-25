import { useEffect, useRef, type ReactNode } from "react";
import { isTauri } from "../utils/api/client";
import { hideMainToTray } from "../utils/api/trayPopover";
import { AlertOverlay } from "../features/alert";
import { switchZastavaToUserVpnMode } from "../features/connect/switchToUserVpn";
import { hasBrowserTraffic } from "../features/coverage/coverageModel";
import {
  BugReportV4Modal,
  CooldownOverrideModal,
  CrashTestV4Modal,
  DeepLinkV4Modal,
  QuitModal,
  ShutdownModal,
  SupportSheet,
  UpdateModal,
  WeekInAiSheet,
  WelcomeSheet,
  WhatsNewModal,
  shouldShowWhatsNew,
} from "../features/popups";
import { AboutModal } from "./AboutModal";
import { EventsModal } from "./EventsModal";
import { TimezoneModal } from "./TimezoneModal";
import type { useAppShellController } from "./useAppShellController";

interface AppShellDialogsProps {
  ctrl: ReturnType<typeof useAppShellController>;
}

/** Завершает онбординг и только после записи в state.json обновляет состояние оболочки. */
export async function completeAndRefreshOnboarding(
  finish: () => Promise<unknown> | void,
  refreshState: () => Promise<unknown>,
): Promise<void> {
  await finish();
  await refreshState().catch(() => {});
}

function V4PopupBackdrop({
  open,
  onClose,
  children,
}: {
  open: boolean;
  onClose?: () => void;
  children: ReactNode;
}) {
  const backdropRef = useRef<HTMLDivElement>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open || typeof document === "undefined") return;
    if (typeof window !== "undefined" && typeof CustomEvent === "function") {
      window.dispatchEvent(new CustomEvent("zastava:modal-open"));
    }
    const previous = document.activeElement as HTMLElement | null;
    backdropRef.current?.focus();
    const onDocKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && onCloseRef.current) {
        e.stopPropagation();
        onCloseRef.current();
      }
    };
    document.addEventListener("keydown", onDocKeyDown);
    return () => {
      document.removeEventListener("keydown", onDocKeyDown);
      previous?.focus?.();
    };
  }, [open]);

  if (!open) return null;
  return (
    <div className="zs-root zs-layer">
      <div
        ref={backdropRef}
        tabIndex={-1}
        className="zs-modal__backdrop"
        onMouseDown={(e) => {
          if (onClose && e.target === e.currentTarget) onClose();
        }}
      >
        {children}
      </div>
    </div>
  );
}

/** Все листы и всплывающие модалки DS v4 главного окна. */
export function AppShellDialogs({ ctrl }: AppShellDialogsProps) {
  const {
    selectSection,
    showToast,
    quitModalOpen,
    setQuitModalOpen,
    welcomeOpen,
    closeWelcome,
    tour,
    crashTestOpen,
    setCrashTestOpen,
    timezoneOpen,
    setTimezoneOpen,
    aboutOpen,
    setAboutOpen,
    eventsOpen,
    setEventsOpen,
    bugReportOpen,
    setBugReportOpen,
    browserSimulation,
    setBrowserSimulation,
    pendingDeepLinkKey,
    submittingDeepLink,
    shutdownProgress,
    stats,
    gw,
    tz,
    updater,
    pinning,
    intercept,
    version,
    hideIpMode,
    v33,
    handleConfirmDeepLink,
    handleCancelDeepLink,
    handleOpenSupport,
    handleOpenOsClock,
    handleAcknowledgeWhatsNew,
  } = ctrl;

  const payload = intercept.interceptPayload;
  const activeDeepLinkUrl = pendingDeepLinkKey ?? v33.presetDeepLink ?? v33.setupDeepLink;
  const showWhatsNew = shouldShowWhatsNew(gw.state) && !welcomeOpen;
  const tzSynced = Boolean(tz.osTzStatus?.synced || gw.state?.sync_ai_tz_enabled);
  const activeCooldown = pinning?.cooldownPrompt
    ? {
        prompt: pinning.cooldownPrompt,
        busy: Boolean(pinning.cooldownBusy),
        onWait: () => pinning.dismissCooldownOverride?.(),
        onConfirm: () => void pinning.confirmCooldownOverride?.(),
      }
    : intercept?.cooldownPrompt
      ? {
          prompt: intercept.cooldownPrompt,
          busy: Boolean(intercept.cooldownBusy),
          onWait: () => intercept.dismissCooldownOverride?.(),
          onConfirm: () => void intercept.confirmCooldownOverride?.(),
        }
      : null;

  return (
    <>
      <SupportSheet
        open={v33.supporterOpen || Boolean(v33.supporterDeepLink)}
        onClose={v33.closeSupporter}
        supporter={v33.v33State?.supporter ?? null}
        initialKeyUrl={v33.supporterDeepLink}
        onDeepLinkConsumed={v33.consumeSupporterDeepLink}
        onNotify={showToast}
        onSupporterChange={(next) => void v33.handleSupporterChange(next)}
      />

      <WelcomeSheet
        open={welcomeOpen}
        onClose={closeWelcome}
        onSelectSection={selectSection}
        onCompleted={() => void gw.refreshState().catch(() => {})}
        onUseOwnVpn={async () => {
          await switchZastavaToUserVpnMode({
            routesSnapshot: gw.routesSnapshot,
            hasUpstreamProxy: Boolean(gw.state?.upstream_proxy),
            onRefreshRoutes: gw.refreshRoutes,
            onRefreshState: gw.refreshState,
            onAuditRefresh: () => gw.runFullAudit(false),
          }).catch(() => {});
          if (!gw.sysproxyActive) {
            await ctrl.toggles.protection.enableSysproxy().catch(() => {});
          }
        }}
        onStartTour={() => tour?.startTour()}
        onExploreSelf={() => tour?.markSectionSeen("overview")}
      />

      <WeekInAiSheet
        open={v33.aiRhythmOpen}
        onClose={() => v33.setAiRhythmOpen(false)}
        onToast={showToast}
      />

      <V4PopupBackdrop
        open={quitModalOpen && !shutdownProgress}
        onClose={() => setQuitModalOpen(false)}
      >
        <QuitModal
          tzSynced={tzSynced}
          onCancel={async () => {
            setQuitModalOpen(false);
            if (isTauri()) await hideMainToTray().catch(() => {});
          }}
        />
      </V4PopupBackdrop>

      <V4PopupBackdrop open={Boolean(shutdownProgress)}>
        <ShutdownModal onComplete={() => setQuitModalOpen(false)} />
      </V4PopupBackdrop>

      <V4PopupBackdrop
        open={Boolean(activeDeepLinkUrl)}
        onClose={() => {
          if (pendingDeepLinkKey) handleCancelDeepLink();
          if (v33.presetDeepLink) v33.clearPresetDeepLink();
          if (v33.setupDeepLink) v33.clearSetupDeepLink();
        }}
      >
        <DeepLinkV4Modal
          deepLinkUrl={activeDeepLinkUrl}
          hideIpMode={hideIpMode}
          submitting={submittingDeepLink}
          onClose={() => {
            if (pendingDeepLinkKey) handleCancelDeepLink();
            if (v33.presetDeepLink) v33.clearPresetDeepLink();
            if (v33.setupDeepLink) v33.clearSetupDeepLink();
          }}
          onConfirmKey={handleConfirmDeepLink}
          onConfirmPreset={async (preset) => {
            await v33.handleApplyPreset(preset);
            v33.clearPresetDeepLink();
          }}
          onConfirmSetupBundle={async (codeOrLink, pairGuard) => {
            const res = await v33.handleApplySetupBundle(codeOrLink, pairGuard);
            v33.clearSetupDeepLink();
            return res;
          }}
          onRollbackSetupBundle={v33.handleRollbackSetupBundle}
        />
      </V4PopupBackdrop>

      <V4PopupBackdrop
        open={updater.showUpdateModal}
        onClose={() => updater.setShowUpdateModal(false)}
      >
        <UpdateModal
          initialUpdate={updater.updateInfo}
          initialStage={updater.installingUpdate ? "downloading" : "idle"}
          initialProgress={updater.updateProgress?.percent ?? 0}
          onClose={() => updater.setShowUpdateModal(false)}
        />
      </V4PopupBackdrop>

      <V4PopupBackdrop
        open={showWhatsNew}
        onClose={() => void handleAcknowledgeWhatsNew()}
      >
        <WhatsNewModal onClose={() => void handleAcknowledgeWhatsNew()} />
      </V4PopupBackdrop>

      <V4PopupBackdrop
        open={crashTestOpen}
        onClose={() => setCrashTestOpen(false)}
      >
        <CrashTestV4Modal
          active={crashTestOpen}
          onClose={() => setCrashTestOpen(false)}
        />
      </V4PopupBackdrop>

      <TimezoneModal
        open={timezoneOpen}
        onClose={() => setTimezoneOpen(false)}
        syncing={tz.syncingTz}
        synced={tz.tzSyncedNotice}
        onSync={() => tz.handleSyncTz()}
        onOpenOsClock={handleOpenOsClock}
        hasBrowserTraffic={hasBrowserTraffic(gw.coverageSnapshot?.apps)}
      />

      <AboutModal
        open={aboutOpen}
        onClose={() => setAboutOpen(false)}
        version={version}
        onSupport={handleOpenSupport}
        isGuardian={v33.isGuardian}
        onOpenAiRhythm={() => {
          setAboutOpen(false);
          v33.setAiRhythmOpen(true);
        }}
        onOpenSupporter={() => {
          setAboutOpen(false);
          v33.setSupporterOpen(true);
        }}
      />

      <EventsModal
        open={eventsOpen}
        onClose={() => setEventsOpen(false)}
        stats={stats.gatewayStats}
      />

      <BugReportV4Modal
        open={bugReportOpen}
        onClose={() => setBugReportOpen(false)}
        onToast={showToast}
      />

      <CooldownOverrideModal
        prompt={activeCooldown?.prompt ?? null}
        busy={activeCooldown?.busy}
        onWait={() => activeCooldown?.onWait()}
        onConfirmOverride={() => activeCooldown?.onConfirm()}
      />

      {!isTauri() && (browserSimulation || payload) && (
        <AlertOverlay
          initialPayload={payload ?? undefined}
          hideIpMode={hideIpMode}
          onResolved={() => {
            const hadPayload = Boolean(payload);
            setBrowserSimulation(false);
            if (hadPayload) {
              intercept.setInterceptPayload(null);
              gw.runFullAudit(false);
            }
          }}
        />
      )}
    </>
  );
}
