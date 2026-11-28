import type { useAppShellController } from "../../app/useAppShellController";
import type { ShellPage } from "../../shared/hooks";
import { shouldShowWhatsNew } from "../shell-v3";
import { MascotTourBubble } from "./MascotTourBubble";
import { useMicroTour } from "./useMicroTour";

export interface MicroTourOverlayProps {
  page: ShellPage;
  ctrl?: ReturnType<typeof useAppShellController>;
  onboardingOpen?: boolean;
  isCrisis?: boolean;
  hasBlockingModal?: boolean;
  guardian?: boolean;
}

/** Лёгкий слой пошаговых подсказок маскота: 1 строка подключения в AppShell. */
export function MicroTourOverlay({
  page,
  ctrl,
  onboardingOpen: onboardingProp = false,
  isCrisis: isCrisisProp = false,
  hasBlockingModal: hasBlockingModalProp = false,
  guardian: guardianProp = false,
}: MicroTourOverlayProps) {
  const onboardingOpen = ctrl ? Boolean(ctrl.onboarding?.open) : onboardingProp;
  const isCrisis = ctrl
    ? Boolean(
        ctrl.intercept?.interceptPayload ||
          ctrl.browserSimulation ||
          ctrl.routeUnavailableBanner ||
          ctrl.toggles?.killswitchFrozen ||
          ctrl.gw?.activeReport?.overall_status === "red" ||
          ctrl.gw?.guardPauseStatus?.gate === "blocked",
      )
    : isCrisisProp;
  const hasBlockingModal = ctrl
    ? Boolean(
        ctrl.settingsOpen ||
          ctrl.crashTestOpen ||
          ctrl.timezoneOpen ||
          ctrl.aboutOpen ||
          ctrl.eventsOpen ||
          ctrl.updater?.showUpdateModal ||
          ctrl.pendingDeepLinkKey ||
          ctrl.v33?.aiRhythmOpen ||
          ctrl.v33?.supporterOpen ||
          ctrl.v33?.supporterDeepLink ||
          ctrl.v33?.presetDeepLink ||
          ctrl.shutdownProgress ||
          (shouldShowWhatsNew(ctrl.gw?.state) && !onboardingOpen),
      )
    : hasBlockingModalProp;
  const guardian = ctrl ? Boolean(ctrl.v33?.isGuardian) : guardianProp;

  const tour = useMicroTour({
    page,
    onboardingOpen,
    isCrisis,
    hasBlockingModal,
  });

  if (!tour.open || !tour.step) {
    return null;
  }

  return (
    <MascotTourBubble
      step={tour.step}
      stepIndex={tour.stepIndex}
      totalSteps={tour.totalSteps}
      isLast={tour.isLast}
      guardian={guardian}
      onNext={tour.next}
      onFinish={tour.finish}
      onDismiss={tour.dismiss}
    />
  );
}
