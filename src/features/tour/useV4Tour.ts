import { useEffect, useMemo, useRef, useState } from "react";
import type { ShellV4SectionId } from "../shell-v4/types";
import { TOUR_STEPS, getTourStepsForSection } from "./tourSteps";
import type { TourStep } from "./tourSteps";
import {
  TOUR_V4_RESET_EVENT,
  readSeenTourSections,
  resetAllTours,
  writeSeenTourSections,
} from "./tourStorage";

export interface UseV4TourOptions {
  section: ShellV4SectionId;
  onSelectSection?: (section: ShellV4SectionId) => void;
  welcomeOpen?: boolean;
  isCrisis?: boolean;
  hasBlockingModal?: boolean;
  onboardingDone?: boolean;
  autoStartOnFirstVisit?: boolean;
}

export interface UseV4TourResult {
  tourOpen: boolean;
  currentStep: TourStep | null;
  stepIndex: number;
  totalSteps: number;
  seenSections: readonly ShellV4SectionId[];
  startTour: (targetSection?: ShellV4SectionId) => void;
  nextStep: () => void;
  prevStep: () => void;
  skipTour: () => void;
  resetAllTours: () => void;
  markSectionSeen: (sectionId: ShellV4SectionId) => void;
}

/** Контроллер интерактивного тура DS v4: полный сквозной тур или тур текущего раздела. */
export function useV4Tour({
  section,
  onSelectSection,
  welcomeOpen = false,
  isCrisis = false,
  hasBlockingModal = false,
  onboardingDone = false,
  autoStartOnFirstVisit = true,
}: UseV4TourOptions): UseV4TourResult {
  const [seenSections, setSeenSections] = useState<ShellV4SectionId[]>(readSeenTourSections);
  const [activeSteps, setActiveSteps] = useState<TourStep[]>([]);
  const [stepIndex, setStepIndex] = useState(0);
  const [rawOpen, setRawOpen] = useState(false);
  const selectSectionRef = useRef(onSelectSection);
  selectSectionRef.current = onSelectSection;
  const prevSectionRef = useRef(section);

  const suppressed = Boolean(welcomeOpen || isCrisis || hasBlockingModal);
  const tourOpen = rawOpen && !suppressed && activeSteps.length > 0;
  const currentStep = tourOpen ? activeSteps[stepIndex] ?? null : null;

  const markSectionSeen = useMemo(
    () => (sectionId: ShellV4SectionId) => {
      setSeenSections((prev) => {
        if (prev.includes(sectionId)) return prev;
        const next = [...prev, sectionId];
        writeSeenTourSections(next);
        return next;
      });
    },
    [],
  );

  const markManySeen = useMemo(
    () => (ids: readonly ShellV4SectionId[]) => {
      setSeenSections((prev) => {
        const next = Array.from(new Set([...prev, ...ids]));
        if (next.length === prev.length) return prev;
        writeSeenTourSections(next);
        return next;
      });
    },
    [],
  );

  const startTour = useMemo(
    () => (targetSection?: ShellV4SectionId) => {
      const steps = targetSection ? getTourStepsForSection(targetSection) : [...TOUR_STEPS];
      if (steps.length === 0) return;
      setActiveSteps(steps);
      setStepIndex(0);
      setRawOpen(true);
      selectSectionRef.current?.(steps[0].section);
    },
    [],
  );

  const nextStep = useMemo(
    () => () => {
      if (!rawOpen || activeSteps.length === 0) return;
      const current = activeSteps[stepIndex];
      if (stepIndex + 1 < activeSteps.length) {
        const next = activeSteps[stepIndex + 1];
        if (current && next.section !== current.section) {
          markSectionSeen(current.section);
          selectSectionRef.current?.(next.section);
        }
        setStepIndex(stepIndex + 1);
        return;
      }
      markManySeen(activeSteps.map((s) => s.section));
      setRawOpen(false);
    },
    [rawOpen, activeSteps, stepIndex, markSectionSeen, markManySeen],
  );

  const prevStep = useMemo(
    () => () => {
      if (!rawOpen || stepIndex <= 0) return;
      const current = activeSteps[stepIndex];
      const prev = activeSteps[stepIndex - 1];
      if (current && prev && prev.section !== current.section) {
        selectSectionRef.current?.(prev.section);
      }
      setStepIndex(stepIndex - 1);
    },
    [rawOpen, activeSteps, stepIndex],
  );

  const skipTour = useMemo(
    () => () => {
      if (activeSteps.length > 0) {
        markManySeen(activeSteps.map((s) => s.section));
      } else {
        markSectionSeen(section);
      }
      setRawOpen(false);
    },
    [activeSteps, markManySeen, markSectionSeen, section],
  );

  const triggerReset = useMemo(
    () => () => {
      resetAllTours();
    },
    [],
  );

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.addEventListener !== "function") return;
    const handleReset = () => {
      setSeenSections([]);
      setActiveSteps([...TOUR_STEPS]);
      setStepIndex(0);
      setRawOpen(true);
      if (TOUR_STEPS[0]) {
        selectSectionRef.current?.(TOUR_STEPS[0].section);
      }
    };
    window.addEventListener(TOUR_V4_RESET_EVENT, handleReset);
    return () => window.removeEventListener(TOUR_V4_RESET_EVENT, handleReset);
  }, []);

  useEffect(() => {
    const prevSection = prevSectionRef.current;
    prevSectionRef.current = section;
    if (prevSection !== section && rawOpen) {
      const step = activeSteps[stepIndex];
      if (step && step.section !== section) {
        markSectionSeen(step.section);
        setRawOpen(false);
        return;
      }
    }
    if (!autoStartOnFirstVisit || !onboardingDone || suppressed || rawOpen) return;
    if (seenSections.includes(section)) return;
    const sectionSteps = getTourStepsForSection(section);
    if (sectionSteps.length === 0) return;
    setActiveSteps(sectionSteps);
    setStepIndex(0);
    setRawOpen(true);
  }, [autoStartOnFirstVisit, onboardingDone, suppressed, rawOpen, seenSections, section, activeSteps, stepIndex, markSectionSeen]);

  return useMemo(
    () => ({
      tourOpen,
      currentStep,
      stepIndex,
      totalSteps: activeSteps.length,
      seenSections,
      startTour,
      nextStep,
      prevStep,
      skipTour,
      resetAllTours: triggerReset,
      markSectionSeen,
    }),
    [
      tourOpen,
      currentStep,
      stepIndex,
      activeSteps.length,
      seenSections,
      startTour,
      nextStep,
      prevStep,
      skipTour,
      triggerReset,
      markSectionSeen,
    ],
  );
}
