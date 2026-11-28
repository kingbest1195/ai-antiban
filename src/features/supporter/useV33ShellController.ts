import { useCallback, useEffect, useState } from "react";
import type { ShowToast } from "../../shared/hooks";
import {
  getV33State,
  type SafePresetV1,
  type SupporterState,
  type V33State,
} from "../../utils/api/supporter";
import { useV33DeepLinks } from "./useV33DeepLinks";

export interface CrisisStateInput {
  killswitchFrozen?: boolean;
  sysproxyActive?: boolean;
  overallStatus?: string | null;
  verdictTone?: "ok" | "warn" | "danger";
  routeUnavailable?: boolean;
  hasInterceptAlert?: boolean;
  guardGate?: string | null;
}

/**
 * Антикризисный предохранитель: возвращает true в любой тревожной/остановленной/офлайн ситуации,
 * чтобы StarNudgeBanner и любые промо-подсказки были гарантированно скрыты.
 */
export function isCrisisNetworkState(input: CrisisStateInput): boolean {
  return Boolean(
    input.killswitchFrozen ||
      input.routeUnavailable ||
      input.hasInterceptAlert ||
      input.guardGate === "blocked" ||
      input.overallStatus === "red" ||
      input.verdictTone === "danger" ||
      input.sysproxyActive === false,
  );
}

export interface UseV33ShellControllerOptions {
  showToast: ShowToast;
  onRouteKey: (rawUrl: string) => void;
}

/** Изолированный контроллер v3.3.0 для AppShell: pre-routing deep-links, Страж и AI-ритм. */
export function useV33ShellController({ showToast, onRouteKey }: UseV33ShellControllerOptions) {
  const [v33State, setV33State] = useState<V33State | null>(null);
  const [aiRhythmOpen, setAiRhythmOpen] = useState(false);
  const [supporterOpen, setSupporterOpen] = useState(false);

  const refreshV33State = useCallback(async () => {
    try {
      const next = await getV33State();
      setV33State(next);
      return next;
    } catch {
      return null;
    }
  }, []);

  useEffect(() => {
    let active = true;
    getV33State()
      .then((next) => {
        if (active) setV33State(next);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const onInvalidDeepLink = useCallback(
    (reason: string) => {
      showToast("Некорректная ссылка", reason, "error");
    },
    [showToast],
  );

  const deepLinks = useV33DeepLinks({
    onRouteKey,
    onInvalidDeepLink,
  });

  const handleSupporterChange = useCallback(
    async (next: SupporterState | null) => {
      setV33State((prev) => ({
        star_prompt_dismissed: prev?.star_prompt_dismissed ?? false,
        ai_dna_hide_vpn: prev?.ai_dna_hide_vpn ?? false,
        supporter: next,
      }));
      await refreshV33State();
    },
    [refreshV33State],
  );

  const handleStarPromptDismiss = useCallback((next: V33State) => {
    setV33State(next);
  }, []);

  const handleApplyPreset = useCallback(
    async (preset: SafePresetV1) => {
      const details = [
        preset.label,
        preset.preferred_country ? `Рекомендуемая страна: ${preset.preferred_country}` : null,
      ]
        .filter(Boolean)
        .join(" · ");
      showToast(`Пресет «${preset.name}» применён`, details || "Настройки маршрута импортированы безопасно.", "success");
    },
    [showToast],
  );

  const closeSupporter = useCallback(() => {
    setSupporterOpen(false);
    deepLinks.clearSupporterDeepLink();
  }, [deepLinks.clearSupporterDeepLink]);

  return {
    v33State,
    isGuardian: Boolean(v33State?.supporter),
    refreshV33State,
    aiRhythmOpen,
    setAiRhythmOpen,
    supporterOpen,
    setSupporterOpen,
    closeSupporter,
    supporterDeepLink: deepLinks.supporterDeepLink,
    presetDeepLink: deepLinks.presetDeepLink,
    clearPresetDeepLink: deepLinks.clearPresetDeepLink,
    handleIncomingDeepLink: deepLinks.handleIncomingDeepLink,
    handleSupporterChange,
    handleStarPromptDismiss,
    handleApplyPreset,
  };
}
