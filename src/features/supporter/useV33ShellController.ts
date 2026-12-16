import { useCallback, useEffect, useState } from "react";
import type { ShowToast } from "../../shared/hooks";
import {
  applyPresetDeepLink,
  getV33State,
  type AppliedPresetSummary,
  type SafePresetV1,
  type SupporterState,
  type V33State,
} from "../../utils/api/supporter";
import {
  applySetupBundle,
  rollbackLastSetupBundle,
  type SetupBundleApplyResult,
} from "../../utils/api/setupBundle";
import { humanizeErrorText } from "../../shared/errors";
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
  onPresetApplied?: (applied: AppliedPresetSummary | null) => Promise<unknown> | void;
  onSetupBundleChanged?: () => Promise<unknown> | void;
}

/** Изолированный контроллер v3.3.0 для AppShell: pre-routing deep-links, Страж и AI-ритм. */
export function useV33ShellController({
  showToast,
  onRouteKey,
  onPresetApplied,
  onSetupBundleChanged,
}: UseV33ShellControllerOptions) {
  const [v33State, setV33State] = useState<V33State | null>(null);
  const [aiRhythmOpen, setAiRhythmOpen] = useState(false);
  const [supporterOpen, setSupporterOpen] = useState(false);
  const [pendingPreset, setPendingPreset] = useState<SafePresetV1 | null>(null);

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
    onToast: showToast,
    onProActivated: onSetupBundleChanged,
    onInvalidDeepLink,
  });

  const pendingPresetUrl = deepLinks.presetDeepLink;

  useEffect(() => {
    if (!pendingPresetUrl) setPendingPreset(null);
  }, [pendingPresetUrl]);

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
    async (preset: SafePresetV1, rawUrl?: string): Promise<AppliedPresetSummary | null> => {
      const targetUrl = rawUrl ?? pendingPresetUrl;
      setPendingPreset(preset);
      let applied: AppliedPresetSummary | null = null;
      if (targetUrl) {
        applied = await applyPresetDeepLink(targetUrl);
        await refreshV33State();
        await Promise.resolve(onPresetApplied?.(applied)).catch(() => {});
      }
      const country = applied?.preferred_country ?? preset.preferred_country;
      const details = [
        preset.label,
        country ? `Рекомендуемая страна: ${country}` : null,
        applied?.applied_fields.length ? `Обновлено полей: ${applied.applied_fields.length}` : null,
      ]
        .filter(Boolean)
        .join(" · ");
      showToast(
        `Пресет «${applied?.name ?? preset.name}» применён`,
        details || "Настройки маршрута сохранены безопасно.",
        "success",
      );
      return applied;
    },
    [onPresetApplied, pendingPresetUrl, refreshV33State, showToast],
  );

  const closeSupporter = useCallback(() => {
    setSupporterOpen(false);
    deepLinks.clearSupporterDeepLink();
  }, [deepLinks.clearSupporterDeepLink]);

  const consumeSupporterDeepLink = useCallback(() => {
    setSupporterOpen(true);
    deepLinks.clearSupporterDeepLink();
  }, [deepLinks.clearSupporterDeepLink]);

  const clearPresetDeepLink = useCallback(() => {
    setPendingPreset(null);
    deepLinks.clearPresetDeepLink();
  }, [deepLinks.clearPresetDeepLink]);

  const handleRollbackSetupBundle = useCallback(async () => {
    try {
      const res = await rollbackLastSetupBundle();
      await Promise.resolve(onSetupBundleChanged?.()).catch(() => {});
      showToast("Изменения отменены", res.message, "info");
    } catch (err) {
      showToast("Не удалось откатить настройки", humanizeErrorText(err), "error");
    }
  }, [onSetupBundleChanged, showToast]);

  const handleApplySetupBundle = useCallback(
    async (codeOrLink: string, pairGuard: boolean): Promise<SetupBundleApplyResult> => {
      const res = await applySetupBundle(codeOrLink, pairGuard);
      await Promise.resolve(onSetupBundleChanged?.()).catch(() => {});
      const summaryParts = [
        res.added_routes > 0 ? `Добавлено маршрутов: ${res.added_routes}` : null,
        res.created_clean_room ? `Создан профиль «${res.created_clean_room}»` : null,
        res.guard_paired ? "Уведомления в Telegram подключены" : null,
      ].filter(Boolean);
      showToast(
        `Код ${res.code} применён`,
        summaryParts.join(" · ") || "Настройки и защита успешно обновлены.",
        "success",
        res.can_rollback
          ? {
              label: "Откатить изменения",
              onClick: () => {
                void handleRollbackSetupBundle();
              },
            }
          : undefined,
      );
      return res;
    },
    [handleRollbackSetupBundle, onSetupBundleChanged, showToast],
  );

  return {
    v33State,
    isGuardian: Boolean(v33State?.supporter),
    refreshV33State,
    aiRhythmOpen,
    setAiRhythmOpen,
    supporterOpen,
    setSupporterOpen,
    closeSupporter,
    consumeSupporterDeepLink,
    clearSupporterDeepLink: deepLinks.clearSupporterDeepLink,
    supporterDeepLink: deepLinks.supporterDeepLink,
    presetDeepLink: deepLinks.presetDeepLink,
    setupDeepLink: deepLinks.setupDeepLink,
    clearSetupDeepLink: deepLinks.clearSetupDeepLink,
    pendingPresetUrl,
    pendingPreset,
    setPendingPreset,
    clearPresetDeepLink,
    handleIncomingDeepLink: deepLinks.handleIncomingDeepLink,
    handleSupporterChange,
    handleStarPromptDismiss,
    handleApplyPreset,
    handleApplySetupBundle,
    handleRollbackSetupBundle,
  };
}
