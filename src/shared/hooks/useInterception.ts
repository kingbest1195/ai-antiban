import { useCallback, useEffect, useState } from "react";
import type { RiskInterceptPayload } from "../../types";
import { resolveInterception, simulateInterception } from "../../utils/api";
import { toast as t } from "../copy/ru";
import { type CooldownOverrideInfo, parseCooldownOverrideError } from "../errors/cooldownOverride";
import { humanizeErrorText } from "../errors/humanize";
import { allowErrorText, classifyAllowError } from "../../features/alert/alertState";
import type { ShowToast } from "./useToasts";

interface Options {
  runFullAudit?: (force?: boolean, silentError?: boolean) => Promise<void>;
  showToast: ShowToast;
  /** В браузере без Tauri после симуляции показываем окно-диалог поверх страницы. */
  onSimulateInBrowser?: () => void;
}

/** Перехват запроса к ИИ в главном окне: баннер «Снять паузу», ручное разрешение, тест перехвата. */
export function useInterception({ showToast, onSimulateInBrowser }: Options) {
  const [interceptPayload, setInterceptPayload] = useState<RiskInterceptPayload | null>(null);
  const [allowError, setAllowError] = useState<string | null>(null);
  const [cooldownPrompt, setCooldownPrompt] = useState<CooldownOverrideInfo | null>(null);
  const [cooldownBusy, setCooldownBusy] = useState<boolean>(false);
  const [pendingAllowRetry, setPendingAllowRetry] = useState<(() => Promise<void>) | null>(null);
  const payloadId = interceptPayload?.id;
  useEffect(() => {
    setAllowError(null);
    setCooldownPrompt(null);
    setPendingAllowRetry(null);
  }, [payloadId]);

  const dismissCooldownOverride = useCallback(() => {
    if (cooldownBusy) return;
    setCooldownPrompt(null);
    setPendingAllowRetry(null);
  }, [cooldownBusy]);

  const confirmCooldownOverride = useCallback(async () => {
    if (cooldownBusy || !pendingAllowRetry) return;
    setCooldownBusy(true);
    try {
      await pendingAllowRetry();
      setCooldownPrompt(null);
      setPendingAllowRetry(null);
    } catch (err) {
      setCooldownPrompt(null);
      setPendingAllowRetry(null);
      setAllowError(allowErrorText(classifyAllowError(err)));
    } finally {
      setCooldownBusy(false);
    }
  }, [cooldownBusy, pendingAllowRetry]);

  const handleAllowInterception = useCallback(
    async (persistException = false) => {
      if (!interceptPayload) return;
      const targetPayload = interceptPayload;
      setAllowError(null);
      try {
        await resolveInterception(
          targetPayload.id,
          "AllowSession",
          targetPayload.provider,
          targetPayload.scope,
          persistException,
        );
        showToast(t.intercept.allowedTitle, t.intercept.allowedText, "success");
        setInterceptPayload(null);
      } catch (err) {
        const cooldown = parseCooldownOverrideError(err);
        if (cooldown) {
          setCooldownPrompt(cooldown);
          setPendingAllowRetry(() => async () => {
            await resolveInterception(
              targetPayload.id,
              "AllowSession",
              targetPayload.provider,
              targetPayload.scope,
              persistException,
              true,
            );
            showToast(t.intercept.allowedTitle, t.intercept.allowedText, "success");
            setInterceptPayload(null);
          });
          return;
        }
        // Бэкенд отказал: баннер остаётся, запросы остановлены.
        setAllowError(allowErrorText(classifyAllowError(err)));
      }
    },
    [interceptPayload, showToast],
  );

  const handlePauseUntilNetworkChange = useCallback(async () => {
    if (!interceptPayload) return;
    setAllowError(null);
    try {
      const applied = await resolveInterception(
        interceptPayload.id,
        "BlockUntilNetworkChange",
        interceptPayload.provider,
        interceptPayload.scope,
      );
      if (applied) {
        showToast(t.intercept.pausedTitle, t.intercept.pausedText, "info");
      }
      setInterceptPayload(null);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      showToast(t.intercept.pauseError, msg, "error");
    }
  }, [interceptPayload, showToast]);

  const handleSimulate = useCallback(async () => {
    try {
      await simulateInterception("anthropic");
      showToast(t.intercept.simulateTitle, t.intercept.simulateText, "info");
      if (onSimulateInBrowser) {
        onSimulateInBrowser();
      }
    } catch (err: any) {
      showToast(t.intercept.simulateError, humanizeErrorText(err), "error");
    }
  }, [onSimulateInBrowser, showToast]);

  return {
    interceptPayload,
    setInterceptPayload,
    allowError,
    cooldownPrompt,
    cooldownBusy,
    confirmCooldownOverride,
    dismissCooldownOverride,
    handleAllowInterception,
    handlePauseUntilNetworkChange,
    handleSimulate,
  };
}
