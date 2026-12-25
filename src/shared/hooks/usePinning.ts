import { useCallback, useEffect, useRef, useState } from "react";
import type { AppStateData, ProviderId } from "../../types";
import {
  allowProviderSession,
  pinCurrentIp,
  toggleStrictPinning,
  unblockProvider,
  unpinIp,
  verifyAndUnblockProvider,
} from "../../utils/api";
import { writeClipboard } from "../lib/clipboard";
import { formatIp } from "../lib/format";
import { common, providers, toast as t } from "../copy/ru";
import {
  type CooldownOverrideInfo,
  humanizeErrorText,
  parseCooldownOverrideError,
} from "../errors";
import type { ShowToast } from "./useToasts";

interface Options {
  state: AppStateData | null;
  refreshState: () => Promise<AppStateData>;
  runFullAudit: (force?: boolean, silentError?: boolean) => Promise<void>;
  showToast: ShowToast;
  currentIp: string;
  hideIpMode?: boolean;
}

/** Закрепление IP, строгий режим, копирование IP и ручное снятие блока с ИИ-сервисов. */
export function usePinning({ state, refreshState, runFullAudit, showToast, currentIp, hideIpMode = false }: Options) {
  const [copiedIp, setCopiedIp] = useState<boolean>(false);
  const [cooldownPrompt, setCooldownPrompt] = useState<CooldownOverrideInfo | null>(null);
  const [cooldownBusy, setCooldownBusy] = useState<boolean>(false);
  const [pendingCooldownAction, setPendingCooldownAction] = useState<{
    errorTitle: string;
    run: () => Promise<void>;
  } | null>(null);
  const copiedTimer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(copiedTimer.current), []);

  const dismissCooldownOverride = useCallback(() => {
    if (cooldownBusy) return;
    setCooldownPrompt(null);
    setPendingCooldownAction(null);
  }, [cooldownBusy]);

  const confirmCooldownOverride = useCallback(async () => {
    if (cooldownBusy || !pendingCooldownAction) return;
    setCooldownBusy(true);
    try {
      await pendingCooldownAction.run();
      setCooldownPrompt(null);
      setPendingCooldownAction(null);
    } catch (err: unknown) {
      setCooldownPrompt(null);
      setPendingCooldownAction(null);
      showToast(pendingCooldownAction.errorTitle, humanizeErrorText(err), "error");
    } finally {
      setCooldownBusy(false);
    }
  }, [cooldownBusy, pendingCooldownAction, showToast]);

  const handleCopyIp = useCallback(async () => {
    if (!currentIp || currentIp === "--") return;
    const ok = await writeClipboard(currentIp);
    if (!ok) {
      showToast(t.ipCopyError, common.copyFailText, "error");
      return;
    }
    setCopiedIp(true);
    showToast(t.ipCopied, formatIp(currentIp, hideIpMode), "success");
    window.clearTimeout(copiedTimer.current);
    copiedTimer.current = window.setTimeout(() => setCopiedIp(false), 2000);
  }, [currentIp, hideIpMode, showToast]);

  const handlePinIp = useCallback(
    async (ip: string, provider?: ProviderId) => {
      const completePin = async () => {
        await refreshState();
        showToast(t.pinned, t.pinnedText(formatIp(ip, hideIpMode)), "success");
        runFullAudit(false);
      };
      try {
        await pinCurrentIp(ip, provider);
        await completePin();
      } catch (err: unknown) {
        const cooldown = parseCooldownOverrideError(err);
        if (cooldown) {
          setCooldownPrompt(cooldown);
          setPendingCooldownAction({
            errorTitle: t.pinError,
            run: async () => {
              await pinCurrentIp(ip, provider, true);
              await completePin();
            },
          });
          return;
        }
        showToast(t.pinError, humanizeErrorText(err), "error");
      }
    },
    [hideIpMode, refreshState, runFullAudit, showToast],
  );

  const handleUnpinIp = useCallback(
    async (provider?: ProviderId) => {
      try {
        await unpinIp(provider);
        await refreshState();
        showToast(t.unpinned, t.unpinnedText, "info");
        runFullAudit(false);
      } catch (err: unknown) {
        showToast(t.genericError, humanizeErrorText(err), "error");
      }
    },
    [refreshState, runFullAudit, showToast],
  );

  const handleToggleStrict = useCallback(async () => {
    if (!state) return;
    try {
      const next = !state.strict_pinning_enabled;
      await toggleStrictPinning(next);
      await refreshState();
      showToast(
        next ? t.strictOn : t.strictOff,
        next ? t.strictOnText : t.strictOffText,
        next ? "warning" : "info",
      );
      runFullAudit(false);
    } catch (err: unknown) {
      showToast(t.genericError, humanizeErrorText(err), "error");
    }
  }, [state, refreshState, runFullAudit, showToast]);

  const handleAllowProvider = useCallback(
    async (provider: ProviderId, persistException = false) => {
      try {
        await allowProviderSession(provider, persistException);
        await refreshState();
        showToast(t.accessAllowed, t.accessAllowedText(providers[provider].name), "success");
        await runFullAudit(false);
      } catch (err: unknown) {
        showToast(t.genericError, humanizeErrorText(err), "error");
      }
    },
    [refreshState, runFullAudit, showToast],
  );

  const handleUnblockProvider = useCallback(
    async (provider: ProviderId) => {
      const completeUnblock = async () => {
        await refreshState();
        await runFullAudit(false);
      };
      try {
        await unblockProvider(provider);
        await completeUnblock();
      } catch (err: unknown) {
        const cooldown = parseCooldownOverrideError(err);
        if (cooldown) {
          setCooldownPrompt(cooldown);
          setPendingCooldownAction({
            errorTitle: t.genericError,
            run: async () => {
              await unblockProvider(provider, true);
              await completeUnblock();
            },
          });
          return;
        }
        showToast(t.genericError, humanizeErrorText(err), "error");
      }
    },
    [refreshState, runFullAudit, showToast],
  );

  const handleVerifyAndUnblockProvider = useCallback(
    async (provider: ProviderId): Promise<boolean> => {
      try {
        const unblocked = await verifyAndUnblockProvider(provider);
        await refreshState();
        if (unblocked) {
          showToast(t.accessRestored, t.accessRestoredText(providers[provider].name), "success");
        }
        await runFullAudit(false);
        return unblocked;
      } catch (err: unknown) {
        const cooldown = parseCooldownOverrideError(err);
        if (cooldown) {
          setCooldownPrompt(cooldown);
          setPendingCooldownAction({
            errorTitle: t.genericError,
            run: async () => {
              await unblockProvider(provider, true);
              await refreshState();
              showToast(t.accessRestored, t.accessRestoredText(providers[provider].name), "success");
              await runFullAudit(false);
            },
          });
          return false;
        }
        showToast(t.genericError, humanizeErrorText(err), "error");
        return false;
      }
    },
    [refreshState, runFullAudit, showToast],
  );

  return {
    copiedIp,
    cooldownPrompt,
    cooldownBusy,
    confirmCooldownOverride,
    dismissCooldownOverride,
    handleCopyIp,
    handlePinIp,
    handleUnpinIp,
    handleToggleStrict,
    handleAllowProvider,
    handleUnblockProvider,
    handleVerifyAndUnblockProvider,
  };
}
