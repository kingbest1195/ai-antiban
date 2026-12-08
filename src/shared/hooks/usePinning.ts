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
import { humanizeErrorText } from "../errors";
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
  const copiedTimer = useRef<number | undefined>(undefined);

  useEffect(() => () => window.clearTimeout(copiedTimer.current), []);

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
      try {
        await pinCurrentIp(ip, provider);
        await refreshState();
        showToast(t.pinned, t.pinnedText(formatIp(ip, hideIpMode)), "success");
        runFullAudit(false);
      } catch (err: any) {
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
      } catch (err: any) {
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
    } catch (err: any) {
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
      } catch (err: any) {
        showToast(t.genericError, humanizeErrorText(err), "error");
      }
    },
    [refreshState, runFullAudit, showToast],
  );

  const handleUnblockProvider = useCallback(
    async (provider: ProviderId) => {
      try {
        await unblockProvider(provider);
        await refreshState();
        await runFullAudit(false);
      } catch (err: any) {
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
      } catch (err: any) {
        showToast(t.genericError, humanizeErrorText(err), "error");
        return false;
      }
    },
    [refreshState, runFullAudit, showToast],
  );

  return {
    copiedIp,
    handleCopyIp,
    handlePinIp,
    handleUnpinIp,
    handleToggleStrict,
    handleAllowProvider,
    handleUnblockProvider,
    handleVerifyAndUnblockProvider,
  };
}
