import { useEffect, useState } from "react";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { toast as toastCopy } from "../../shared/copy/ru";
import { toggleStrictPinning } from "../../utils/api";

interface Params {
  open: boolean;
  propStrictPinningEnabled?: boolean;
  propPinnedIp?: string | null;
  propPinnedIps?: Record<string, string>;
  onStateUpdated?: () => Promise<unknown> | void;
  onToast?: ShowToast;
}

const errText = (err: unknown) => humanizeErrorText(err);

/** Управляет переключателем строгого режима закреплённого IP в окне настроек. */
export function useStrictPinningSetting({
  open,
  propStrictPinningEnabled,
  propPinnedIp,
  propPinnedIps,
  onStateUpdated,
  onToast,
}: Params) {
  const [strictPinningEnabled, setStrictPinningEnabled] = useState<boolean>(Boolean(propStrictPinningEnabled));
  const [strictPinningBusy, setStrictPinningBusy] = useState(false);
  const [pinnedIp, setPinnedIp] = useState<string | null>(propPinnedIp ?? null);
  const [pinnedIps, setPinnedIps] = useState<Record<string, string>>(propPinnedIps ?? {});

  useEffect(() => {
    if (!open) return;
    if (propStrictPinningEnabled !== undefined) setStrictPinningEnabled(propStrictPinningEnabled);
    if (propPinnedIp !== undefined) setPinnedIp(propPinnedIp);
    if (propPinnedIps !== undefined) setPinnedIps(propPinnedIps);
  }, [open, propStrictPinningEnabled, propPinnedIp, propPinnedIps]);

  const syncFromAppState = (st: {
    strict_pinning_enabled?: boolean;
    pinned_ip?: string | null;
    pinned_ips?: Record<string, string>;
  }) => {
    setStrictPinningEnabled(Boolean(st.strict_pinning_enabled));
    setPinnedIp(st.pinned_ip ?? null);
    setPinnedIps(st.pinned_ips ?? {});
  };

  const hasAnyPinnedIp = Boolean(
    pinnedIp || Object.values(pinnedIps).some((ip) => Boolean(ip && ip.trim())),
  );

  const handleToggleStrictPinning = async () => {
    if (strictPinningBusy) return;
    const next = !strictPinningEnabled;
    setStrictPinningBusy(true);
    try {
      await toggleStrictPinning(next);
      setStrictPinningEnabled(next);
      await onStateUpdated?.();
      onToast?.(
        next ? toastCopy.strictOn : toastCopy.strictOff,
        next ? toastCopy.strictOnText : toastCopy.strictOffText,
        next ? "warning" : "info",
      );
    } catch (err) {
      onToast?.(toastCopy.genericError, errText(err), "warning");
    } finally {
      setStrictPinningBusy(false);
    }
  };

  return {
    strictPinningEnabled,
    strictPinningBusy,
    hasAnyPinnedIp,
    syncFromAppState,
    handleToggleStrictPinning,
  };
}
