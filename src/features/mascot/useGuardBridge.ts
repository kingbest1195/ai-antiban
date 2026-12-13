import { useCallback, useEffect, useState } from "react";
import { humanizeErrorText } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import {
  disconnectGuardBridge,
  getGuardBridgeStatus,
  normalizeGuardPairingCode,
  onGuardBridgeChanged,
  pairGuardBridge,
  type GuardBridgeStatus,
} from "../../utils/api";

export const DEFAULT_GUARD_BRIDGE_STATUS: GuardBridgeStatus = {
  enabled: false,
  connected: false,
  device_label: "Компьютер",
  endpoint_url: "",
  last_ack_at: null,
};

export interface UseGuardBridgeOptions {
  initialStatus?: GuardBridgeStatus;
  onToast?: ShowToast;
  onStateUpdated?: () => Promise<unknown> | void;
}

/** Общий синхронный хук состояния и привязки Telegram-уведомлений для рации маскота и настроек. */
export function useGuardBridge({
  initialStatus,
  onToast,
  onStateUpdated,
}: UseGuardBridgeOptions = {}) {
  const [status, setStatus] = useState<GuardBridgeStatus>(
    initialStatus ?? DEFAULT_GUARD_BRIDGE_STATUS,
  );
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialStatus) {
      setStatus(initialStatus);
      return;
    }
    let active = true;
    let unlisten: (() => void) | undefined;

    void getGuardBridgeStatus()
      .then((next) => {
        if (active) setStatus(next);
      })
      .catch(() => {});

    void onGuardBridgeChanged((pushed) => {
      if (pushed && active) {
        setStatus(pushed);
        return;
      }
      void getGuardBridgeStatus()
        .then((next) => {
          if (active) setStatus(next);
        })
        .catch(() => {});
    })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, [initialStatus]);

  const cleanCode = normalizeGuardPairingCode(code);

  const handlePair = useCallback(async () => {
    if (busy || cleanCode.length !== 6) return;
    setBusy(true);
    setError(null);
    try {
      const next = await pairGuardBridge(cleanCode);
      setStatus(next);
      setCode("");
      await onStateUpdated?.();
      onToast?.(
        "Telegram подключён",
        `Уведомления и пульт включены для устройства «${next.device_label}».`,
        "success",
      );
    } catch (err) {
      const msg = humanizeErrorText(err);
      setError(msg);
      onToast?.("Не удалось подключить Telegram", msg, "warning");
    } finally {
      setBusy(false);
    }
  }, [busy, cleanCode, onStateUpdated, onToast]);

  const handleDisconnect = useCallback(async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const next = await disconnectGuardBridge();
      setStatus(next);
      await onStateUpdated?.();
      onToast?.(
        "Telegram отключён",
        "Программа больше ничего не отправляет в Telegram.",
        "info",
      );
    } catch (err) {
      const msg = humanizeErrorText(err);
      setError(msg);
      onToast?.("Не удалось отключить Telegram", msg, "warning");
    } finally {
      setBusy(false);
    }
  }, [busy, onStateUpdated, onToast]);

  const clearError = useCallback(() => setError(null), []);

  return {
    status,
    code,
    setCode,
    cleanCode,
    busy,
    error,
    clearError,
    handlePair,
    handleDisconnect,
  };
}
