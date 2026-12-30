import { useState } from "react";
import { tunnel as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import type { StrictPinConflict, TunnelStatusDto } from "../../types/tunnel";
import { runWithStrictPinConflictGuard } from "./tunnelCardActions";
import { humanizeTunnelError } from "./tunnelHelpers";

interface UseTunnelRepinGuardOptions {
  applyStatus: (next: TunnelStatusDto) => void;
  setActionError: (msg: string | null) => void;
  onToast?: ShowToast;
}

/** Инкапсулирует состояние и обработчики конфликта strict pinning при старте/переключении узла туннеля. */
export function useTunnelRepinGuard({
  applyStatus,
  setActionError,
  onToast,
}: UseTunnelRepinGuardOptions) {
  const [pinConflict, setPinConflict] = useState<StrictPinConflict | null>(null);
  const [pendingRepinAction, setPendingRepinAction] = useState<(() => Promise<void>) | null>(null);
  const [busyRepin, setBusyRepin] = useState<boolean>(false);

  const registerConflict = (conflict: StrictPinConflict, retry: () => Promise<void>) => {
    setActionError(null);
    setPinConflict(conflict);
    setPendingRepinAction(() => retry);
  };

  const runGuarded = (
    runner: (allowRepin: boolean) => Promise<TunnelStatusDto>,
    onSuccess?: (next: TunnelStatusDto) => void,
  ) =>
    runWithStrictPinConflictGuard({
      runner,
      applyStatus,
      onSuccess,
      onConflict: registerConflict,
      onError: (msg) => {
        setActionError(msg);
        onToast?.(copy.title, msg, "error", undefined, `tunnel-error:${msg}`);
      },
    });

  const confirmStrictRepin = async () => {
    if (busyRepin || !pendingRepinAction) return;
    setBusyRepin(true);
    try {
      await pendingRepinAction();
      setPinConflict(null);
      setPendingRepinAction(null);
      onToast?.("Закреплённый IP обновлён", "Подключение запущено через выбранный сервер.", "success");
    } catch (err) {
      const msg = humanizeTunnelError(err);
      setPinConflict(null);
      setPendingRepinAction(null);
      setActionError(msg);
      onToast?.(copy.title, msg, "error", undefined, `tunnel-error:${msg}`);
    } finally {
      setBusyRepin(false);
    }
  };

  const cancelStrictRepin = () => {
    if (busyRepin) return;
    setPinConflict(null);
    setPendingRepinAction(null);
  };

  return {
    pinConflict,
    busyRepin,
    registerConflict,
    runGuarded,
    confirmStrictRepin,
    cancelStrictRepin,
  };
}
