import { useEffect, useRef, useState } from "react";
import { getOsPacDeferredState, subscribeOsPacDeferred } from "../../shared/hooks/useProtectionToggles";
import { Icon, Spinner, cx } from "../../ui";
import "../mascot/mascot.css";
import "./powerPillConfirm.css";

export const POWER_PILL_CONFIRM_TIMEOUT_MS = 4000;

export interface PowerPillProps {
  on: boolean;
  startupPending?: boolean;
  toggling?: boolean;
  osPacDeferred?: boolean;
  onToggle: () => void;
}

/**
 * Главный выключатель защиты: заблокирован во время startupPending || togglingSysproxy,
 * никогда не показывает оптимистичное неподтверждённое состояние и использует transition-классы из mascot.css.
 * Выключение (on === true) требует повторного клика в течение 4с («защита от дурака»).
 */
export function PowerPill({ on, startupPending = false, toggling = false, osPacDeferred, onToggle }: PowerPillProps) {
  const [confirmOff, setConfirmOff] = useState(false);
  const [deferredFromStore, setDeferredFromStore] = useState<boolean>(() => getOsPacDeferredState());
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const locked = Boolean(startupPending || toggling);
  const confirming = Boolean(on && !locked && confirmOff);
  const deferredPac = osPacDeferred ?? deferredFromStore;

  useEffect(() => subscribeOsPacDeferred(setDeferredFromStore), []);

  const clearConfirmTimer = () => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
  };

  const resetConfirm = () => {
    clearConfirmTimer();
    setConfirmOff(false);
  };

  useEffect(() => {
    if (!on || startupPending || toggling) {
      resetConfirm();
    }
  }, [on, startupPending, toggling]);

  useEffect(() => {
    return () => clearConfirmTimer();
  }, []);

  const handleClick = () => {
    if (locked) return;
    if (!on) {
      resetConfirm();
      onToggle();
      return;
    }
    if (!confirmOff) {
      clearConfirmTimer();
      setConfirmOff(true);
      timerRef.current = setTimeout(() => {
        timerRef.current = null;
        setConfirmOff(false);
      }, POWER_PILL_CONFIRM_TIMEOUT_MS);
      return;
    }
    resetConfirm();
    onToggle();
  };

  const handleBlur = () => {
    if (confirmOff) {
      resetConfirm();
    }
  };

  const title = startupPending
    ? "Запуск защиты…"
    : toggling
      ? on
        ? "Выключаем защиту…"
        : "Включаем защиту…"
      : confirming
        ? "Точно выключить?"
        : on
          ? "Защита включена"
          : deferredPac
            ? "Прокси ОС ещё активен"
            : "Защита выключена";
  const sub = locked
    ? "Подождите несколько секунд"
    : confirming
      ? "Нажмите ещё раз (авто-отмена 4с)"
      : on
        ? "Нажмите, чтобы выключить"
        : deferredPac
          ? "Ждёт отключения VPN (нажмите, чтобы включить)"
          : "Нажмите, чтобы включить";

  return (
    <button
      type="button"
      className={cx(
        "zs-v3-pill",
        "zs-power-transition",
        on && "is-on",
        confirming && "is-confirming",
        toggling && (on ? "zs-power-transition--sleeping" : "zs-power-transition--waking"),
      )}
      aria-pressed={on}
      aria-busy={locked || undefined}
      disabled={locked}
      onClick={handleClick}
      onBlur={handleBlur}
    >
      <span className="zs-v3-pill__icon">{locked ? <Spinner size={18} /> : <Icon name="power" size={18} />}</span>
      <span className="zs-v3-pill__text">
        <span className="zs-v3-pill__title">{title}</span>
        <span className="zs-v3-pill__sub">{sub}</span>
      </span>
      <span className="zs-v3-pill__knob" aria-hidden="true" />
    </button>
  );
}
