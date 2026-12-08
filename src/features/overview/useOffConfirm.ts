import { useCallback, useEffect, useRef, useState } from "react";

export const OFF_CONFIRM_SECONDS = 4;

export interface OffConfirmTimerApi {
  setInterval: (fn: () => void, ms: number) => ReturnType<typeof setInterval>;
  clearInterval: (id: ReturnType<typeof setInterval>) => void;
}

export interface OffConfirmState {
  offConfirm: boolean;
  offLeft: number;
}

export interface OffConfirmControllerOptions {
  timers?: OffConfirmTimerApi;
  onStateChange?: (state: OffConfirmState) => void;
}

export interface OffConfirmToggleParams {
  on: boolean;
  locked?: boolean;
  onEnable: () => void;
  onDisable: () => void;
  onFirstClick?: () => void;
}

export interface OffConfirmController {
  getState: () => OffConfirmState;
  handleToggle: (params: OffConfirmToggleParams) => "enabled" | "armed" | "disabled" | "ignored";
  reset: () => void;
  destroy: () => void;
}

/**
 * Чистый контроллер 2-клик подтверждения выключения защиты («защита от дурака»):
 * 1-й клик при включённой защите запускает обратный отсчёт 4 → 1 с;
 * 2-й клик в течение < 4 с выключает защиту; на 0 происходит автоотмена.
 */
export function createOffConfirmController(
  options: OffConfirmControllerOptions = {},
): OffConfirmController {
  const timers: OffConfirmTimerApi = options.timers ?? {
    setInterval: (fn, ms) => globalThis.setInterval(fn, ms),
    clearInterval: (id) => globalThis.clearInterval(id),
  };

  let state: OffConfirmState = { offConfirm: false, offLeft: OFF_CONFIRM_SECONDS };
  let timerId: ReturnType<typeof setInterval> | null = null;
  let destroyed = false;

  const stopTimer = () => {
    if (timerId !== null) {
      timers.clearInterval(timerId);
      timerId = null;
    }
  };

  const emit = (next: OffConfirmState) => {
    if (destroyed) return;
    if (state.offConfirm === next.offConfirm && state.offLeft === next.offLeft) return;
    state = next;
    options.onStateChange?.(state);
  };

  const reset = () => {
    stopTimer();
    emit({ offConfirm: false, offLeft: OFF_CONFIRM_SECONDS });
  };

  return {
    getState: () => state,
    handleToggle({ on, locked = false, onEnable, onDisable, onFirstClick }: OffConfirmToggleParams) {
      if (destroyed || locked) return "ignored";
      if (!on) {
        reset();
        onEnable();
        return "enabled";
      }
      if (!state.offConfirm) {
        stopTimer();
        emit({ offConfirm: true, offLeft: OFF_CONFIRM_SECONDS });
        timerId = timers.setInterval(() => {
          const nextLeft = state.offLeft - 1;
          if (nextLeft <= 0) {
            reset();
          } else {
            emit({ offConfirm: true, offLeft: nextLeft });
          }
        }, 1000);
        onFirstClick?.();
        return "armed";
      }
      reset();
      onDisable();
      return "disabled";
    },
    reset,
    destroy() {
      destroyed = true;
      stopTimer();
    },
  };
}

export interface UseOffConfirmParams {
  on: boolean;
  locked?: boolean;
  onEnable: () => void;
  onDisable: () => void;
  onFirstClick?: () => void;
}

export interface UseOffConfirmResult {
  offConfirm: boolean;
  offLeft: number;
  handleToggle: () => void;
  reset: () => void;
}

/** React-хук для 2-клик подтверждения выключения защиты в карточке героя. */
export function useOffConfirm({
  on,
  locked = false,
  onEnable,
  onDisable,
  onFirstClick,
}: UseOffConfirmParams): UseOffConfirmResult {
  const [state, setState] = useState<OffConfirmState>({
    offConfirm: false,
    offLeft: OFF_CONFIRM_SECONDS,
  });
  const ctrlRef = useRef<OffConfirmController | null>(null);
  if (!ctrlRef.current) {
    ctrlRef.current = createOffConfirmController({ onStateChange: setState });
  }

  useEffect(() => {
    if (!ctrlRef.current) {
      ctrlRef.current = createOffConfirmController({ onStateChange: setState });
    }
    const ctrl = ctrlRef.current;
    return () => {
      ctrl.destroy();
      ctrlRef.current = null;
    };
  }, []);

  useEffect(() => {
    if (!on || locked) {
      ctrlRef.current?.reset();
    }
  }, [on, locked]);

  const handleToggle = useCallback(() => {
    ctrlRef.current?.handleToggle({ on, locked, onEnable, onDisable, onFirstClick });
  }, [on, locked, onEnable, onDisable, onFirstClick]);

  const reset = useCallback(() => {
    ctrlRef.current?.reset();
  }, []);

  return {
    offConfirm: Boolean(on && !locked && state.offConfirm),
    offLeft: state.offLeft,
    handleToggle,
    reset,
  };
}
