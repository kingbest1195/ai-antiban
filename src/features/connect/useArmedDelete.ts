import { useCallback, useEffect, useRef, useState } from "react";

export const ARMED_DELETE_TIMEOUT_MS = 4000;

export interface ArmedDeleteController {
  armedId: string | null;
  arm: (id: string) => void;
  isArmed: (id: string) => boolean;
  clear: () => void;
}

/**
 * Хук 2-клик удаления: 1-й клик «вооружает» элемент на 4 с («Удалить?»),
 * автосброс по таймеру, при blur окна, смене resetKey (вкладки) или анмаунте.
 */
export function useArmedDelete(resetKey?: string | number): ArmedDeleteController {
  const [armedId, setArmedId] = useState<string | null>(null);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clear = useCallback(() => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    setArmedId(null);
  }, []);

  const arm = useCallback((id: string) => {
    if (timerRef.current !== null) {
      clearTimeout(timerRef.current);
    }
    setArmedId(id);
    timerRef.current = setTimeout(() => {
      timerRef.current = null;
      setArmedId(null);
    }, ARMED_DELETE_TIMEOUT_MS);
  }, []);

  useEffect(() => {
    clear();
  }, [resetKey, clear]);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.addEventListener !== "function") return clear;
    window.addEventListener("blur", clear);
    return () => {
      window.removeEventListener?.("blur", clear);
      clear();
    };
  }, [clear]);

  const isArmed = useCallback((id: string) => armedId === id, [armedId]);

  return { armedId, arm, isArmed, clear };
}
