import { useCallback, useEffect, useRef, useState } from "react";
import { completeOnboardingV3, fetchAppState } from "../../utils/api";
import { isTauri } from "../../utils/api/client";

/** Флаг «знакомство пройдено или пропущено» для версии 3.0 (хранится в state.json и кэшируется в localStorage). */
export const ONBOARDING_DONE_KEY = "zastava_onboarding_v3_done";

export const ONBOARDING_STEPS = 5;

export function readDoneFromStorage(): boolean {
  try {
    if (typeof window === "undefined" || !window.localStorage) return false;
    return window.localStorage.getItem(ONBOARDING_DONE_KEY) === "1";
  } catch {
    return false;
  }
}

export function writeDoneToStorage(done = true): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    if (done) window.localStorage.setItem(ONBOARDING_DONE_KEY, "1");
    else window.localStorage.removeItem(ONBOARDING_DONE_KEY);
  } catch {
    // Хранилище недоступно (приватное окно, запрет): знакомство просто покажется снова.
  }
}

export async function readOnboardingDone(): Promise<boolean> {
  if (isTauri()) {
    try {
      const state = await fetchAppState();
      const done = Boolean(state.onboarding_v3_done);
      writeDoneToStorage(done);
      return done;
    } catch {
      return readDoneFromStorage();
    }
  }
  return readDoneFromStorage();
}

export async function persistOnboardingDone(done = true): Promise<void> {
  writeDoneToStorage(done);
  if (!done) return;
  try {
    await completeOnboardingV3();
  } catch {
    // Ошибка записи в state.json не должна блокировать закрытие онбординга; localStorage уже обновлён.
  }
}

interface Initial {
  open: boolean;
  /** 1…5; 5 — финальный экран. Параметр ?step= работает только в dev. */
  step: number;
  forced: boolean;
  isSuppressedWindow: boolean;
}

/** ?onboarding=1 открывает всегда, ?onboarding=0 подавляет; окна alert-popup и tray-popover — никогда. */
function readInitial(): Initial {
  if (typeof window === "undefined") {
    return { open: !readDoneFromStorage(), step: 1, forced: false, isSuppressedWindow: false };
  }
  const params = new URLSearchParams(window.location.search);
  const winParam = params.get("window");
  const isAlertWindow =
    winParam === "alert-popup" ||
    winParam === "alert" ||
    window.location.hash === "#alert-popup" ||
    window.location.hash === "#alert";
  const isTrayWindow =
    winParam === "tray-popover" || window.location.hash === "#tray-popover";
  const isSuppressedWindow = isAlertWindow || isTrayWindow;
  const forcedParam = params.get("onboarding");
  const forced = forcedParam === "1" || forcedParam === "0";

  let open = isTauri() ? false : !readDoneFromStorage();
  if (forcedParam === "1") open = true;
  if (forcedParam === "0") open = false;
  if (isSuppressedWindow) open = false;

  let step = 1;
  if (import.meta.env.DEV) {
    const n = Number(params.get("step"));
    if (Number.isInteger(n) && n >= 1 && n <= ONBOARDING_STEPS) step = n;
  }
  return { open, step, forced, isSuppressedWindow };
}

export interface UseOnboardingOptions {
  /** Реактивное значение `state.onboarding_v3_done` из AppShell (единый источник правды). */
  onboardingDone?: boolean;
}

/** Показ онбординга: первый запуск, повторный запуск из Настроек, запись `onboarding_v3_done`. */
export function useOnboarding(options: UseOnboardingOptions = {}) {
  const { onboardingDone } = options;
  const [initial] = useState(readInitial);
  const [open, setOpen] = useState(initial.open);
  /** Меняется при каждом запуске: сценарий монтируется заново и начинается с первого шага. */
  const [run, setRun] = useState(0);
  const userInteractedRef = useRef(false);

  // В Tauri гидратируем состояние из state.json и держим localStorage-кэш в синхронизации.
  useEffect(() => {
    if (initial.forced || initial.isSuppressedWindow || !isTauri()) return;
    let cancelled = false;
    readOnboardingDone().then((done) => {
      if (cancelled || userInteractedRef.current) return;
      setOpen(!done);
    });
    return () => {
      cancelled = true;
    };
  }, [initial.forced, initial.isSuppressedWindow]);

  // Синхронизируемся с уже загруженным state.onboarding_v3_done (без дублирующего стейта в контроллере).
  useEffect(() => {
    if (initial.forced || initial.isSuppressedWindow || onboardingDone === undefined) return;
    writeDoneToStorage(Boolean(onboardingDone));
    if (!userInteractedRef.current) {
      setOpen(!onboardingDone);
    }
  }, [onboardingDone, initial.forced, initial.isSuppressedWindow]);

  const start = useCallback(() => {
    if (initial.isSuppressedWindow) return;
    userInteractedRef.current = true;
    setRun((n) => n + 1);
    setOpen(true);
  }, [initial.isSuppressedWindow]);

  const dismiss = useCallback(() => {
    userInteractedRef.current = true;
    setOpen(false);
  }, []);

  /** Закрыть и запомнить: и «Пропустить», и обычное завершение. */
  const finish = useCallback(async () => {
    userInteractedRef.current = true;
    writeDoneToStorage(true);
    setOpen(false);
    await persistOnboardingDone(true);
  }, []);

  return { open, run, start, dismiss, finish, initialStep: run === 0 ? initial.step : 1 };
}
