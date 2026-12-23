import { useEffect, useRef, useState } from "react";

export interface DocumentVisibilityInput {
  visibilityState: DocumentVisibilityState | "visible" | "hidden";
  windowFocused: boolean;
  externalVisible?: boolean;
  pauseOnBlur?: boolean;
}

export interface UseDocumentVisibleOptions {
  /** Внешний флаг видимости (например, `popover_visible` для окна трея). По умолчанию `true`. */
  externalVisible?: boolean;
  /** При `true` потеря фокуса окна (`blur`) также переводит состояние в паузу. По умолчанию `false`. */
  pauseOnBlur?: boolean;
  /** Вызывается однократно при переходе `hidden -> visible`. */
  onResume?: () => void;
}

/**
 * Чистая функция расчёта видимости WebView/документа:
 * возвращает `false`, когда документ скрыт (`hidden`), отключён внешний флаг видимости
 * или активен `pauseOnBlur` при потере фокуса окна.
 */
export function computeDocumentVisible({
  visibilityState,
  windowFocused,
  externalVisible = true,
  pauseOnBlur = false,
}: DocumentVisibilityInput): boolean {
  if (!externalVisible) return false;
  if (visibilityState === "hidden") return false;
  if (pauseOnBlur && !windowFocused) return false;
  return true;
}

function readDocumentState(): {
  visibilityState: DocumentVisibilityState | "visible" | "hidden";
  windowFocused: boolean;
} {
  const hasDoc = typeof document !== "undefined";
  const visibilityState = hasDoc && document.visibilityState ? document.visibilityState : "visible";
  const windowFocused = hasDoc && typeof document.hasFocus === "function" ? document.hasFocus() : true;
  return { visibilityState, windowFocused };
}

/**
 * Отслеживает видимость документа (`document.visibilityState === "visible"`) с поддержкой
 * внешнего флага (`externalVisible`), опциональной паузы по `blur` (`pauseOnBlur`)
 * и колбэка `onResume` при возврате из скрытого состояния в видимое.
 */
export function useDocumentVisible(options: UseDocumentVisibleOptions = {}): boolean {
  const { externalVisible = true, pauseOnBlur = false, onResume } = options;
  const [docState, setDocState] = useState(readDocumentState);
  const onResumeRef = useRef(onResume);
  onResumeRef.current = onResume;

  useEffect(() => {
    const hasDoc = typeof document !== "undefined";
    const hasWin = typeof window !== "undefined";
    if (!hasDoc && !hasWin) return;

    setDocState((prev) => {
      const next = readDocumentState();
      return prev.visibilityState === next.visibilityState && prev.windowFocused === next.windowFocused
        ? prev
        : next;
    });

    const onVisibility = () => {
      if (typeof document === "undefined") return;
      setDocState((prev) => ({
        ...prev,
        visibilityState: document.visibilityState || "visible",
      }));
    };
    const onFocus = () => {
      setDocState((prev) => ({ ...prev, windowFocused: true }));
    };
    const onBlur = () => {
      setDocState((prev) => ({ ...prev, windowFocused: false }));
    };

    if (hasDoc && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", onVisibility);
    }
    if (pauseOnBlur && hasWin && typeof window.addEventListener === "function") {
      window.addEventListener("focus", onFocus);
      window.addEventListener("blur", onBlur);
    }

    return () => {
      if (hasDoc && typeof document.removeEventListener === "function") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
      if (pauseOnBlur && hasWin && typeof window.removeEventListener === "function") {
        window.removeEventListener("focus", onFocus);
        window.removeEventListener("blur", onBlur);
      }
    };
  }, [pauseOnBlur]);

  const isVisible = computeDocumentVisible({
    visibilityState: docState.visibilityState,
    windowFocused: docState.windowFocused,
    externalVisible,
    pauseOnBlur,
  });

  const prevVisibleRef = useRef(isVisible);
  useEffect(() => {
    const wasVisible = prevVisibleRef.current;
    prevVisibleRef.current = isVisible;
    if (!wasVisible && isVisible) {
      onResumeRef.current?.();
    }
  }, [isVisible]);

  return isVisible;
}
