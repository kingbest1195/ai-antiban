import { useCallback, useEffect, useState } from "react";

export type GuardianCloak = "gold" | "emerald" | "obsidian";

export const DEFAULT_GUARDIAN_CLOAK: GuardianCloak = "gold";
export const GUARDIAN_CLOAK_STORAGE_KEY = "zastava.guardian_cloak";
export const GUARDIAN_CLOAK_CHANGED_EVENT = "zastava:guardian-cloak-changed";

export const GUARDIAN_CLOAK_OPTIONS: ReadonlyArray<{ value: GuardianCloak; label: string }> = [
  { value: "gold", label: "Золотой" },
  { value: "emerald", label: "Классический изумрудный" },
  { value: "obsidian", label: "Ночной обсидиан" },
];

export function isGuardianCloak(value: unknown): value is GuardianCloak {
  return value === "gold" || value === "emerald" || value === "obsidian";
}

export function parseGuardianCloak(value: unknown): GuardianCloak {
  return isGuardianCloak(value) ? value : DEFAULT_GUARDIAN_CLOAK;
}

export function getGuardianCloak(): GuardianCloak {
  try {
    if (typeof localStorage === "undefined") return DEFAULT_GUARDIAN_CLOAK;
    return parseGuardianCloak(localStorage.getItem(GUARDIAN_CLOAK_STORAGE_KEY));
  } catch {
    return DEFAULT_GUARDIAN_CLOAK;
  }
}

export function setGuardianCloak(cloak: GuardianCloak): void {
  const normalized = parseGuardianCloak(cloak);
  try {
    if (typeof localStorage !== "undefined") {
      localStorage.setItem(GUARDIAN_CLOAK_STORAGE_KEY, normalized);
    }
  } catch {
    // Игнорируем ограничения localStorage в ограниченном WebView/SSR.
  }
  try {
    if (
      typeof window !== "undefined" &&
      typeof window.dispatchEvent === "function" &&
      typeof CustomEvent === "function"
    ) {
      window.dispatchEvent(
        new CustomEvent<GuardianCloak>(GUARDIAN_CLOAK_CHANGED_EVENT, { detail: normalized }),
      );
    }
  } catch {
    // Игнорируем ошибки окружения без DOM CustomEvent.
  }
}

export function subscribeGuardianCloak(cb: (cloak: GuardianCloak) => void): () => void {
  if (typeof window === "undefined" || typeof window.addEventListener !== "function") {
    return () => {};
  }

  const onCustom = (event: Event) => {
    const detail = (event as CustomEvent<unknown>)?.detail;
    cb(isGuardianCloak(detail) ? detail : getGuardianCloak());
  };

  const onStorage = (event: StorageEvent) => {
    if (event.key !== GUARDIAN_CLOAK_STORAGE_KEY && event.key !== null) return;
    cb(event.key === null ? getGuardianCloak() : parseGuardianCloak(event.newValue));
  };

  window.addEventListener(GUARDIAN_CLOAK_CHANGED_EVENT, onCustom);
  window.addEventListener("storage", onStorage);
  return () => {
    window.removeEventListener(GUARDIAN_CLOAK_CHANGED_EVENT, onCustom);
    window.removeEventListener("storage", onStorage);
  };
}

/** Реактивный выбор плаща Стража с локальным сохранением и синхронизацией между экранами. */
export function useGuardianCloak(): readonly [GuardianCloak, (cloak: GuardianCloak) => void] {
  const [cloak, setCloakState] = useState<GuardianCloak>(() => getGuardianCloak());

  useEffect(() => {
    setCloakState(getGuardianCloak());
    return subscribeGuardianCloak(setCloakState);
  }, []);

  const updateCloak = useCallback((next: GuardianCloak) => {
    const normalized = parseGuardianCloak(next);
    setGuardianCloak(normalized);
    setCloakState(normalized);
  }, []);

  return [cloak, updateCloak] as const;
}
