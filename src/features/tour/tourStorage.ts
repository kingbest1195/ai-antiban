import type { ShellV4SectionId } from "../shell-v4/types";

export const TOUR_V4_SEEN_KEY = "zastava_tour_v4_seen";
export const TOUR_V4_RESET_EVENT = "zastava:v4-tour-reset";

/** Читает список разделов v4, по которым тур уже был просмотрен или пропущен. */
export function readSeenTourSections(): ShellV4SectionId[] {
  try {
    if (typeof window === "undefined" || !window.localStorage) return [];
    const raw = window.localStorage.getItem(TOUR_V4_SEEN_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((item): item is ShellV4SectionId => typeof item === "string");
  } catch {
    return [];
  }
}

/** Сохраняет список просмотренных разделов тура в `localStorage`. */
export function writeSeenTourSections(sections: readonly ShellV4SectionId[]): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    const unique = Array.from(new Set(sections));
    if (unique.length === 0) {
      window.localStorage.removeItem(TOUR_V4_SEEN_KEY);
    } else {
      window.localStorage.setItem(TOUR_V4_SEEN_KEY, JSON.stringify(unique));
    }
  } catch {
    // В приватном режиме или без storage продолжаем работать в памяти.
  }
}

/** Добавляет один или несколько разделов в список просмотренных туров. */
export function markTourSectionsSeen(sections: readonly ShellV4SectionId[]): ShellV4SectionId[] {
  const merged = Array.from(new Set([...readSeenTourSections(), ...sections]));
  writeSeenTourSections(merged);
  return merged;
}

/** Сбрасывает все просмотренные разделы тура и рассылает `CustomEvent("zastava:v4-tour-reset")`. */
export function resetAllTours(): void {
  writeSeenTourSections([]);
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    if (typeof CustomEvent === "function") {
      window.dispatchEvent(new CustomEvent(TOUR_V4_RESET_EVENT));
    } else if (typeof Event === "function") {
      window.dispatchEvent(new Event(TOUR_V4_RESET_EVENT));
    }
  }
}
