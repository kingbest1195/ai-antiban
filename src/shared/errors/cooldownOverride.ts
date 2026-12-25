export interface CooldownOverrideInfo {
  remainingSecs: number;
  reason: string;
}

const COOLDOWN_MARKER = "COOLDOWN_OVERRIDE_REQUIRED:";

export const COOLDOWN_OVERRIDE_COPY = {
  title: "IP сменился недавно — высокий риск бана Claude",
  body: (remainingSecs: number): string =>
    `Осталось подождать ~${formatRemainingCooldownRu(remainingSecs)} из обязательной 4-часовой паузы. Мгновенный вход с нового IP часто приводит к блокировке аккаунта Anthropic.`,
  waitButton: "Подождать (безопасно)",
  confirmButton: "Всё равно разрешить на свой риск",
  confirmingButton: "Разрешаем…",
} as const;

/** Разбирает структурированную ошибку `COOLDOWN_OVERRIDE_REQUIRED:{"remaining_secs":...,"reason":"..."}`. */
export function parseCooldownOverrideError(err: unknown): CooldownOverrideInfo | null {
  const raw =
    typeof err === "string"
      ? err
      : err && typeof err === "object" && "message" in err && typeof (err as { message?: unknown }).message === "string"
        ? (err as { message: string }).message
        : "";
  const markerIdx = raw.indexOf(COOLDOWN_MARKER);
  if (markerIdx === -1) return null;
  const tail = raw.slice(markerIdx + COOLDOWN_MARKER.length).trim();
  const braceIdx = tail.indexOf("{");
  if (braceIdx === -1) return null;
  const slice = tail.slice(braceIdx);
  const candidates = [slice];
  const lastBrace = slice.lastIndexOf("}");
  if (lastBrace !== -1 && lastBrace < slice.length - 1) {
    candidates.push(slice.slice(0, lastBrace + 1));
  }
  for (const candidate of candidates) {
    try {
      const parsed = JSON.parse(candidate) as {
        remaining_secs?: unknown;
        remainingSecs?: unknown;
        reason?: unknown;
      };
      const secsRaw =
        typeof parsed.remaining_secs === "number"
          ? parsed.remaining_secs
          : typeof parsed.remainingSecs === "number"
            ? parsed.remainingSecs
            : NaN;
      if (!Number.isFinite(secsRaw) || secsRaw < 0) return null;
      return {
        remainingSecs: Math.max(0, Math.round(secsRaw)),
        reason: typeof parsed.reason === "string" ? parsed.reason : "",
      };
    } catch {
      // Try shorter slice on trailing garbage.
    }
  }
  return null;
}

/** Форматирует остаток паузы по-русски в компактном виде (`"3 ч 42 мин"`, `"4 ч"`, `"25 мин"`). */
export function formatRemainingCooldownRu(secs: number): string {
  if (!Number.isFinite(secs) || secs <= 0) return "0 мин";
  const totalMins = Math.max(1, Math.ceil(secs / 60));
  const hours = Math.floor(totalMins / 60);
  const mins = totalMins % 60;
  if (hours > 0 && mins > 0) return `${hours} ч ${mins} мин`;
  if (hours > 0) return `${hours} ч`;
  return `${mins} мин`;
}
