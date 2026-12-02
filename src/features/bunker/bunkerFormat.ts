import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";

export function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 МБ";
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} КБ`;
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} ГБ`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} МБ`;
}

export function formatSnapshotTime(tsSec: number | null | undefined): string {
  if (!tsSec || !Number.isFinite(tsSec)) return copy.status.never;
  try {
    return new Date(tsSec * 1000)
      .toLocaleString("ru-RU", {
        day: "2-digit",
        month: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      })
      .replace(", ", " ");
  } catch {
    return String(tsSec);
  }
}
