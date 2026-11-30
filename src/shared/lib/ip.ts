/** Порог длины, после которого адрес сокращается в строке (IPv4 максимум 15 символов — всегда целиком). */
const SHORTEN_ABOVE = 18;

/**
 * Сокращает длинный IPv6 по середине (начало + конец до ~16–18 символов),
 * IPv4 и короткие адреса возвращает как есть.
 * Полный адрес должен оставаться доступен через `title` / popover.
 */
export function shortenIp(ip: string): string {
  const value = ip.trim();
  if (value.length <= SHORTEN_ABOVE || !value.includes(":") || value.includes("•")) return value;
  const groups = value.split(":").filter(Boolean);
  if (groups.length >= 4 && !value.endsWith("::")) {
    return `${groups.slice(0, 2).join(":")}:…:${groups[groups.length - 1]}`;
  }
  return `${value.slice(0, 8)}…${value.slice(-6)}`;
}

/** Адрес был сокращён и пользователю нужен способ увидеть его полностью. */
export function isIpShortened(ip: string): boolean {
  return shortenIp(ip) !== ip.trim();
}
