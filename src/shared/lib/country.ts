import type { ProviderId } from "../../types";

let names: Intl.DisplayNames | null | undefined;

/** Нормализует нестандартный код («UK» → «GB», верхний регистр). */
export function normalizeCountryCode(code: string | null | undefined): string {
  if (!code) return "";
  const upper = code.trim().toUpperCase();
  if (!upper || upper === "--") return "";
  return upper === "UK" ? "GB" : upper;
}

/** Возвращает emoji-флаг для ISO-кода страны («NL» → «🇳🇱», «UK» → «🇬🇧»). */
export function countryFlag(code: string | null | undefined): string {
  const normalized = normalizeCountryCode(code);
  if (!/^[A-Z]{2}$/.test(normalized)) return "";
  return String.fromCodePoint(
    0x1f1e6 + normalized.charCodeAt(0) - 65,
    0x1f1e6 + normalized.charCodeAt(1) - 65,
  );
}

const LEADING_COUNTRY_FLAG_RE = /^(?:[\u{1F1E6}-\u{1F1FF}]{2}[\u{FE0E}\u{FE0F}\u{200D}]*\s*)+/u;
const FIRST_COUNTRY_FLAG_RE = /^([\u{1F1E6}-\u{1F1FF}])([\u{1F1E6}-\u{1F1FF}])/u;

/** Удаляет ведущие emoji-флаги (пары региональных индикаторов) из названия сервера, чтобы Windows не рисовал «us Застава | США». */
export function stripLeadingCountryFlag(name?: string | null): string {
  if (!name) return "";
  return name.replace(LEADING_COUNTRY_FLAG_RE, "").trim();
}

/** Извлекает ISO-код страны из ведущего emoji-флага («🇸🇪 Швеция» → `{ code: "SE", label: "Швеция" }`). */
export function splitLeadingCountryFlag(text?: string | null): { code: string | null; label: string } {
  if (!text) return { code: null, label: "" };
  const trimmed = text.trim();
  const match = FIRST_COUNTRY_FLAG_RE.exec(trimmed);
  if (!match) return { code: null, label: trimmed };
  const a = match[1].codePointAt(0)! - 0x1f1e6;
  const b = match[2].codePointAt(0)! - 0x1f1e6;
  const code = String.fromCharCode(65 + a, 65 + b);
  return { code, label: stripLeadingCountryFlag(trimmed) };
}

/** Страна словом по коду ISO: «NL» → «Нидерланды». Без кода или при сбое возвращается исходное значение. */
export function countryName(code: string | null | undefined): string {
  const normalized = normalizeCountryCode(code);
  if (!normalized) return "";
  if (names === undefined) {
    try {
      names = new Intl.DisplayNames(["ru"], { type: "region" });
    } catch {
      names = null;
    }
  }
  try {
    return names?.of(normalized) ?? code ?? "";
  } catch {
    return code ?? "";
  }
}

/** Страна с кодом: «NL» → «Нидерланды (NL)». При отсутствии кода возвращает пустую строку. */
export function formatCountryWithCode(code: string | null | undefined): string {
  const normalized = normalizeCountryCode(code);
  if (!normalized) return "";
  const name = countryName(normalized);
  if (!name || name.toUpperCase() === normalized) return normalized;
  return `${name} (${normalized})`;
}

/** Проверяет, упоминается ли уже в тексте название страны или её ISO-код. */
export function hasCountryMention(text: string | null | undefined, country: string | null | undefined): boolean {
  const haystack = (text ?? "").trim();
  if (!haystack) return false;
  const normalized = normalizeCountryCode(country);
  if (!normalized) {
    const raw = (country ?? "").trim();
    return Boolean(raw) && haystack.toLocaleLowerCase("ru").includes(raw.toLocaleLowerCase("ru"));
  }
  const codePattern = new RegExp(`(^|[^A-Z0-9])${normalized}([^A-Z0-9]|$)`, "i");
  if (codePattern.test(haystack)) return true;
  const name = countryName(normalized);
  if (name && name.toUpperCase() !== normalized) {
    if (haystack.toLocaleLowerCase("ru").includes(name.toLocaleLowerCase("ru"))) return true;
  }
  return false;
}

export interface RouteLabelInput {
  label?: string | null;
  country?: string | null;
  ipOrHost?: string | null;
  fallbackLabel?: string;
}

/**
 * Форматирует подпись маршрута без дублирования страны и вложенных скобок.
 * Пример: label="Zastava · Франция", country="FR", ipOrHost="136.244.114.42" → "Zastava · Франция (FR · 136.244.114.42)".
 */
export function formatRouteOptionLabel({
  label,
  country,
  ipOrHost,
  fallbackLabel = "",
}: RouteLabelInput): string {
  const baseLabel = (label ?? "").trim() || fallbackLabel;
  const cleanIp = (ipOrHost ?? "").trim();
  const normalized = normalizeCountryCode(country);
  const details: string[] = [];

  if (normalized) {
    const name = countryName(normalized);
    const hasName =
      Boolean(name) &&
      name.toUpperCase() !== normalized &&
      baseLabel.toLocaleLowerCase("ru").includes(name.toLocaleLowerCase("ru"));
    const hasCode = new RegExp(`(^|[^A-Z0-9])${normalized}([^A-Z0-9]|$)`, "i").test(baseLabel);

    if (hasName && hasCode) {
      // Страна и код уже есть в названии маршрута.
    } else if (hasName) {
      details.push(normalized);
    } else if (hasCode) {
      if (name && name.toUpperCase() !== normalized) details.push(name);
    } else if (name && name.toUpperCase() !== normalized) {
      details.push(`${name}, ${normalized}`);
    } else {
      details.push(normalized);
    }
  } else {
    const rawCountry = (country ?? "").trim();
    if (rawCountry && !hasCountryMention(baseLabel, rawCountry)) {
      details.push(rawCountry);
    }
  }

  if (cleanIp) details.push(cleanIp);
  if (details.length === 0) return baseLabel;
  return `${baseLabel} (${details.join(" · ")})`;
}

/** Добавляет страну к подписи маршрута через « · », только если она ещё не упомянута в названии. */
export function formatRouteBadgeLabel(label: string | null | undefined, country: string | null | undefined): string {
  const base = (label ?? "").trim();
  const rawCountry = (country ?? "").trim();
  if (!base) return rawCountry;
  if (!rawCountry || hasCountryMention(base, rawCountry)) return base;
  return `${base} · ${rawCountry}`;
}

const GLOBAL_BLOCKED_COUNTRIES = ["RU", "BY", "CN", "HK", "MO", "IR", "KP", "SY", "CU"] as const;

/** Проверяет, входит ли код страны в глобальный список заблокированных гео (синхронизировано с `core::sanctions::is_blocked_geo_code`). */
export function isBlockedGeoCode(country: string | null | undefined): boolean {
  const normalized = normalizeCountryCode(country);
  if (!normalized) return false;
  return (GLOBAL_BLOCKED_COUNTRIES as readonly string[]).includes(normalized);
}

/** Страны, где AI-провайдер блокирует доступ (синхронизировано с rules/provider_matrix.json). */
export const BLOCKED_COUNTRIES_BY_PROVIDER: Record<ProviderId, readonly string[]> = {
  anthropic: [...GLOBAL_BLOCKED_COUNTRIES, "VE", "AF", "MM", "SD", "YE"],
  openai: [...GLOBAL_BLOCKED_COUNTRIES, "VE"],
  gemini: [...GLOBAL_BLOCKED_COUNTRIES],
  antigravity: [...GLOBAL_BLOCKED_COUNTRIES],
};

/** Проверяет, блокирует ли выбранный провайдер выходную страну маршрута или VPN. */
export function isCountryBlockedForProvider(provider: ProviderId, country: string | null | undefined): boolean {
  const normalized = normalizeCountryCode(country);
  if (!normalized) return false;
  return BLOCKED_COUNTRIES_BY_PROVIDER[provider].includes(normalized);
}

export const COMMON_COUNTRY_CODES = [
  "US",
  "TR",
  "KZ",
  "DE",
  "NL",
  "SE",
  "GB",
  "FR",
  "FI",
  "PL",
  "CH",
  "ES",
  "IT",
  "AT",
  "CZ",
  "EE",
  "LV",
  "LT",
  "PT",
  "IE",
  "NO",
  "CA",
  "AU",
  "SG",
  "JP",
  "KR",
  "HK",
  "AE",
  "IL",
  "GE",
  "AM",
  "AZ",
  "KG",
  "UZ",
  "TJ",
  "MD",
  "UA",
  "BY",
  "RU",
  "RS",
  "ME",
  "CY",
  "TH",
  "VN",
  "ID",
  "BR",
  "MX",
  "AR",
  "IN",
] as const;

export interface CountrySelectOption {
  value: string;
  label: string;
}

/** Собирает отсортированный по-русски список стран для `<select>` с включением текущих/определённых кодов. */
export function buildCountryOptions(
  extraCodes: Array<string | null | undefined> = [],
  emptyLabel?: string,
): CountrySelectOption[] {
  const codes = new Set<string>(COMMON_COUNTRY_CODES);
  for (const raw of extraCodes) {
    const cc = normalizeCountryCode(raw);
    if (cc && /^[A-Z]{2}$/.test(cc)) codes.add(cc);
  }
  const items = Array.from(codes)
    .map((code) => ({
      value: code,
      label: countryName(code) || code,
    }))
    .sort((a, b) => a.label.localeCompare(b.label, "ru"));
  if (emptyLabel !== undefined) {
    return [{ value: "", label: emptyLabel }, ...items];
  }
  return items;
}
