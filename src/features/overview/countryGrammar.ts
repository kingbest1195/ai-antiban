import { countryName, normalizeCountryCode, stripLeadingCountryFlag } from "../../shared/lib/country";

export { stripLeadingCountryFlag };

const PREPOSITIONAL_BY_CODE: Readonly<Record<string, string>> = {
  RU: "в России",
  US: "в США",
  GB: "в Великобритании",
  UK: "в Великобритании",
  DE: "в Германии",
  NL: "в Нидерландах",
  FR: "во Франции",
  FI: "в Финляндии",
  IR: "в Иране",
  BY: "в Беларуси",
  UA: "в Украине",
  KZ: "в Казахстане",
  TR: "в Турции",
  PL: "в Польше",
  JP: "в Японии",
  SG: "в Сингапуре",
  CA: "в Канаде",
  SE: "в Швеции",
  CH: "в Швейцарии",
  AT: "в Австрии",
  ES: "в Испании",
  IT: "в Италии",
  CZ: "в Чехии",
  EE: "в Эстонии",
  LV: "в Латвии",
  LT: "в Литве",
  NO: "в Норвегии",
  IE: "в Ирландии",
};

const PREPOSITIONAL_BY_LABEL: Readonly<Record<string, string>> = {
  "россия": "в России",
  "сша": "в США",
  "соединенные штаты": "в США",
  "соединённые штаты": "в США",
  "великобритания": "в Великобритании",
  "германия": "в Германии",
  "нидерланды": "в Нидерландах",
  "франция": "во Франции",
  "финляндия": "в Финляндии",
  "иран": "в Иране",
  "беларусь": "в Беларуси",
  "украина": "в Украине",
  "казахстан": "в Казахстане",
  "турция": "в Турции",
  "польша": "в Польше",
  "япония": "в Японии",
  "сингапур": "в Сингапуре",
  "канада": "в Канаде",
  "швеция": "в Швеции",
  "швейцария": "в Швейцарии",
  "австрия": "в Австрии",
  "испания": "в Испании",
  "италия": "в Италии",
  "чехия": "в Чехии",
  "эстония": "в Эстонии",
  "латвия": "в Латвии",
  "литва": "в Литве",
  "норвегия": "в Норвегии",
  "ирландия": "в Ирландии",
};

/**
 * Возвращает страну в предложном падеже с правильным предлогом для русского UI:
 * `Россия` → `в России`, `США` → `в США`, `Франция` → `во Франции` и т.д.
 * Для неизвестных стран безопасно возвращает `в регионе «${label}»`.
 */
export function countryInPrepositionalRu(
  countryCode?: string | null,
  countryLabel?: string | null,
): string {
  const normCode = normalizeCountryCode(countryCode);
  if (normCode && PREPOSITIONAL_BY_CODE[normCode]) {
    return PREPOSITIONAL_BY_CODE[normCode];
  }

  const cleanLabel = stripLeadingCountryFlag(countryLabel)
    .replace(/\s*\([A-Z]{2}\)\s*$/i, "")
    .trim();

  if (cleanLabel) {
    const lower = cleanLabel.toLocaleLowerCase("ru");
    if (PREPOSITIONAL_BY_LABEL[lower]) {
      return PREPOSITIONAL_BY_LABEL[lower];
    }
  }

  if (normCode) {
    const resolvedName = countryName(normCode).trim();
    if (resolvedName) {
      const lower = resolvedName.toLocaleLowerCase("ru");
      if (PREPOSITIONAL_BY_LABEL[lower]) {
        return PREPOSITIONAL_BY_LABEL[lower];
      }
      return `в регионе «${resolvedName}»`;
    }
    return `в регионе «${normCode}»`;
  }

  if (cleanLabel) {
    return `в регионе «${cleanLabel}»`;
  }

  return "";
}
