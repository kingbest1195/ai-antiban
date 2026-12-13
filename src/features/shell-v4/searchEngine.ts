/**
 * Офлайн-движок контекстного поиска для палитры команд (⌘K).
 * 0 внешних зависимостей, 0 сетевых вызовов.
 */

export interface SearchablePaletteEntry {
  id: string;
  label: string;
  where?: string;
  keywords?: string;
  phrases?: readonly string[];
  matchHint?: string;
  intentBoost?: number;
}

export interface SearchIntentMeta {
  id: string;
  hint: string;
  phrases: readonly string[];
  keywords: string;
  boost?: number;
}

export interface ScoredPaletteMatch<T extends SearchablePaletteEntry> {
  item: T;
  score: number;
  matchHint?: string;
}

const STOP_WORDS = new Set([
  "в", "во", "с", "со", "и", "к", "ко", "у", "на", "по", "о", "об", "от", "за", "до", "из", "для", "при",
  "под", "над", "без", "про", "как", "что", "где", "кто", "ли", "же", "бы", "или", "а", "но", "то", "это",
  "все", "уже", "еще", "меня", "мне", "мой", "моя", "мое", "есть", "надо", "нужно", "хочу", "делать",
  "сделать", "почему", "если", "не", "the", "a", "an", "in", "on", "at", "to", "for", "of", "with", "how",
  "what", "why", "is",
]);

/** Группы двуязычных и разговорных эквивалентов. */
const SYNONYM_GROUPS: readonly (readonly string[])[] = [
  ["антигравити", "antigravity", "антиграв"], ["клод", "claude", "антропик", "anthropic"],
  ["кодекс", "codex"], ["гемини", "джемини", "gemini"], ["чатгпт", "гпт", "chatgpt", "gpt", "опенаи", "openai"],
  ["гугл", "google"], ["впн", "vpn"], ["прокси", "proxy", "socks5", "vless"],
  ["геолок", "гео", "лок", "geolock", "регион", "region", "страна", "country", "локация", "location"],
  ["ошибка", "error", "сбой", "отказ", "declined"], ["оплата", "оплатить", "платеж", "платить", "pay", "payment"],
  ["карта", "картой", "карту", "card", "3ds"], ["подписка", "тариф", "тарифы", "subscription", "plan"],
  ["бан", "бана", "бане", "забанили", "забанить", "блокировка", "заблокировали", "заблокировал", "block", "blocked", "ban", "banned", "lock", "suspended", "disabled"],
  ["сбер", "сбербанк", "sber", "sberbank"], ["макс", "max"],
  ["госуслуги", "gosuslugi", "банки", "банк", "российские", "рф"],
  ["телеграм", "телеграмм", "тг", "telegram", "tg", "сторож", "guard"],
  ["уведомления", "алерты", "пульт", "alerts", "notify"], ["смс", "sms", "номер", "телефон", "esim", "sim", "сим"],
  ["код", "настройка", "настройки", "zstv", "ключ", "key", "setup"],
  ["проверка", "проверить", "защита", "рентген", "check", "xray"], ["карточка", "threads", "тредс", "треды", "png", "пнг"],
  ["айпи", "ип", "ip", "адрес"], ["часовой", "пояс", "время", "таймзона", "timezone"],
  ["бэкап", "бекап", "копия", "бункер", "backup", "bunker", "экспорт"],
  ["комната", "песочница", "cleanroom", "прогрев", "карантин"],
  ["телепорт", "перенос", "переезд", "контекст", "инструкции", "teleport", "agents", "правила"],
  ["сервер", "впс", "vps", "хостинг", "арендовать", "amnezia", "амнезия", "каскад"],
  ["обрыв", "упал", "пропал", "пауза", "краш", "crash"], ["обновление", "обновления", "апдейт", "версия", "update"],
  ["личность", "паспорт", "селфи", "верификация", "persona", "kyc"],
];

const SYNONYM_MAP: ReadonlyMap<string, readonly string[]> = (() => {
  const map = new Map<string, string[]>();
  for (const group of SYNONYM_GROUPS) {
    for (const raw of group) {
      for (const key of [raw, stemToken(raw)]) {
        const list = map.get(key) ?? [];
        for (const peer of group) if (!list.includes(peer)) list.push(peer);
        map.set(key, list);
      }
    }
  }
  return map;
})();

const CYR_TO_LAT: Record<string, string> = {
  а: "a", б: "b", в: "v", г: "g", д: "d", е: "e", ж: "zh", з: "z", и: "i", й: "y", к: "k",
  л: "l", м: "m", н: "n", о: "o", п: "p", р: "r", с: "s", т: "t", у: "u", ф: "f", х: "h",
  ц: "ts", ч: "ch", ш: "sh", щ: "sch", ъ: "", ы: "y", ь: "", э: "e", ю: "yu", я: "ya",
};
const LAT_DIGRAPHS: ReadonlyArray<readonly [string, string]> = [
  ["sch", "щ"], ["sh", "ш"], ["ch", "ч"], ["zh", "ж"], ["ts", "ц"], ["yu", "ю"], ["ya", "я"],
  ["th", "т"], ["ph", "ф"], ["qu", "кв"], ["oo", "у"], ["ee", "и"], ["ck", "к"], ["x", "кс"],
];
const LAT_TO_CYR: Record<string, string> = {
  a: "а", b: "б", c: "к", d: "д", e: "е", f: "ф", g: "г", h: "х", i: "и", j: "дж", k: "к",
  l: "л", m: "м", n: "н", o: "о", p: "п", q: "к", r: "р", s: "с", t: "т", u: "у", v: "в",
  w: "в", y: "и", z: "з",
};
const QWERTY_EN = "`qwertyuiop[]asdfghjkl;'zxcvbnm,./";
const YCUKEN_RU = "ёйцукенгшщзхъфывапролджэячсмитьбю.";

/** Нормализует строку поиска: lowercase, ё→е, удаление пунктуации и дефисов. */
export function normalizeSearchText(text: string): string {
  return text.toLowerCase().replace(/ё/g, "е").replace(/[^\p{L}\p{N}]+/gu, " ").replace(/\s+/g, " ").trim();
}

/** Разбивает нормализованный текст на токены. */
export function tokenizeSearchText(text: string): string[] {
  const norm = normalizeSearchText(text);
  return norm ? norm.split(" ") : [];
}

/** Базовый RU/EN-стемминг: отсекает частые окончания при сохранении основы ≥ 3 символов. */
export function stemToken(token: string): string {
  if (token.length < 4) return token;
  if (/[а-я]/.test(token)) {
    const ruRe =
      /(иями|ями|ами|ого|ему|ому|ыми|ими|иях|иям|ием|ость|ости|ение|ения|ению|ений|ание|ания|анию|ться|тся|ишь|ете|ите|ать|ять|ить|еть|уть|оть|ыть|ала|али|ало|ила|или|ило|ела|ели|ело|ка|ки|ку|ке|кой|ей|ий|ый|ой|ая|яя|ое|ее|ые|ие|их|ых|ам|ям|ом|ем|ах|ях|ов|ев|ью|ят|ит|ют|ут|у|ю|а|я|е|и|о|ы|ь)$/;
    const stripped = token.replace(ruRe, "");
    return stripped.length >= 3 ? stripped : token;
  }
  const stripped = token.replace(/(tions|ation|ings|ment|ness|able|ible|ing|ies|ied|ed|er|ly|es|s|e)$/, "");
  return stripped.length >= 3 ? stripped : token;
}

/** Фонетическая транслитерация RU↔EN в обе стороны. */
export function transliterateToken(token: string): string {
  if (/[а-я]/.test(token)) return [...token].map((ch) => CYR_TO_LAT[ch] ?? ch).join("");
  if (/[a-z]/.test(token)) {
    let s = token;
    for (const [dig, cyr] of LAT_DIGRAPHS) s = s.split(dig).join(cyr);
    return [...s].map((ch) => LAT_TO_CYR[ch] ?? ch).join("");
  }
  return token;
}

function convertKeyboardLayout(token: string): string | null {
  const isEn = /^[a-z[\];',./`]+$/.test(token);
  if (!isEn && !/^[а-яё.,]+$/.test(token)) return null;
  const [from, to] = isEn ? [QWERTY_EN, YCUKEN_RU] : [YCUKEN_RU, QWERTY_EN];
  return [...token].map((ch) => { const idx = from.indexOf(ch); return idx >= 0 ? to[idx] : ch; }).join("");
}

/** Расстояние Дамерау-Левенштейна (с учётом перестановки соседних букв) для выявления опечаток. */
export function damerauLevenshtein(a: string, b: string): number {
  const [m, n] = [a.length, b.length];
  if (Math.abs(m - n) > 2) return Math.abs(m - n);
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, dp[i - 2][j - 2] + 1);
      }
      dp[i][j] = val;
    }
  }
  return dp[m][n];
}

function expandToken(token: string): string[] {
  const set = new Set<string>([token, stemToken(token)]);
  const trans = transliterateToken(token);
  if (trans !== token) { set.add(trans); set.add(stemToken(trans)); }
  const layout = convertKeyboardLayout(token);
  if (layout) {
    const normLayout = normalizeSearchText(layout);
    if (normLayout) { set.add(normLayout); set.add(stemToken(normLayout)); }
  }
  for (const base of [...set]) {
    const peers = SYNONYM_MAP.get(base);
    if (peers) for (const p of peers) { set.add(p); set.add(stemToken(p)); }
  }
  return [...set];
}

interface TargetBucket { tokens: Set<string>; stems: Set<string>; fuzzyPool: string[] }

function buildBucket(text: string): TargetBucket {
  const raw = tokenizeSearchText(text);
  const tokens = new Set<string>(raw);
  const stems = new Set<string>();
  const fuzzySet = new Set<string>();
  const add = (w: string) => {
    tokens.add(w); stems.add(stemToken(w));
    if (w.length >= 5) fuzzySet.add(w);
  };
  for (let i = 0; i < raw.length; i++) {
    const t = raw[i];
    add(t);
    const trans = transliterateToken(t);
    if (trans !== t) add(trans);
    if (i + 1 < raw.length && t.length <= 4 && raw[i + 1].length <= 6) add(`${t}${raw[i + 1]}`);
  }
  return { tokens, stems, fuzzyPool: [...fuzzySet] };
}

function matchInBucket(variants: readonly string[], bucket: TargetBucket): "exact" | "stem" | "prefix" | null {
  for (const v of variants) if (bucket.tokens.has(v)) return "exact";
  for (const v of variants) if (bucket.stems.has(v)) return "stem";
  for (const v of variants) {
    if (v.length < 5) continue;
    for (const st of bucket.stems) if (st.length >= 5 && (st.startsWith(v) || v.startsWith(st))) return "prefix";
  }
  return null;
}

function matchFuzzyInBucket(variants: readonly string[], bucket: TargetBucket): boolean {
  for (const v of variants) {
    if (v.length < 5) continue;
    for (const target of bucket.fuzzyPool) {
      if (Math.abs(v.length - target.length) <= 1 && damerauLevenshtein(v, target) <= 1) return true;
    }
  }
  return false;
}

/** Оценивает релевантность команды палитры для пользовательского запроса. */
export function scorePaletteMatch(
  item: SearchablePaletteEntry,
  query: string,
  intentMeta?: SearchIntentMeta,
): { score: number; matchHint?: string } {
  const qNorm = normalizeSearchText(query);
  if (!qNorm) return { score: 1, matchHint: intentMeta?.hint ?? item.matchHint };

  const rawTokens = qNorm.split(" ");
  const filtered = rawTokens.filter((t) => !STOP_WORDS.has(t));
  const queryTokens = filtered.length > 0 ? filtered : rawTokens;
  const labelNorm = normalizeSearchText(item.label);
  const whereNorm = normalizeSearchText(item.where ?? "");
  const keywordsNorm = normalizeSearchText([item.keywords ?? "", intentMeta?.keywords ?? ""].filter(Boolean).join(" "));
  const phrasesNorm = [...(item.phrases ?? []), ...(intentMeta?.phrases ?? [])].map(normalizeSearchText).filter(Boolean);
  const hint = intentMeta?.hint ?? item.matchHint;
  const boost = intentMeta?.boost ?? item.intentBoost ?? 0;

  let phraseScore = 0;
  if (labelNorm === qNorm) phraseScore = 1000;
  else if (phrasesNorm.some((p) => p === qNorm)) phraseScore = 920;
  else if (whereNorm === qNorm) phraseScore = 880;
  else if (qNorm.length >= 3 && labelNorm.startsWith(qNorm)) phraseScore = 820;
  else if (qNorm.length >= 3 && labelNorm.includes(qNorm)) phraseScore = 760;
  else if (qNorm.length >= 3 && phrasesNorm.some((p) => p.includes(qNorm))) phraseScore = 700;
  else if (qNorm.length >= 3 && (whereNorm.includes(qNorm) || keywordsNorm.includes(qNorm))) phraseScore = 640;

  const [labelB, phraseB, kwB] = [buildBucket(labelNorm), buildBucket([whereNorm, ...phrasesNorm].join(" ")), buildBucket(keywordsNorm)];
  let strongMatches = 0, fuzzyMatches = 0, tokenBonus = 0;

  for (const qt of queryTokens) {
    const variants = expandToken(qt);
    const inLabel = matchInBucket(variants, labelB);
    const inPhrase = matchInBucket(variants, phraseB);
    const best = inLabel ?? inPhrase ?? matchInBucket(variants, kwB);
    if (best) {
      strongMatches += 1;
      tokenBonus += (inLabel ? 40 : inPhrase ? 25 : 14) + (best === "exact" ? 14 : best === "stem" ? 10 : 6);
    } else if (matchFuzzyInBucket(variants, labelB) || matchFuzzyInBucket(variants, phraseB) || matchFuzzyInBucket(variants, kwB)) {
      fuzzyMatches += 1;
      tokenBonus += 8;
    }
  }

  const total = strongMatches + fuzzyMatches;
  if (phraseScore === 0 && (total === 0 || (queryTokens.length >= 2 && total / queryTokens.length < 0.5))) return { score: 0 };

  let score = phraseScore;
  if (score === 0) {
    score = strongMatches === queryTokens.length
      ? 480 + tokenBonus
      : strongMatches > 0
        ? Math.round(220 * (strongMatches / queryTokens.length)) + fuzzyMatches * 40 + tokenBonus
        : Math.round(130 * (fuzzyMatches / queryTokens.length)) + tokenBonus;
  } else {
    score += tokenBonus;
  }
  return { score: score + boost, matchHint: hint };
}

/** Сортирует и фильтрует элементы палитры по релевантности. */
export function rankPaletteItems<T extends SearchablePaletteEntry>(
  items: readonly T[],
  query: string,
  intentsById?: ReadonlyMap<string, SearchIntentMeta>,
): Array<ScoredPaletteMatch<T>> {
  const trimmed = query.trim();
  if (!trimmed) return items.map((item) => ({ item, score: 1, matchHint: intentsById?.get(item.id)?.hint ?? item.matchHint }));

  const scored: Array<ScoredPaletteMatch<T> & { idx: number }> = [];
  for (let idx = 0; idx < items.length; idx++) {
    const res = scorePaletteMatch(items[idx], trimmed, intentsById?.get(items[idx].id));
    if (res.score > 0) scored.push({ item: items[idx], score: res.score, matchHint: res.matchHint, idx });
  }
  scored.sort((a, b) => (b.score !== a.score ? b.score - a.score : a.idx - b.idx));
  return scored.map(({ item, score, matchHint }) => ({ item, score, matchHint }));
}
