/**
 * Fail-closed санитайзер Zero-Leak для публичной карточки статистики (v5.1.0).
 * Гарантирует отсутствие IP, путей (с пробелами и кириллицей), email, @username,
 * ключей/токенов, hostname, сторонних URL/доменов, BIN/PAN и денежных сумм.
 */

export type ZeroLeakKind =
  | "secret"
  | "email"
  | "handle"
  | "path"
  | "url_or_domain"
  | "ip_or_endpoint"
  | "hostname"
  | "digits_seq"
  | "money";

export interface ZeroLeakOptions {
  systemHostname?: string;
}

export interface ZeroLeakScanResult {
  clean: boolean;
  leakedKinds: ZeroLeakKind[];
}

const ALLOWED_DOMAIN_SET = new Set(["zastava.site", "www.zastava.site"]);
const ALLOWED_ASCII_HYPHEN_SET = new Set(["wi-fi"]);

const SECRET_PATTERNS: RegExp[] = [
  /\bsk-[A-Za-z0-9_.*-]{8,}/gi,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{6,}/gi,
  /\bkey_hint\s*[:=]\s*[^\s,;]+/gi,
  /\b(?:pk|rk)_[A-Za-z0-9_-]{8,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{10,}/g,
  /\bAIza[A-Za-z0-9_-]{10,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{8,}/g,
];

const EMAIL_RE = /[\p{L}\p{N}._%+-]+@[\p{L}\p{N}.-]+\.[\p{L}]{2,}/gu;
const HANDLE_RE = /(?<![\p{L}\p{N}._%+-])@[\p{L}\p{N}_.-]{2,}/gu;
// Пути macOS/Linux/Windows/~/ — допускаем пробелы и кириллицу до явного разделителя строки.
const PATH_RE =
  /(?:\/(?:Users|home|private|var|tmp|opt)\/|~\/|[A-Za-z]:\\)[^\n\r,;|"'<>)\]]+/gu;

const URL_RE = /\bhttps?:\/\/[^\s<>"')\]]+/gi;
const DOMAIN_RE = /(?<![\p{L}\p{N}@_-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d{1,5})?(?![\p{L}\p{N}_-])/giu;

const IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?(?::\d{1,5})?(?![\d.])/g;
const IPV6_BRACKET_RE = /\[[0-9a-fA-F:]+\](?:\/\d{1,3})?(?::\d{1,5})?/g;
const IPV6_RE =
  /(?<![A-Za-z0-9:])(?:(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}|::1|fe80::[0-9a-fA-F:]+)(?:\/\d{1,3})?(?![A-Za-z0-9:])/g;
// host:port (не путать со временем формата 23:00).
const HOST_PORT_RE =
  /(?<![\p{L}\p{N}_-])(?:[a-zA-Z0-9-]*[a-zA-Z][a-zA-Z0-9.-]*:\d{2,5}|\d{1,5}:\d{3,5})(?![\p{L}\p{N}_-])/gu;

const LOCAL_HOST_RE =
  /(?<![\p{L}\p{N}_-])(?:localhost|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.(?:local|lan|home|internal))(?![\p{L}\p{N}_-])/giu;
const HYPHEN_HOST_RE =
  /(?<![\p{L}\p{N}_-])[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)+(?![\p{L}\p{N}_-])/gu;

const DIGITS_SEQ_RE = /(?<![\p{L}\p{N}])\d(?:[\s.-]?\d){5,}(?![\p{L}\p{N}])/gu;

const MONEY_PATTERNS: RegExp[] = [
  /[$₽€£]\s*\d[\d\s.,]*/g,
  /\d[\d\s.,]*\s*[$₽€£]/g,
  /(?<![\p{L}\p{N}])\d[\d\s.,]*\s*(?:USD|RUB|EUR|GBP|руб\.?)(?![\p{L}\p{N}])/giu,
];

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function buildHostnameRegex(systemHostname?: string): RegExp | null {
  const host = systemHostname?.trim();
  if (!host || host.length < 2) return null;
  return new RegExp(escapeRegExp(host), "gi");
}

function isAllowedDomain(token: string): boolean {
  const host = token
    .replace(/^https?:\/\//i, "")
    .split(/[/?#:]/)[0]
    .toLowerCase();
  return ALLOWED_DOMAIN_SET.has(host);
}

function isAllowedHyphenToken(token: string): boolean {
  return ALLOWED_ASCII_HYPHEN_SET.has(token.toLowerCase());
}

/** Удаляет чувствительные фрагменты из произвольной строки (fail-closed для публичной карточки). */
export function sanitizeZeroLeakText(input: string, opts?: ZeroLeakOptions): string {
  if (!input) return "";
  let out = input;

  for (const re of SECRET_PATTERNS) out = out.replace(re, "");
  out = out.replace(PATH_RE, "");
  out = out.replace(EMAIL_RE, "");
  out = out.replace(HANDLE_RE, "");
  out = out.replace(URL_RE, (m) => (isAllowedDomain(m) ? m : ""));
  out = out.replace(IPV6_BRACKET_RE, "");
  out = out.replace(IPV6_RE, "");
  out = out.replace(IPV4_RE, "");
  out = out.replace(HOST_PORT_RE, (m) => (isAllowedDomain(m) ? m : ""));

  const sysHostRe = buildHostnameRegex(opts?.systemHostname);
  if (sysHostRe) out = out.replace(sysHostRe, "");

  out = out.replace(LOCAL_HOST_RE, "");
  out = out.replace(DOMAIN_RE, (m) => (isAllowedDomain(m) ? m : ""));
  out = out.replace(HYPHEN_HOST_RE, (m) => (isAllowedHyphenToken(m) ? m : ""));
  out = out.replace(DIGITS_SEQ_RE, "");
  for (const re of MONEY_PATTERNS) out = out.replace(re, "");

  return out
    .replace(/\s{2,}/g, " ")
    .replace(/\s+([,.;:!?])/g, "$1")
    .trim();
}

function matchExists(text: string, re: RegExp, predicate?: (m: string) => boolean): boolean {
  const fresh = new RegExp(re.source, re.flags);
  let match: RegExpExecArray | null;
  while ((match = fresh.exec(text)) !== null) {
    if (!predicate || predicate(match[0])) return true;
    if (match[0].length === 0) fresh.lastIndex += 1;
  }
  return false;
}

/** Проверяет массив строк на любые остаточные утечки; возвращает `{ clean, leakedKinds }`. */
export function scanForLeaks(texts: readonly string[], opts?: ZeroLeakOptions): ZeroLeakScanResult {
  const kinds = new Set<ZeroLeakKind>();
  const sysHostRe = buildHostnameRegex(opts?.systemHostname);

  for (const text of texts) {
    if (!text) continue;
    if (SECRET_PATTERNS.some((re) => matchExists(text, re))) kinds.add("secret");
    if (matchExists(text, PATH_RE)) kinds.add("path");
    if (matchExists(text, EMAIL_RE)) kinds.add("email");
    if (matchExists(text, HANDLE_RE)) kinds.add("handle");
    if (
      matchExists(text, URL_RE, (m) => !isAllowedDomain(m)) ||
      matchExists(text, DOMAIN_RE, (m) => !isAllowedDomain(m))
    ) {
      kinds.add("url_or_domain");
    }
    if (
      matchExists(text, IPV6_BRACKET_RE) ||
      matchExists(text, IPV6_RE) ||
      matchExists(text, IPV4_RE) ||
      matchExists(text, HOST_PORT_RE, (m) => !isAllowedDomain(m))
    ) {
      kinds.add("ip_or_endpoint");
    }
    if (
      (sysHostRe && matchExists(text, sysHostRe)) ||
      matchExists(text, LOCAL_HOST_RE) ||
      matchExists(text, HYPHEN_HOST_RE, (m) => !isAllowedHyphenToken(m))
    ) {
      kinds.add("hostname");
    }
    if (matchExists(text, DIGITS_SEQ_RE)) kinds.add("digits_seq");
    if (MONEY_PATTERNS.some((re) => matchExists(text, re))) kinds.add("money");
  }

  return { clean: kinds.size === 0, leakedKinds: Array.from(kinds) };
}

/** Блокирует экспорт при наличии любой остаточной утечки (fail-closed). */
export function assertZeroLeakClean(texts: readonly string[], opts?: ZeroLeakOptions): void {
  const scan = scanForLeaks(texts, opts);
  if (!scan.clean) {
    throw new Error(`ZERO_LEAK_BLOCKED: обнаружены личные данные (${scan.leakedKinds.join(", ")})`);
  }
}
