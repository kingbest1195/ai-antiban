/**
 * Pure deep-link pre-router for incoming `zastava://` URIs.
 * Normalizes Windows shell/browser quirks (quotes, CRLF, trailing slashes, percent-encoding,
 * and `import?...` / `k/...` / `k#...` wrappers) before routing to supporter, pro_token, preset, setup, or route_key.
 */

export type DeepLinkRoute =
  | { kind: "supporter"; rawUrl: string; token: string }
  | { kind: "pro_token"; rawUrl: string; token: string }
  | { kind: "preset"; rawUrl: string; payload: string }
  | { kind: "setup"; rawUrl: string; codeOrUrl: string }
  | { kind: "route_key"; rawUrl: string }
  | { kind: "invalid"; rawUrl: string; reason: string };

const ZASTAVA_SCHEME_RE = /^zastava:\/\//i;
const ZASTAVA_ENCODED_SCHEME_RE = /^zastava%3a%2f%2f/i;
const SUPPORTER_PREFIX_RE = /^supporter(?:\/|$)/i;
const PRO_PREFIX_RE = /^pro(?:\/|$)/i;
const PRESET_PREFIX_RE = /^preset(?:\/|$)/i;
const SETUP_PREFIX_RE = /^setup(?:\/|$)/i;
const BASE64URL_NO_PAD_RE = /^[A-Za-z0-9_-]+$/;

function invalid(rawUrl: string, reason: string): DeepLinkRoute {
  return { kind: "invalid", rawUrl, reason };
}

function stripOuterQuotesAndWs(input: string): string {
  let cur = input;
  for (;;) {
    const next = cur.trim().replace(/^["']+|["']+$/g, "").trim();
    if (next === cur) return next;
    cur = next;
  }
}

/** Decodes `%XX` UTF-8 byte runs without turning `+` into a space (preserves base64 `+`). */
function percentDecodePreservePlus(input: string): string {
  return input.replace(/(?:%[0-9A-Fa-f]{2})+/g, (seq) => {
    try {
      return decodeURIComponent(seq);
    } catch {
      return seq;
    }
  });
}

type NormalizeResult =
  | { ok: true; url: string }
  | { ok: false; rawUrl: string; reason: string };

function unwrapImportQuery(scheme: string, query: string, rawUrl: string, depth: number): NormalizeResult {
  let primary: string | null = null;
  let preset: string | null = null;
  let supporter: string | null = null;
  let setup: string | null = null;
  let pro: string | null = null;

  for (const pair of query.split("&")) {
    const eqIdx = pair.indexOf("=");
    if (eqIdx === -1) continue;
    const key = percentDecodePreservePlus(pair.slice(0, eqIdx)).trim().toLowerCase();
    const val = stripOuterQuotesAndWs(percentDecodePreservePlus(pair.slice(eqIdx + 1))).replace(/\/+$/, "");
    if (!val) continue;

    if ((key === "key" || key === "k" || key === "url" || key === "data") && primary === null) {
      primary = val;
    } else if (key === "preset" && preset === null) {
      preset = val;
    } else if (key === "supporter" && supporter === null) {
      supporter = val;
    } else if (key === "setup" && setup === null) {
      setup = val;
    } else if (key === "pro" && pro === null) {
      pro = val;
    }
  }

  if (primary !== null) {
    const target = ZASTAVA_SCHEME_RE.test(primary) ? primary : `${scheme}${primary}`;
    return normalizeDeepLinkUrl(target, depth + 1);
  }
  if (preset !== null) {
    return normalizeDeepLinkUrl(`${scheme}preset/${preset}`, depth + 1);
  }
  if (supporter !== null) {
    return normalizeDeepLinkUrl(`${scheme}supporter/${supporter}`, depth + 1);
  }
  if (setup !== null) {
    return normalizeDeepLinkUrl(`${scheme}setup/${setup}`, depth + 1);
  }
  if (pro !== null) {
    return normalizeDeepLinkUrl(`${scheme}pro/${pro}`, depth + 1);
  }
  return { ok: false, rawUrl, reason: "Malformed import deep link: missing key parameter" };
}

function normalizeDeepLinkUrl(rawUrl: string, depth = 0): NormalizeResult {
  if (depth > 2) {
    return { ok: false, rawUrl, reason: "Deep link nesting limit exceeded" };
  }

  let candidate = stripOuterQuotesAndWs(rawUrl);
  if (!candidate) {
    return { ok: false, rawUrl: "", reason: "Empty deep link" };
  }

  if (ZASTAVA_ENCODED_SCHEME_RE.test(candidate)) {
    candidate = stripOuterQuotesAndWs(percentDecodePreservePlus(candidate));
  }

  if (!ZASTAVA_SCHEME_RE.test(candidate)) {
    return { ok: false, rawUrl: candidate, reason: "Unsupported scheme: expected zastava://" };
  }

  const scheme = candidate.slice(0, "zastava://".length);
  const restRaw = candidate.slice("zastava://".length).replace(/\/+$/, "");

  const importMatch = /^import(?:\/\?|\?)(.*)$/i.exec(restRaw);
  if (importMatch) {
    return unwrapImportQuery(scheme, importMatch[1] ?? "", candidate, depth);
  }
  if (/^import$/i.test(restRaw)) {
    return { ok: false, rawUrl: candidate, reason: "Malformed import deep link: missing query" };
  }

  const kMatch = /^k(?:\/|#)(.*)$/i.exec(restRaw);
  if (kMatch) {
    const innerRaw = (kMatch[1] ?? "").replace(/^[\/#]+/, "");
    const inner = stripOuterQuotesAndWs(percentDecodePreservePlus(innerRaw)).replace(/\/+$/, "");
    if (!inner) {
      return { ok: false, rawUrl: candidate, reason: "Empty zastava://k payload" };
    }
    const target = ZASTAVA_SCHEME_RE.test(inner) ? inner : `${scheme}${inner}`;
    return normalizeDeepLinkUrl(target, depth + 1);
  }
  if (/^k$/i.test(restRaw)) {
    return { ok: false, rawUrl: candidate, reason: "Empty zastava://k payload" };
  }

  const cleanRest = stripOuterQuotesAndWs(percentDecodePreservePlus(restRaw)).replace(/\/+$/, "");
  if (!cleanRest) {
    return { ok: false, rawUrl: candidate, reason: "Empty zastava:// payload" };
  }

  return { ok: true, url: `${scheme}${cleanRest}` };
}

function classifySignedToken(
  rawUrl: string,
  rest: string,
  prefix: "supporter" | "pro",
  kind: "supporter" | "pro_token",
): DeepLinkRoute {
  if (!new RegExp(`^${prefix}/`, "i").test(rest)) {
    return invalid(rawUrl, `Malformed ${prefix} deep link: missing '/' after ${prefix}`);
  }
  const token = rest.slice(prefix.length + 1);
  if (!token) {
    return invalid(rawUrl, `Malformed ${prefix} deep link: empty token`);
  }
  if (/[?#/\s\\]/.test(token)) {
    return invalid(rawUrl, `Malformed ${prefix} deep link: unexpected URL characters`);
  }
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return invalid(rawUrl, `Malformed ${prefix} deep link: expected <payload>.<sig>`);
  }
  if (!BASE64URL_NO_PAD_RE.test(parts[0]) || !BASE64URL_NO_PAD_RE.test(parts[1])) {
    return invalid(rawUrl, `Malformed ${prefix} deep link: token is not valid base64url`);
  }
  return kind === "supporter" ? { kind: "supporter", rawUrl, token } : { kind: "pro_token", rawUrl, token };
}

function classifyPreset(rawUrl: string, rest: string): DeepLinkRoute {
  if (!/^preset\//i.test(rest)) {
    return invalid(rawUrl, "Malformed preset deep link: missing '/' after preset");
  }
  const payload = rest.slice("preset/".length);
  if (!payload) {
    return invalid(rawUrl, "Malformed preset deep link: empty payload");
  }
  if (!BASE64URL_NO_PAD_RE.test(payload)) {
    return invalid(rawUrl, "Malformed preset deep link: payload is not valid base64url");
  }
  return { kind: "preset", rawUrl, payload };
}

function classifySetup(rawUrl: string, rest: string): DeepLinkRoute {
  if (!/^setup\//i.test(rest)) {
    return invalid(rawUrl, "Malformed setup deep link: missing '/' after setup");
  }
  const codeOrUrl = rest.slice("setup/".length).trim();
  if (!codeOrUrl || /\s/.test(codeOrUrl)) {
    return invalid(rawUrl, "Malformed setup deep link: empty or invalid setup code");
  }
  return { kind: "setup", rawUrl, codeOrUrl };
}

/**
 * Classifies an incoming deep link string into `supporter`, `pro_token`, `preset`, `setup`, `route_key`, or `invalid`.
 * Malformed `supporter/...`, `pro/...`, `preset/...`, and `setup/...` links never fall through to `route_key`.
 */
export function classifyDeepLink(rawUrl: string): DeepLinkRoute {
  if (typeof rawUrl !== "string") {
    return invalid("", "Deep link must be a string");
  }

  const normalized = normalizeDeepLinkUrl(rawUrl);
  if (!normalized.ok) {
    return invalid(normalized.rawUrl, normalized.reason);
  }

  const clean = normalized.url;
  const rest = clean.slice("zastava://".length);

  if (SUPPORTER_PREFIX_RE.test(rest)) {
    return classifySignedToken(clean, rest, "supporter", "supporter");
  }

  if (PRO_PREFIX_RE.test(rest)) {
    return classifySignedToken(clean, rest, "pro", "pro_token");
  }

  if (PRESET_PREFIX_RE.test(rest)) {
    return classifyPreset(clean, rest);
  }

  if (SETUP_PREFIX_RE.test(rest)) {
    return classifySetup(clean, rest);
  }

  if (/\s/.test(rest)) {
    return invalid(clean, "Route key payload contains whitespace");
  }

  return { kind: "route_key", rawUrl: clean };
}
