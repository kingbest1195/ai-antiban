/**
 * Pure deep-link pre-router for incoming `zastava://` URIs.
 * Classifies links before handing them off to supporter, preset, or legacy route-key handlers.
 */

export type DeepLinkRoute =
  | { kind: "supporter"; rawUrl: string; token: string }
  | { kind: "preset"; rawUrl: string; payload: string }
  | { kind: "route_key"; rawUrl: string }
  | { kind: "invalid"; rawUrl: string; reason: string };

const ZASTAVA_SCHEME_RE = /^zastava:\/\//i;
const SUPPORTER_PREFIX_RE = /^supporter(?:\/|$)/i;
const PRESET_PREFIX_RE = /^preset(?:\/|$)/i;
const BASE64URL_NO_PAD_RE = /^[A-Za-z0-9_-]+$/;

function invalid(rawUrl: string, reason: string): DeepLinkRoute {
  return { kind: "invalid", rawUrl, reason };
}

function classifySupporter(rawUrl: string, rest: string): DeepLinkRoute {
  if (!/^supporter\//i.test(rest)) {
    return invalid(rawUrl, "Malformed supporter deep link: missing '/' after supporter");
  }
  const token = rest.slice("supporter/".length);
  if (!token) {
    return invalid(rawUrl, "Malformed supporter deep link: empty token");
  }
  if (/[?#/\s\\]/.test(token)) {
    return invalid(rawUrl, "Malformed supporter deep link: unexpected URL characters");
  }
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return invalid(rawUrl, "Malformed supporter deep link: expected <payload>.<sig>");
  }
  if (!BASE64URL_NO_PAD_RE.test(parts[0]) || !BASE64URL_NO_PAD_RE.test(parts[1])) {
    return invalid(rawUrl, "Malformed supporter deep link: token is not valid base64url");
  }
  return { kind: "supporter", rawUrl, token };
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

/**
 * Classifies an incoming deep link string into `supporter`, `preset`, `route_key`, or `invalid`.
 * Malformed `supporter/...` and `preset/...` links never fall through to `route_key`.
 */
export function classifyDeepLink(rawUrl: string): DeepLinkRoute {
  if (typeof rawUrl !== "string") {
    return invalid("", "Deep link must be a string");
  }

  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return invalid("", "Empty deep link");
  }

  if (!ZASTAVA_SCHEME_RE.test(trimmed)) {
    return invalid(trimmed, "Unsupported scheme: expected zastava://");
  }

  const rest = trimmed.slice("zastava://".length);
  if (!rest) {
    return invalid(trimmed, "Empty zastava:// payload");
  }

  if (SUPPORTER_PREFIX_RE.test(rest)) {
    return classifySupporter(trimmed, rest);
  }

  if (PRESET_PREFIX_RE.test(rest)) {
    return classifyPreset(trimmed, rest);
  }

  if (/\s/.test(rest)) {
    return invalid(trimmed, "Route key payload contains whitespace");
  }

  return { kind: "route_key", rawUrl: trimmed };
}
