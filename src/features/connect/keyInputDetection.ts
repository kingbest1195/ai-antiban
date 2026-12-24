import { isProTokenInput } from "../../utils/api/pro";
import { isSetupBundleInput } from "../../utils/api/setupBundle";

export type ConnectInputKind =
  | "empty"
  | "pro_token"
  | "setup_bundle"
  | "full_vpn_sub"
  | "route_key";

export type TunnelSmartInputKind =
  | "empty"
  | "happ_encrypted"
  | "happ_open"
  | "pro_token"
  | "setup_bundle"
  | "subscription_url"
  | "tunnel_uri"
  | "tunnel_config"
  | "zastava_sub"
  | "zastava_route"
  | "proxy_route"
  | "unknown";

export type TunnelSmartTarget =
  | "all"
  | "anthropic"
  | "openai"
  | "gemini"
  | "antigravity";

export interface TunnelSmartDetection {
  kind: TunnelSmartInputKind;
  normalized: string;
  badgeLabel: string | null;
  hintText: string | null;
  supportsTarget: boolean;
  handler: "tunnel" | "route_or_pro" | "happ_encrypted";
}

const SUB_URL_RE = /^https?:\/\/\S*\/sub(?:\/|$|\?|#)/i;
const VPN_TUNNEL_RE = /^(?:vless|vmess):\/\/\S+/i;
const HAPP_ENCRYPTED_RE = /^happ:\/\/crypt[a-z0-9_-]*/i;
const HAPP_ADD_RE = /^happ:\/\/add\//i;
const TUNNEL_URI_LINE_RE =
  /^(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic|wg|awg):\/\/\S+/i;
const SOCKS_PROXY_RE = /^socks5h?:\/\/\S+/i;
const HTTP_CREDS_PROXY_RE = /^https?:\/\/[^\s/@]+@[^\s/]+/i;
const HTTP_COLON_PROXY_RE =
  /^https?:\/\/(?:\[[^\]]+\]|[a-zA-Z0-9.-]+):\d{1,5}:[^\s]+/i;
const HTTP_BARE_HOST_PORT_RE =
  /^https?:\/\/(?:\[[^\]]+\]|(?:\d{1,3}\.){3}\d{1,3}):\d{1,5}\/?$/i;
const USER_PASS_AT_HOST_RE =
  /^[^\s:@/]+:[^\s@/]*@(?:\[[^\]]+\]|[a-zA-Z0-9.-]+)(?::\d{1,5})?(?:#.*)?$/;
const HOST_PORT_USER_PASS_RE =
  /^(?:\[[^\]]+\]|[a-zA-Z0-9.-]+):\d{1,5}:[^\s:#]+(?::[^\s#]+)?(?:#.*)?$/;
const GENERAL_HTTP_URL_RE = /^https?:\/\/[^\s/$.?#].\S*$/i;

function stripOuterQuotes(raw: string): string {
  return raw.trim().replace(/^["']+|["']+$/g, "").trim();
}

function tryDecodePercent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function unwrapHappAddLink(clean: string): string | null {
  if (!HAPP_ADD_RE.test(clean)) return null;
  const rest = clean.slice("happ://add/".length).trim();
  if (!rest) return null;
  const decoded = tryDecodePercent(rest);
  return decoded.includes("://") || !rest.includes("://") ? decoded : rest;
}

function isEncryptedHappInput(clean: string): boolean {
  let current: string | null = clean;
  for (let i = 0; i <= 2 && current; i += 1) {
    if (HAPP_ENCRYPTED_RE.test(current)) return true;
    current = unwrapHappAddLink(current);
  }
  return false;
}

function decodeBase64FlexibleUtf8(input: string): string | null {
  try {
    const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
    const padded =
      normalized.length % 4 === 0
        ? normalized
        : normalized + "=".repeat(4 - (normalized.length % 4));
    const bin = atob(padded);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

function isKeyMetaUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return /\/key-meta(?:\/|$)/i.test(parsed.pathname);
  } catch {
    return /\/key-meta(?:\/|$|\?|#)/i.test(trimmed);
  }
}

function inspectZastavaPayload(clean: string): "zastava_sub" | "zastava_route" {
  const rest = clean.slice("zastava://".length).trim();
  if (!rest) return "zastava_route";
  const decoded = decodeBase64FlexibleUtf8(rest)?.trim();
  if (!decoded || !decoded.startsWith("{")) return "zastava_route";
  try {
    const parsed = JSON.parse(decoded) as { sub_url?: unknown };
    if (typeof parsed.sub_url === "string" && parsed.sub_url.trim().length > 0) {
      return isKeyMetaUrl(parsed.sub_url) ? "zastava_route" : "zastava_sub";
    }
  } catch {
    return "zastava_route";
  }
  return "zastava_route";
}

function looksLikeConfigPayload(clean: string): boolean {
  if (clean.startsWith("{") || clean.startsWith("[")) return true;
  if (/\[interface\]/i.test(clean) && /\[peer\]/i.test(clean)) return true;
  if (/^proxies\s*:/im.test(clean)) return true;
  return false;
}

function looksLikeTunnelUriPayload(clean: string): boolean {
  const lines = clean
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#") && !line.startsWith("//"));
  if (lines.length === 0) return false;
  return lines.every((line) => TUNNEL_URI_LINE_RE.test(line));
}

/** Определяет, является ли ввод ссылкой подписки полного VPN (`/sub/`, `vless://`, `vmess://`, `happ://crypt*`). */
export function isFullVpnSubscriptionInput(raw: string): boolean {
  const clean = stripOuterQuotes(raw);
  if (!clean) return false;
  return SUB_URL_RE.test(clean) || VPN_TUNNEL_RE.test(clean) || isEncryptedHappInput(clean);
}

/** Классифицирует строку для совместимости с формой маршрутов (`RouteListSection` / `ConnectV4KeyCard`). */
export function classifyConnectInput(raw: string): ConnectInputKind {
  const clean = stripOuterQuotes(raw);
  if (!clean) return "empty";
  if (isProTokenInput(clean)) return "pro_token";
  if (isSetupBundleInput(clean)) return "setup_bundle";
  if (isFullVpnSubscriptionInput(clean)) return "full_vpn_sub";
  return "route_key";
}

/** Полное распознавание формата для единого умного поля импорта в `CoreTunnelCard`. */
export function detectTunnelSmartInput(raw: string): TunnelSmartDetection {
  const normalized = stripOuterQuotes(raw);
  if (!normalized) {
    return {
      kind: "empty",
      normalized: "",
      badgeLabel: null,
      hintText: null,
      supportsTarget: false,
      handler: "tunnel",
    };
  }

  if (isEncryptedHappInput(normalized)) {
    return {
      kind: "happ_encrypted",
      normalized,
      badgeLabel: "Зашифрованная ссылка Happ",
      hintText: null,
      supportsTarget: false,
      handler: "happ_encrypted",
    };
  }

  const happInner = unwrapHappAddLink(normalized);
  if (happInner !== null) {
    return {
      kind: "happ_open",
      normalized,
      badgeLabel: "Ссылка из Happ",
      hintText: "Подключим напрямую — отдельное приложение не нужно",
      supportsTarget: false,
      handler: "tunnel",
    };
  }

  if (isProTokenInput(normalized)) {
    return {
      kind: "pro_token",
      normalized,
      badgeLabel: "Zastava Pro",
      hintText: "Активируем Pro-доступ после нажатия «Подключить ключ»",
      supportsTarget: false,
      handler: "route_or_pro",
    };
  }

  if (isSetupBundleInput(normalized)) {
    return {
      kind: "setup_bundle",
      normalized,
      badgeLabel: "Код настройки",
      hintText: "Покажем изменения перед применением",
      supportsTarget: false,
      handler: "route_or_pro",
    };
  }

  if (/^zastava:\/\//i.test(normalized)) {
    const subOrRoute = inspectZastavaPayload(normalized);
    if (subOrRoute === "zastava_sub") {
      return {
        kind: "zastava_sub",
        normalized,
        badgeLabel: "Подписка Заставы",
        hintText: "Загрузим серверы и подключим напрямую",
        supportsTarget: false,
        handler: "tunnel",
      };
    }
    return {
      kind: "zastava_route",
      normalized,
      badgeLabel: "Ключ Заставы",
      hintText: "Можно подключить ко всем ИИ или к отдельному сервису",
      supportsTarget: true,
      handler: "route_or_pro",
    };
  }

  if (
    SOCKS_PROXY_RE.test(normalized) ||
    HTTP_CREDS_PROXY_RE.test(normalized) ||
    HTTP_COLON_PROXY_RE.test(normalized) ||
    HTTP_BARE_HOST_PORT_RE.test(normalized) ||
    USER_PASS_AT_HOST_RE.test(normalized) ||
    HOST_PORT_USER_PASS_RE.test(normalized)
  ) {
    return {
      kind: "proxy_route",
      normalized,
      badgeLabel: "Прокси-маршрут",
      hintText: "Можно направить все ИИ или выбрать конкретный сервис",
      supportsTarget: true,
      handler: "route_or_pro",
    };
  }

  if (GENERAL_HTTP_URL_RE.test(normalized)) {
    return {
      kind: "subscription_url",
      normalized,
      badgeLabel: "Ссылка подписки",
      hintText: "Загрузим серверы из ссылки и подключим напрямую",
      supportsTarget: false,
      handler: "tunnel",
    };
  }

  if (looksLikeTunnelUriPayload(normalized)) {
    return {
      kind: "tunnel_uri",
      normalized,
      badgeLabel: "Ключ подключения",
      hintText: "Застава подключит этот ключ сама — сторонний клиент не нужен",
      supportsTarget: false,
      handler: "tunnel",
    };
  }

  if (looksLikeConfigPayload(normalized)) {
    return {
      kind: "tunnel_config",
      normalized,
      badgeLabel: "Настройки сервера",
      hintText: "Подключим серверы из вставленных настроек",
      supportsTarget: false,
      handler: "tunnel",
    };
  }

  return {
    kind: "unknown",
    normalized,
    badgeLabel: null,
    hintText: null,
    supportsTarget: false,
    handler: "tunnel",
  };
}
