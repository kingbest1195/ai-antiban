/**
 * Клиентский предпросмотр ключей `zastava://` и прямых URL-прокси без раскрытия паролей,
 * а также расчёт сроков действия ключей и ссылок на продление через @zastava_app_bot.
 */

export const ZASTAVA_BOT_URL = "https://t.me/zastava_app_bot";

export function sanitizeRouteIdForBot(routeId?: string | null): string {
  const clean = routeId?.trim() ?? "";
  if (!clean) return "";
  return clean.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 58);
}

export interface BotRenewUrlOptions {
  tier?: string | null;
  keepIp?: boolean;
}

export function isVpnRoute(routeId?: string | null): boolean {
  const id = routeId?.trim().toLowerCase();
  return Boolean(id && id.startsWith("zst_vpn_"));
}

export function isAiProxyRoute(routeId?: string | null, tier?: string | null): boolean {
  if (isVpnRoute(routeId)) return false;
  const normalizedTier = tier?.trim().toLowerCase();
  if (
    normalizedTier &&
    ["trial", "isp", "dedicated_isp", "residential"].includes(normalizedTier)
  ) {
    return true;
  }
  const id = routeId?.trim().toLowerCase() ?? "";
  return (
    id.startsWith("zst_gift_") ||
    id.startsWith("gift_") ||
    id.startsWith("zst_isp_") ||
    id.startsWith("p_") ||
    id.startsWith("g_") ||
    id.startsWith("trial")
  );
}

export function getBotKeepIpUrl(routeId?: string | null): string {
  const clean = sanitizeRouteIdForBot(routeId);
  if (!clean) return ZASTAVA_BOT_URL;
  if (isVpnRoute(clean)) {
    return `${ZASTAVA_BOT_URL}?start=renew_${encodeURIComponent(clean)}`;
  }
  return `${ZASTAVA_BOT_URL}?start=keepip_${encodeURIComponent(clean)}`;
}

export function getBotRenewUrl(routeId?: string | null, options?: BotRenewUrlOptions): string {
  const clean = sanitizeRouteIdForBot(routeId);
  if (!clean) return ZASTAVA_BOT_URL;
  if (isVpnRoute(clean)) {
    return `${ZASTAVA_BOT_URL}?start=renew_${encodeURIComponent(clean)}`;
  }
  if (options?.keepIp || isAiProxyRoute(clean, options?.tier)) {
    return `${ZASTAVA_BOT_URL}?start=keepip_${encodeURIComponent(clean)}`;
  }
  return `${ZASTAVA_BOT_URL}?start=renew_${encodeURIComponent(clean)}`;
}

export interface ZastavaKeyPreview {
  kind: "zastava" | "url";
  id?: string;
  label?: string;
  country?: string;
  exit_ip?: string;
  expires_at?: number | null;
  tier?: string;
  quota_gb?: number;
  issued_at?: number;
  entrySummary?: string;
}

export type ExpiryUrgency = "none" | "soon" | "critical" | "expired";

const DAY_SECONDS = 86_400;
export const EXPIRING_SOON_SECONDS = 3 * DAY_SECONDS;
export const TRIAL_DURATION_CAP_SECONDS = 7 * DAY_SECONDS;
export const TRIAL_EXPIRING_SOON_SECONDS = 24 * 3600;

export function isGiftRoute(routeId?: string | null): boolean {
  const id = routeId?.trim().toLowerCase();
  return Boolean(id && (id.startsWith("zst_gift_") || id.startsWith("gift_")));
}

export function isTrialKeyMeta(meta?: {
  routeId?: string | null;
  tier?: string | null;
  expiresAt?: number | null;
  issuedAt?: number | null;
}): boolean {
  const tier = meta?.tier?.trim().toLowerCase();
  if (tier === "trial") return true;
  if (tier && tier !== "trial") return false;
  if (isGiftRoute(meta?.routeId)) return true;
  const issuedAt = meta?.issuedAt;
  const expiresAt = meta?.expiresAt;
  if (
    issuedAt != null &&
    Number.isFinite(issuedAt) &&
    issuedAt > 0 &&
    expiresAt != null &&
    Number.isFinite(expiresAt) &&
    expiresAt > issuedAt &&
    expiresAt - issuedAt <= TRIAL_DURATION_CAP_SECONDS
  ) {
    return true;
  }
  return false;
}

function decodeBase64Flexible(input: string): string | null {
  const clean = input.trim().replace(/^"+|"+$/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!clean) return null;
  const rem = clean.length % 4;
  const padded = rem > 0 ? clean + "=".repeat(4 - rem) : clean;
  try {
    const bin = atob(padded);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      bytes[i] = bin.charCodeAt(i);
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}

function parseProxyUrlPreview(rawUrl: string, kind: "zastava" | "url"): ZastavaKeyPreview | null {
  try {
    const u = new URL(rawUrl.trim());
    const proto = u.protocol.replace(/:$/, "").toLowerCase();
    if (!["socks5", "socks5h", "http", "https"].includes(proto)) return null;
    const hashLabel = u.hash ? decodeURIComponent(u.hash.slice(1)).trim() : "";
    const portPart = u.port ? `:${u.port}` : "";
    return {
      kind,
      label: hashLabel || undefined,
      entrySummary: u.hostname ? `${proto}://${u.hostname}${portPart}` : undefined,
    };
  } catch {
    return null;
  }
}

/**
 * Разбирает `zastava://` или URL-ключ для отображения пользователю до сохранения.
 * Возвращает `null`, если строка не похожа на поддерживаемый ключ.
 */
export function decodeZastavaKeyPreview(raw: string): ZastavaKeyPreview | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (/^zastava:\/\//i.test(trimmed)) {
    const payload = trimmed.slice("zastava://".length);
    const decoded = decodeBase64Flexible(payload);
    if (!decoded) return null;
    const text = decoded.trim();
    if (/^(socks5h?|https?):\/\//i.test(text)) {
      return parseProxyUrlPreview(text, "zastava");
    }
    try {
      const obj = JSON.parse(text) as Record<string, unknown>;
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
      const str = (v: unknown): string | undefined =>
        typeof v === "string" && v.trim() ? v.trim() : undefined;
      const num = (v: unknown): number | undefined =>
        typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.floor(v) : undefined;

      let entrySummary: string | undefined;
      if (Array.isArray(obj.entry) && obj.entry.length > 0) {
        const first = obj.entry[0] as Record<string, unknown> | undefined;
        const proto = str(first?.proto ?? first?.protocol) ?? "https";
        const host = str(first?.host);
        const port = num(first?.port);
        if (host) {
          const base = `${proto}://${host}${port ? `:${port}` : ""}`;
          entrySummary = obj.entry.length > 1 ? `${base} (+${obj.entry.length - 1})` : base;
        }
      } else {
        const proto = str(obj.protocol ?? obj.proto);
        const host = str(obj.host);
        const port = num(obj.port);
        if (proto && host) {
          entrySummary = `${proto}://${host}${port ? `:${port}` : ""}`;
        }
      }

      const tier = str(obj.tier)?.toLowerCase();
      const quotaGb =
        typeof obj.quota_gb === "number" && Number.isFinite(obj.quota_gb) && obj.quota_gb > 0
          ? obj.quota_gb
          : undefined;
      const issuedAt = num(obj.issued_at);

      return {
        kind: "zastava",
        id: str(obj.id),
        label: str(obj.label),
        country: str(obj.country)?.toUpperCase(),
        exit_ip: str(obj.exit_ip),
        expires_at: num(obj.expires_at) ?? null,
        ...(tier ? { tier } : {}),
        ...(quotaGb !== undefined ? { quota_gb: quotaGb } : {}),
        ...(issuedAt !== undefined ? { issued_at: issuedAt } : {}),
        entrySummary,
      };
    } catch {
      return null;
    }
  }

  return parseProxyUrlPreview(trimmed, "url");
}

export function getRouteExpiryUrgency(
  expiresAt?: number | null,
  nowSec = Math.floor(Date.now() / 1000),
  options?: { routeId?: string | null; tier?: string | null; issuedAt?: number | null },
): ExpiryUrgency {
  if (!expiresAt || !Number.isFinite(expiresAt)) return "none";
  const left = expiresAt - nowSec;
  if (left <= 0) return "expired";
  if (
    isTrialKeyMeta({
      routeId: options?.routeId,
      tier: options?.tier,
      expiresAt,
      issuedAt: options?.issuedAt,
    })
  ) {
    return left < TRIAL_EXPIRING_SOON_SECONDS ? "soon" : "none";
  }
  const issuedAt = options?.issuedAt;
  const soonThreshold =
    issuedAt != null && Number.isFinite(issuedAt) && issuedAt > 0 && expiresAt > issuedAt
      ? Math.min(EXPIRING_SOON_SECONDS, Math.floor((expiresAt - issuedAt) * 0.2))
      : EXPIRING_SOON_SECONDS;
  if (left >= soonThreshold) return "none";
  const criticalThreshold = Math.min(DAY_SECONDS, Math.floor(soonThreshold / 3));
  if (left < criticalThreshold) return "critical";
  return "soon";
}

export function formatRemainingTimeRu(
  expiresAt: number,
  nowSec = Math.floor(Date.now() / 1000)
): string {
  const left = expiresAt - nowSec;
  if (left <= 0) return "истёк";
  if (left < 3600) return "менее часа";
  if (left < DAY_SECONDS) {
    const hours = Math.max(1, Math.floor(left / 3600));
    return `осталось ${hours} ч.`;
  }
  const days = Math.max(1, Math.ceil(left / DAY_SECONDS));
  return `осталось ${days} дн.`;
}
