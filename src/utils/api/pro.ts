import { isTauri, tauriInvoke } from "./client";

export type ProPlan =
  | "zastava_vpn"
  | "dedicated_isp"
  | "pro"
  | "concierge"
  | "team"
  | "trial"
  | "supporter";

export type ProAccessStatus =
  | { kind: "pro_active"; plan: ProPlan; expires_at: number }
  | { kind: "pro_grace"; plan: ProPlan; expires_at: number; grace_until: number }
  | { kind: "free" };

export type ProEntitlementStatus =
  | "free"
  | "active"
  | "grace"
  | "pending_verification"
  | "invalid";

export interface ProActivationResult {
  access: ProAccessStatus;
  is_pro_allowed: boolean;
  plan: string;
  expires_at: number;
  grace_hours: number;
  activated_via: string;
  devices_used?: number | null;
  max_devices?: number | null;
}

export interface ProStatusView {
  access: ProAccessStatus;
  is_pro_allowed: boolean;
  pubkey_configured: boolean;
  status: ProEntitlementStatus;
  plan: string | null;
  issued_at: number | null;
  expires_at: number | null;
  grace_hours: number;
  last_verified_at: number | null;
  activated_via: string | null;
  offline_grace_started_at: number | null;
  last_error: string | null;
}

const PRO_DEEP_LINK_RE = /^zastava:\/\/pro\/[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/i;
const PRO_CODE_RE = /^ZSTV-PRO-[A-Z0-9]{4}-[A-Z0-9]{4}$/i;

function stripOuterQuotes(raw: string): string {
  return raw.trim().replace(/^["']+|["']+$/g, "").trim();
}

/** Определяет, является ли ввод ссылкой `zastava://pro/...` или кодом `ZSTV-PRO-XXXX-XXXX`. */
export function isProTokenInput(raw: string): boolean {
  const clean = stripOuterQuotes(raw);
  return /^zastava:\/\/pro\/.+/i.test(clean) || PRO_CODE_RE.test(clean);
}

let mockProStatus: ProStatusView = {
  access: { kind: "free" },
  is_pro_allowed: false,
  pubkey_configured: true,
  status: "free",
  plan: null,
  issued_at: null,
  expires_at: null,
  grace_hours: 72,
  last_verified_at: null,
  activated_via: null,
  offline_grace_started_at: null,
  last_error: null,
};

export function setMockProStatus(next: ProStatusView): void {
  mockProStatus = { ...next };
}

/** Активирует `zastava://pro/...` или код `ZSTV-PRO-XXXX-XXXX` через Ed25519/bot exchange. */
export async function activateProToken(input: string): Promise<ProActivationResult> {
  if (isTauri()) {
    return await tauriInvoke<ProActivationResult>("activate_pro_token", { input });
  }
  const clean = stripOuterQuotes(input);
  const isDeepLink = PRO_DEEP_LINK_RE.test(clean);
  const isCode = PRO_CODE_RE.test(clean);
  if (!isDeepLink && !isCode) {
    throw new Error("Введите ссылку zastava://pro/... или код формата ZSTV-PRO-XXXX-XXXX.");
  }
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + 30 * 86_400;
  const activatedVia = isDeepLink ? "deep_link" : "pro_code";
  mockProStatus = {
    access: { kind: "pro_active", plan: "pro", expires_at: expiresAt },
    is_pro_allowed: true,
    pubkey_configured: true,
    status: "active",
    plan: "pro",
    issued_at: now,
    expires_at: expiresAt,
    grace_hours: 72,
    last_verified_at: now,
    activated_via: activatedVia,
    offline_grace_started_at: null,
    last_error: null,
  };
  return {
    access: mockProStatus.access,
    is_pro_allowed: true,
    plan: "pro",
    expires_at: expiresAt,
    grace_hours: 72,
    activated_via: activatedVia,
    devices_used: isCode ? 1 : null,
    max_devices: isCode ? 3 : null,
  };
}

/** Возвращает текущий офлайн-статус Zastava Pro без раскрытия сырого токена. */
export async function getProStatus(): Promise<ProStatusView> {
  if (isTauri()) {
    return await tauriInvoke<ProStatusView>("get_pro_status");
  }
  return { ...mockProStatus };
}

/** Сбрасывает сохранённую Pro-лицензию. */
export async function clearProToken(): Promise<void> {
  if (isTauri()) {
    await tauriInvoke<void>("clear_pro_token");
    return;
  }
  mockProStatus = {
    access: { kind: "free" },
    is_pro_allowed: false,
    pubkey_configured: true,
    status: "free",
    plan: null,
    issued_at: null,
    expires_at: null,
    grace_hours: 72,
    last_verified_at: null,
    activated_via: null,
    offline_grace_started_at: null,
    last_error: null,
  };
}
