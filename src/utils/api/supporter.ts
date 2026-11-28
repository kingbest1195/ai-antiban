import { isTauri, tauriInvoke } from "./client";

export interface SupporterState {
  v: number; kid: string; tier: string; goal_id: string;
  issued_at: number; activated_at: number; nonce: string; tg_hash: string;
}

export interface V33State {
  star_prompt_dismissed: boolean; ai_dna_hide_vpn: boolean; supporter: SupporterState | null;
}

export interface SafePresetV1 {
  v: number;
  name: string;
  label?: string | null;
  preferred_country?: string | null;
  ai_domains_only?: boolean | null;
  sandbox_profile_hint?: string | null;
}

export interface AppliedPresetSummary {
  name: string;
  preferred_country: string | null;
  ai_domains_only: boolean | null;
  applied_fields: string[];
}

export type CatalogItemKind =
  | "trial_72h" | "proxy_iproyal" | "antigravity_unlock" | "concierge_setup" | "kupikod" | "other";

export interface CatalogItemV2 {
  id: string;
  kind: CatalogItemKind;
  title_ru: string;
  subtitle_ru: string;
  badge_ru: string;
  cta_label_ru: string;
  url: string;
  price_hint_ru?: string | null;
  enabled: boolean;
  notes_ru: string[];
}

export interface CatalogManifestV2 {
  schema_version: number;
  generated_at_utc: string;
  ttl_seconds: number;
  items: CatalogItemV2[];
  signature_ed25519_b64: string;
}

export interface Goal1Progress {
  goal_id: string;
  target_rub: number;
  raised_rub: number;
  percent: number;
  guardians_count: number;
  supporters: number;
  updated_at_utc?: string;
  updated_at?: number;
}

export const GOAL1_STATUS_URL = "https://zastava.site/status/goal1.json";

let mockV33State: V33State = { star_prompt_dismissed: false, ai_dna_hide_vpn: false, supporter: null };

export async function getV33State(): Promise<V33State> {
  return isTauri() ? await tauriInvoke<V33State>("get_v33_state") : { ...mockV33State };
}

export async function dismissStarPrompt(): Promise<V33State> {
  if (isTauri()) return await tauriInvoke<V33State>("dismiss_star_prompt");
  mockV33State = { ...mockV33State, star_prompt_dismissed: true };
  return { ...mockV33State };
}

export async function activateSupporterKey(rawUrl: string): Promise<SupporterState> {
  if (isTauri()) return await tauriInvoke<SupporterState>("activate_supporter_key", { rawUrl });
  if (!/^zastava:\/\/supporter\/[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/i.test(rawUrl.trim())) {
    throw new Error("Некорректная ссылка ключа Стража Заставы.");
  }
  const now = Math.floor(Date.now() / 1000);
  const next: SupporterState = {
    v: 1, kid: "mock", tier: "guardian", goal_id: "goal1_apple_dev",
    issued_at: now, activated_at: now, nonce: "mock", tg_hash: "0000000000000000",
  };
  mockV33State = { ...mockV33State, supporter: next };
  return next;
}

export async function clearSupporterKey(): Promise<void> {
  if (isTauri()) { await tauriInvoke<void>("clear_supporter_key"); return; }
  mockV33State = { ...mockV33State, supporter: null };
}

export async function previewPresetDeepLink(rawUrl: string): Promise<SafePresetV1> {
  if (isTauri()) return await tauriInvoke<SafePresetV1>("preview_preset_deep_link", { rawUrl });
  const match = rawUrl.trim().match(/^zastava:\/\/preset\/([A-Za-z0-9_-]+)$/i);
  if (!match) throw new Error("Некорректная ссылка пресета.");
  const padded = match[1].replace(/-/g, "+").replace(/_/g, "/");
  const bytes = Uint8Array.from(atob(padded), (ch) => ch.charCodeAt(0));
  const json = JSON.parse(new TextDecoder().decode(bytes)) as SafePresetV1;
  if (!json || json.v !== 1 || typeof json.name !== "string" || !json.name.trim()) {
    throw new Error("Некорректный формат пресета.");
  }
  return json;
}

export async function applyPresetDeepLink(rawUrl: string): Promise<AppliedPresetSummary> {
  if (isTauri()) return await tauriInvoke<AppliedPresetSummary>("apply_preset_deep_link", { rawUrl });
  const preview = await previewPresetDeepLink(rawUrl);
  const applied_fields: string[] = [];
  if (preview.preferred_country) applied_fields.push("preferred_country");
  if (typeof preview.ai_domains_only === "boolean") applied_fields.push("ai_domains_only");
  if (preview.sandbox_profile_hint) applied_fields.push("sandbox_profile_hint");
  return {
    name: preview.name,
    preferred_country: preview.preferred_country ?? null,
    ai_domains_only: typeof preview.ai_domains_only === "boolean" ? preview.ai_domains_only : null,
    applied_fields,
  };
}

export async function getCatalogManifest(): Promise<CatalogManifestV2> {
  if (isTauri()) return await tauriInvoke<CatalogManifestV2>("get_catalog_manifest");
  return {
    schema_version: 2, generated_at_utc: "2026-11-28T00:00:00Z",
    ttl_seconds: 21600, items: [], signature_ed25519_b64: "",
  };
}

/** Разовый запрос прогресса Цели #1 при явном открытии окна поддержки (0 фоновых пингов). */
export async function fetchGoal1Progress(
  fetchImpl: typeof fetch = globalThis.fetch,
): Promise<Goal1Progress | null> {
  if (typeof fetchImpl !== "function") return null;
  try {
    const resp = await fetchImpl(GOAL1_STATUS_URL, { cache: "no-store" });
    if (!resp.ok) return null;
    const raw = (await resp.json()) as Record<string, unknown>;
    const target = Number(raw.target_rub) || 10000;
    const raised = Math.max(0, Number(raw.raised_rub) || 0);
    const count = Math.max(0, Number(raw.guardians_count ?? raw.supporters ?? 0));
    const percent = typeof raw.percent === "number"
      ? Math.max(0, Math.min(100, Math.round(raw.percent)))
      : Math.max(0, Math.min(100, Math.round((raised / target) * 100)));
    return {
      goal_id: typeof raw.goal_id === "string" ? raw.goal_id : "goal1_apple_dev",
      target_rub: target, raised_rub: raised, percent, guardians_count: count, supporters: count,
      updated_at_utc: typeof raw.updated_at_utc === "string" ? raw.updated_at_utc : undefined,
      updated_at: typeof raw.updated_at === "number" ? raw.updated_at : undefined,
    };
  } catch {
    return null;
  }
}
