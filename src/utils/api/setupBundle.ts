import { isTauri, tauriInvoke } from "./client";

export interface SetupBundleRoutePreview {
  name: string;
  is_default: boolean;
  already_exists: boolean;
  summary_ru: string;
}

export interface SetupBundlePreview {
  code: string;
  bundle_id: string;
  routes_to_add: SetupBundleRoutePreview[];
  settings_to_change: string[];
  shields_to_enable: string[];
  clean_room_to_create: string | null;
  has_guard_pairing_code: boolean;
  expires_at: string;
}

export interface SetupBundleApplyResult {
  code: string;
  bundle_id: string;
  added_routes: number;
  created_clean_room: string | null;
  guard_paired: boolean;
  confirm_sent: boolean;
  can_rollback: boolean;
}

export interface SetupBundleRollbackResult {
  ok: boolean;
  code: string;
  bundle_id: string;
  message: string;
}

const SETUP_CODE_RE = /^ZSTV-[A-Z2-9]{4}-[A-Z2-9]{4}$/i;
const SETUP_LINK_RE = /^zastava:\/\/setup\/.+$/i;

function stripOuterQuotes(raw: string): string {
  return raw.trim().replace(/^["']+|["']+$/g, "").trim();
}

export function isSetupBundleCode(raw: string): boolean {
  return SETUP_CODE_RE.test(stripOuterQuotes(raw));
}

export function isSetupBundleInput(raw: string): boolean {
  const clean = stripOuterQuotes(raw);
  return SETUP_CODE_RE.test(clean) || SETUP_LINK_RE.test(clean);
}

export function extractSetupBundleCode(raw: string): string | null {
  const clean = stripOuterQuotes(raw);
  if (SETUP_CODE_RE.test(clean)) return clean.toUpperCase();
  if (SETUP_LINK_RE.test(clean)) {
    const rest = clean.slice("zastava://setup/".length).replace(/\/+$/, "");
    const match = rest.match(/(ZSTV-[A-Z2-9]{4}-[A-Z2-9]{4})/i);
    if (match) return match[1].toUpperCase();
  }
  return null;
}

export function normalizeSetupBundleInput(raw: string): string {
  const clean = stripOuterQuotes(raw);
  if (SETUP_CODE_RE.test(clean)) return clean.toUpperCase();
  return clean;
}

export async function previewSetupBundle(codeOrLink: string): Promise<SetupBundlePreview> {
  const clean = normalizeSetupBundleInput(codeOrLink);
  if (isTauri()) {
    return await tauriInvoke<SetupBundlePreview>("preview_setup_bundle", { codeOrLink: clean });
  }
  const code = extractSetupBundleCode(clean);
  if (!code) {
    throw new Error("Некорректный формат кода настройки (ожидается ZSTV-XXXX-XXXX).");
  }
  return {
    code,
    bundle_id: "00000000-0000-4000-8000-000000000001",
    routes_to_add: [
      {
        name: "Личный маршрут",
        is_default: true,
        already_exists: false,
        summary_ru: "Новый основной маршрут: «Личный маршрут»",
      },
    ],
    settings_to_change: [
      "Российские сайты и банки напрямую (без VPN)",
      "Скрывать ваш адрес в окне программы",
      "Подбирать часовой пояс для ИИ-инструментов",
    ],
    shields_to_enable: [
      "Тишина Claude (безопасный режим)",
      "Щит Antigravity: подготовка входа без ограничений региона",
    ],
    clean_room_to_create: "Чистый профиль браузера «Чистый старт»",
    has_guard_pairing_code: true,
    expires_at: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
  };
}

export async function applySetupBundle(
  codeOrLink: string,
  pairGuard: boolean,
): Promise<SetupBundleApplyResult> {
  const clean = normalizeSetupBundleInput(codeOrLink);
  if (isTauri()) {
    return await tauriInvoke<SetupBundleApplyResult>("apply_setup_bundle", {
      codeOrLink: clean,
      pairGuard,
    });
  }
  const code = extractSetupBundleCode(clean) ?? "ZSTV-DEMO-2345";
  return {
    code,
    bundle_id: "00000000-0000-4000-8000-000000000001",
    added_routes: 1,
    created_clean_room: "Чистый профиль браузера «Чистый старт»",
    guard_paired: pairGuard,
    confirm_sent: true,
    can_rollback: true,
  };
}

export async function rollbackLastSetupBundle(): Promise<SetupBundleRollbackResult> {
  if (isTauri()) {
    return await tauriInvoke<SetupBundleRollbackResult>("rollback_last_setup_bundle");
  }
  return {
    ok: true,
    code: "ZSTV-DEMO-2345",
    bundle_id: "00000000-0000-4000-8000-000000000001",
    message: "Настройки, действовавшие до применения кода, восстановлены.",
  };
}
