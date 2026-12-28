import type { BidirectionalTeleportResult } from "../../types/bunker";
import { isTauri, tauriInvoke } from "./client";
import { getProStatus } from "./pro";
import type {
  PlanRoiSummary,
  PlanRoiVerdict,
  QuotaApiKeyStatusView,
  QuotaApiProvider,
  QuotaDisplayMode,
  ResetRadarEvent,
} from "./quotaCockpitTypes";

export type {
  PlanRoiSummary,
  PlanRoiVerdict,
  QuotaApiKeyStatusView,
  QuotaApiProvider,
  QuotaDisplayMode,
  ResetRadarEvent,
};
export const QUOTA_MODE_STORAGE_KEY = "zastava:quota-display-mode";
export const QUOTA_MODE_EVENT = "zastava:quota-mode-changed";

export function readQuotaDisplayMode(): QuotaDisplayMode {
  try {
    if (typeof localStorage !== "undefined" && typeof localStorage.getItem === "function") {
      const raw = localStorage.getItem(QUOTA_MODE_STORAGE_KEY);
      if (raw === "used" || raw === "remaining") return raw;
    }
  } catch {
    // ignore storage restrictions
  }
  return "used";
}

export function writeQuotaDisplayMode(mode: QuotaDisplayMode): void {
  try {
    if (typeof localStorage !== "undefined" && typeof localStorage.setItem === "function") {
      localStorage.setItem(QUOTA_MODE_STORAGE_KEY, mode);
    }
  } catch {
    // ignore storage restrictions
  }
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    window.dispatchEvent(new CustomEvent(QUOTA_MODE_EVENT, { detail: { mode } }));
  }
}

export interface OrcaQuotaWindow {
  usedPct: number;
  resetsAt: number | null;
  updatedAt?: number | null;
}

export interface CodexQuotaStatus {
  installedOrSeen: boolean;
  sessionFile: string | null;
  updatedAt: number | null;
  planType: string | null;
  primaryUsedPercent: number | null;
  primaryRemainingPct: number | null;
  primaryResetsAt: number | null;
  primaryResetInSecs: number | null;
  primaryWindowMinutes: number | null;
  secondaryUsedPercent: number | null;
  secondaryRemainingPct: number | null;
  secondaryResetsAt: number | null;
  secondaryResetInSecs: number | null;
  secondaryWindowMinutes: number | null;
  windowExpired: boolean;
  creditsBalance: number | null;
  creditsHasCredits: boolean | null;
  creditsUnlimited: boolean | null;
}

export interface ClaudeTokenTotals {
  inputTokens: number;
  outputTokens: number;
  cacheCreationInputTokens: number;
  cacheReadInputTokens: number;
}

export interface ClaudeQuotaStatus {
  installedOrSeen: boolean;
  activeModel: string | null;
  window5hActive: boolean;
  window5hStart: number | null;
  window5hResetsAt: number | null;
  window5hResetInSecs: number | null;
  tokens5h: ClaudeTokenTotals;
  tokens7d: ClaudeTokenTotals;
  activeTokens5h?: number;
  activeTokens7d?: number;
  orca5hUsedPct?: number | null;
  orca5hResetsAt?: number | null;
  orca7dUsedPct?: number | null;
  orca7dResetsAt?: number | null;
  orcaSource?: string | null;
  usd5h: number;
  usd7d: number;
  sessionsCount: number;
  filesScanned: number;
  filesCached: number;
  filesParsed: number;
}

export interface AntigravityEndpointProbe {
  endpoint: string;
  reachable: boolean;
  statusCode: number | null;
  latencyMs: number | null;
  error: string | null;
}

export interface AntigravityQuotaStatus {
  installedOrSeen: boolean;
  oauthTokenPresent: boolean;
  oauthTokenMtime: number | null;
  cliLogPath: string | null;
  activeModel: string | null;
  authMethod: string | null;
  rateLimited: boolean;
  failedPrecondition: boolean;
  last429At: number | null;
  lastFailedPreconditionAt: number | null;
  recoveryResetsAt: number | null;
  recoveryRemainingSecs: number | null;
  sourceLabel: string;
  healthProbes: AntigravityEndpointProbe[];
  orcaGemini5h?: OrcaQuotaWindow | null;
  orcaGemini7d?: OrcaQuotaWindow | null;
  orcaThirdParty5h?: OrcaQuotaWindow | null;
  orcaThirdParty7d?: OrcaQuotaWindow | null;
}

export interface ApiBalanceStatus {
  provider: string;
  proRequired: boolean;
  configured: boolean;
  keyHint: string | null;
  balanceUsd: number | null;
  currency: string | null;
  limitRemainingUsd: number | null;
  usageDailyUsd: number | null;
  usageWeeklyUsd: number | null;
  fetchedAt: number | null;
  stale: boolean;
  offline: boolean;
  status: string;
  error: string | null;
}

export interface QuotaCockpitSnapshot {
  collectedAt: number;
  proAllowed: boolean;
  includeNetwork: boolean;
  networkPaused?: boolean;
  codex: CodexQuotaStatus;
  claude: ClaudeQuotaStatus;
  antigravity: AntigravityQuotaStatus;
  deepseek: ApiBalanceStatus;
  openrouter: ApiBalanceStatus;
  traySummary: string | null;
  resetRadarEvents?: ResetRadarEvent[];
  planRoi?: PlanRoiSummary[];
}

export interface ReserveRunwayResult {
  switchedRoomId: string;
  switchedRoomLabel: string;
  teleportResult: BidirectionalTeleportResult | null;
}

const mockQuotaKeys: Record<QuotaApiProvider, { configured: boolean; keyHint: string | null; updatedAt: number | null }> = {
  deepseek: { configured: false, keyHint: null, updatedAt: null },
  openrouter: { configured: false, keyHint: null, updatedAt: null },
};

function maskMockKey(raw: string): string {
  const clean = raw.trim();
  if (clean.length <= 8) return "***";
  return `${clean.slice(0, 6)}...${clean.slice(-4)}`;
}

/** Получает снимок квот Codex, Claude Code, Antigravity и opt-in балансов API (F2). */
export async function getQuotaCockpitSnapshot(includeNetwork = false): Promise<QuotaCockpitSnapshot> {
  if (isTauri()) {
    return await tauriInvoke<QuotaCockpitSnapshot>("get_quota_cockpit_snapshot", { includeNetwork });
  }
  const pro = await getProStatus();
  const now = Math.floor(Date.now() / 1000);
  const buildApi = (provider: QuotaApiProvider): ApiBalanceStatus => {
    const k = mockQuotaKeys[provider];
    return {
      provider,
      proRequired: !pro.is_pro_allowed,
      configured: k.configured,
      keyHint: k.keyHint,
      balanceUsd: pro.is_pro_allowed && k.configured ? (provider === "deepseek" ? 12.4 : 18.75) : null,
      currency: pro.is_pro_allowed && k.configured ? "USD" : null,
      limitRemainingUsd: pro.is_pro_allowed && k.configured ? (provider === "deepseek" ? 12.4 : 18.75) : null,
      usageDailyUsd: pro.is_pro_allowed && k.configured ? 0.65 : null,
      usageWeeklyUsd: pro.is_pro_allowed && k.configured ? 3.2 : null,
      fetchedAt: pro.is_pro_allowed && k.configured ? now : null,
      stale: false,
      offline: !includeNetwork,
      status: !pro.is_pro_allowed ? "pro_required" : k.configured ? "ok" : "not_configured",
      error: null,
    };
  };
  return {
    collectedAt: now,
    proAllowed: pro.is_pro_allowed,
    includeNetwork,
    networkPaused: false,
    codex: {
      installedOrSeen: true,
      sessionFile: "~/.codex/sessions/2026/12/15/rollout-mock.jsonl",
      updatedAt: now - 120,
      planType: "plus",
      primaryUsedPercent: 16,
      primaryRemainingPct: 84,
      primaryResetsAt: now + 9600,
      primaryResetInSecs: 9600,
      primaryWindowMinutes: 300,
      secondaryUsedPercent: 28,
      secondaryRemainingPct: 72,
      secondaryResetsAt: now + 3 * 86_400,
      secondaryResetInSecs: 3 * 86_400,
      secondaryWindowMinutes: 10080,
      windowExpired: false,
      creditsBalance: null,
      creditsHasCredits: false,
      creditsUnlimited: false,
    },
    claude: {
      installedOrSeen: true,
      activeModel: "claude-sonnet-4-6",
      window5hActive: true,
      window5hStart: now - 3600,
      window5hResetsAt: now + 4 * 3600,
      window5hResetInSecs: 4 * 3600,
      tokens5h: {
        inputTokens: 18400,
        outputTokens: 6200,
        cacheCreationInputTokens: 42000,
        cacheReadInputTokens: 195000,
      },
      tokens7d: {
        inputTokens: 142000,
        outputTokens: 48500,
        cacheCreationInputTokens: 310000,
        cacheReadInputTokens: 1480000,
      },
      activeTokens5h: 24600,
      activeTokens7d: 190500,
      orca5hUsedPct: 12,
      orca5hResetsAt: now + 4 * 3600,
      orca7dUsedPct: 35,
      orca7dResetsAt: now + 4 * 86_400,
      orcaSource: "orca-usage-readings.json",
      usd5h: 1.42,
      usd7d: 11.8,
      sessionsCount: 7,
      filesScanned: 12,
      filesCached: 12,
      filesParsed: 0,
    },
    antigravity: {
      installedOrSeen: true,
      oauthTokenPresent: true,
      oauthTokenMtime: now - 7200,
      cliLogPath: "~/.gemini/antigravity-cli/cli.log",
      activeModel: "gemini-2.5-pro",
      authMethod: "oauth",
      rateLimited: false,
      failedPrecondition: false,
      last429At: null,
      lastFailedPreconditionAt: null,
      recoveryResetsAt: null,
      recoveryRemainingSecs: null,
      sourceLabel: "cli.log + Orca",
      healthProbes: includeNetwork
        ? [{ endpoint: "https://cloudcode-pa.googleapis.com", reachable: true, statusCode: 200, latencyMs: 118, error: null }]
        : [],
      orcaGemini5h: { usedPct: 32, resetsAt: now + 2 * 3600 },
      orcaGemini7d: { usedPct: 70, resetsAt: now + 5 * 86_400 },
      orcaThirdParty5h: { usedPct: 0, resetsAt: null },
      orcaThirdParty7d: { usedPct: 5, resetsAt: now + 3 * 86_400 },
    },
    deepseek: buildApi("deepseek"),
    openrouter: buildApi("openrouter"),
    traySummary: "Codex: ост. 84% · Claude: ост. 88% · AG: ост. 68%",
  };
}

/** Сохраняет API-ключ DeepSeek или OpenRouter в локальный 0600 secret store (только Pro). */
export async function saveQuotaApiKey(provider: QuotaApiProvider, apiKey: string): Promise<QuotaApiKeyStatusView> {
  if (isTauri()) {
    return await tauriInvoke<QuotaApiKeyStatusView>("save_quota_api_key", { provider, apiKey });
  }
  const clean = apiKey.trim();
  if (clean.length < 8) throw new Error("API-ключ слишком короткий.");
  const now = Math.floor(Date.now() / 1000);
  mockQuotaKeys[provider] = { configured: true, keyHint: maskMockKey(clean), updatedAt: now };
  return { provider, configured: true, keyHint: mockQuotaKeys[provider].keyHint, updatedAt: now };
}

/** Удаляет сохранённый API-ключ DeepSeek или OpenRouter. */
export async function removeQuotaApiKey(provider: QuotaApiProvider): Promise<QuotaApiKeyStatusView> {
  if (isTauri()) {
    return await tauriInvoke<QuotaApiKeyStatusView>("remove_quota_api_key", { provider });
  }
  mockQuotaKeys[provider] = { configured: false, keyHint: null, updatedAt: null };
  return { provider, configured: false, keyHint: null, updatedAt: null };
}

/** Переключается на запасную «Чистую комнату» и переносит контекст (Pro-only). */
export async function triggerQuotaReserveRunway(
  targetRoomId?: string | null,
  runTeleport = true,
): Promise<ReserveRunwayResult> {
  if (isTauri()) {
    return await tauriInvoke<ReserveRunwayResult>("trigger_quota_reserve_runway", {
      targetRoomId: targetRoomId ?? null,
      runTeleport,
    });
  }
  const pro = await getProStatus();
  if (!pro.is_pro_allowed) {
    throw new Error("ZASTAVA_PRO_REQUIRED: «Запасной аэродром» доступен только в Zastava Pro.");
  }
  return {
    switchedRoomId: targetRoomId?.trim() || "room-reserve-2",
    switchedRoomLabel: "Резервный профиль #2",
    teleportResult: runTeleport
      ? {
          direction: "claude_to_agents",
          primaryMarkdown: "# GEMINI.md\n\nSynced reserve runway context.\n",
          secretsRedactedCount: 0,
          sourcesUsed: ["CLAUDE.md"],
          filesWritten: [],
          backupFiles: [],
          projectDir: null,
        }
      : null,
  };
}
