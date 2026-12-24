import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProStatusView } from "../../../utils/api/pro";
import type { QuotaCockpitSnapshot } from "../../../utils/api/quotaCockpit";
import { ProQuotaSection } from "./ProQuotaSection";
import { SettingsV4Screen } from "../SettingsV4Screen";

function makeProStatus(over: Partial<ProStatusView> = {}): ProStatusView {
  return {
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
    ...over,
  };
}

function makeQuotaSnapshot(proAllowed: boolean, dsConfigured = false): QuotaCockpitSnapshot {
  return {
    collectedAt: 1_765_000_000,
    proAllowed,
    includeNetwork: false,
    codex: {
      installedOrSeen: false,
      sessionFile: null,
      updatedAt: null,
      planType: null,
      primaryUsedPercent: null,
      primaryRemainingPct: null,
      primaryResetsAt: null,
      primaryResetInSecs: null,
      primaryWindowMinutes: null,
      secondaryUsedPercent: null,
      secondaryRemainingPct: null,
      secondaryResetsAt: null,
      secondaryResetInSecs: null,
      secondaryWindowMinutes: null,
      windowExpired: false,
      creditsBalance: null,
      creditsHasCredits: null,
      creditsUnlimited: null,
    },
    claude: {
      installedOrSeen: false,
      activeModel: null,
      window5hActive: false,
      window5hStart: null,
      window5hResetsAt: null,
      window5hResetInSecs: null,
      tokens5h: { inputTokens: 0, outputTokens: 0, cacheCreationInputTokens: 0, cacheReadInputTokens: 0 },
      tokens7d: { inputTokens: 0, outputTokens: 0, cacheCreationInputTokens: 0, cacheReadInputTokens: 0 },
      usd5h: 0,
      usd7d: 0,
      sessionsCount: 0,
      filesScanned: 0,
      filesCached: 0,
      filesParsed: 0,
    },
    antigravity: {
      installedOrSeen: false,
      oauthTokenPresent: false,
      oauthTokenMtime: null,
      cliLogPath: null,
      activeModel: null,
      authMethod: null,
      rateLimited: false,
      failedPrecondition: false,
      last429At: null,
      lastFailedPreconditionAt: null,
      recoveryResetsAt: null,
      recoveryRemainingSecs: null,
      sourceLabel: "",
      healthProbes: [],
    },
    deepseek: {
      provider: "deepseek",
      proRequired: !proAllowed,
      configured: dsConfigured,
      keyHint: dsConfigured ? "sk-dee...7890" : null,
      balanceUsd: dsConfigured ? 10 : null,
      currency: dsConfigured ? "USD" : null,
      limitRemainingUsd: dsConfigured ? 10 : null,
      usageDailyUsd: null,
      usageWeeklyUsd: null,
      fetchedAt: null,
      stale: false,
      offline: false,
      status: dsConfigured ? "ok" : "not_configured",
      error: null,
    },
    openrouter: {
      provider: "openrouter",
      proRequired: !proAllowed,
      configured: false,
      keyHint: null,
      balanceUsd: null,
      currency: null,
      limitRemainingUsd: null,
      usageDailyUsd: null,
      usageWeeklyUsd: null,
      fetchedAt: null,
      stale: false,
      offline: false,
      status: "not_configured",
      error: null,
    },
    traySummary: null,
  };
}

describe("ProQuotaSection & SettingsV4Screen Pro/API keys", () => {
  it("показывает Free Always и поле активации ZSTV-PRO / zastava://pro когда Pro не активирован", () => {
    const html = renderToStaticMarkup(
      createElement(ProQuotaSection, {
        initialProStatus: makeProStatus(),
        initialQuotaSnapshot: makeQuotaSnapshot(false),
      }),
    );

    expect(html).toContain("Free Always");
    expect(html).toContain("ZSTV-PRO-... или zastava://pro/...");
    expect(html).toContain("Активировать Pro");
    expect(html).not.toContain('data-testid="settings-pro-api-keys"');
  });

  it("показывает Pro активен, opt-in password-поля DeepSeek/OpenRouter и маскированный keyHint без показа сохранённого ключа", () => {
    const html = renderToStaticMarkup(
      createElement(ProQuotaSection, {
        initialProStatus: makeProStatus({
          access: { kind: "pro_active", plan: "pro", expires_at: 1_800_000_000 },
          is_pro_allowed: true,
          status: "active",
          plan: "pro",
        }),
        initialQuotaSnapshot: makeQuotaSnapshot(true, true),
      }),
    );

    expect(html).toContain("Pro активен");
    expect(html).not.toContain("ProActive");
    expect(html).not.toContain("Активировать Pro");
    expect(html).toContain('data-testid="settings-pro-api-keys"');
    expect(html).toContain("DeepSeek");
    expect(html).toContain("sk-dee...7890");
    expect(html).toContain("Удалить");
    expect(html).toContain("OpenRouter");
    expect(html).toContain('type="password"');
  });

  it("показывает Офлайн-льгота 72ч при офлайн-льготе", () => {
    const html = renderToStaticMarkup(
      createElement(ProQuotaSection, {
        initialProStatus: makeProStatus({
          access: {
            kind: "pro_grace",
            plan: "pro",
            expires_at: 1_765_000_000,
            grace_until: 1_765_259_200,
          },
          is_pro_allowed: true,
          status: "grace",
          plan: "pro",
        }),
        initialQuotaSnapshot: makeQuotaSnapshot(true, false),
      }),
    );

    expect(html).toContain("Офлайн-льгота 72ч");
    expect(html).not.toContain("ProGrace 72ч");
    expect(html).toContain("Офлайн-льгота до 72ч");
  });

  it("SettingsV4Screen встраивает секцию Zastava Pro и API-балансов", () => {
    const html = renderToStaticMarkup(
      createElement(SettingsV4Screen, {
        autoUpdateEnabled: true,
        onToggleAutoUpdate: async () => {},
      }),
    );
    expect(html).toContain('data-testid="settings-pro-section"');
    expect(html).toContain("Zastava Pro и балансы API");
  });
});
