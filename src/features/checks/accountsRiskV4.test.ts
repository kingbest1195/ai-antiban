import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { PersonaRiskReport } from "../../types";
import { AccountsRiskV4Screen } from "./index";
import { buildAccountsHealthMatrix, type AccountsHealthInput } from "./accountsHealthModel";

function makeReport(overrides: Partial<PersonaRiskReport> = {}): PersonaRiskReport {
  return {
    score: 12,
    level: "low",
    factors: [],
    self_check: {
      bought_or_grey_account: false,
      virtual_sms_used: false,
      reseller_payment_used: false,
      multi_account_same_browser: false,
    },
    recommended_actions: [],
    evaluated_at: 1_700_000_000,
    ...overrides,
  };
}

function makeHealthInput(overrides: Partial<AccountsHealthInput> = {}): AccountsHealthInput {
  return {
    state: {
      pinned_ip: "185.212.102.40",
      strict_pinning_enabled: true,
      ip_history: {},
      session_allowed_providers: [],
      blocked_providers: [],
      sync_ai_tz_enabled: true,
      synced_ai_timezone: "America/New_York",
      clean_room: {
        profiles: [
          {
            id: "cr-claude",
            label: "Основной Claude",
            provider: "anthropic",
            browser_engine: "chrome",
            bound_route_id: "r-nl",
            last_exit_ip: "185.212.102.40",
            last_exit_country: "NL",
            status: "ready",
            created_at: 1_700_000_000,
            last_opened_at: null,
            warmup_started_at: null,
            launchpad_step: 4,
            completed_checklist: [],
          },
          {
            id: "cr-openai",
            label: "OpenAI Work",
            provider: "openai",
            browser_engine: "chrome",
            bound_route_id: "r-us",
            last_exit_ip: "198.51.100.10",
            last_exit_country: "US",
            status: "active",
            created_at: 1_700_000_000,
            last_opened_at: null,
            warmup_started_at: null,
            launchpad_step: 2,
            completed_checklist: [],
          },
          {
            id: "cr-ag",
            label: "Google US",
            provider: "antigravity",
            browser_engine: "chrome",
            bound_route_id: "r-us",
            last_exit_ip: "198.51.100.10",
            last_exit_country: "US",
            status: "ready",
            created_at: 1_700_000_000,
            last_opened_at: null,
            warmup_started_at: null,
            launchpad_step: 4,
            completed_checklist: [],
          },
        ],
        active_profile_id: "cr-claude",
        tainted_ips: {},
      },
    },
    routesSnapshot: {
      routes: [
        {
          id: "r-nl",
          label: "NL Clean",
          country: "NL",
          enabled: true,
          added_at: 1_700_000_000,
          entries: [],
          status: "active",
          is_default: true,
          bound_providers: ["anthropic"],
          is_profile_route: false,
        },
        {
          id: "r-us",
          label: "US Clean",
          country: "US",
          enabled: true,
          added_at: 1_700_000_000,
          entries: [],
          status: "active",
          is_default: false,
          bound_providers: ["openai", "antigravity"],
          is_profile_route: false,
        },
      ],
      provider_routes: { anthropic: "r-nl", openai: "r-us", antigravity: "r-us" },
      effective: { anthropic: "r-nl", openai: "r-us", gemini: "r-us", antigravity: "r-us" },
      dangling: [],
    },
    coverage: {
      sysproxy_enabled: true,
      cli_protection_enabled: true,
      gateway_addr: "127.0.0.1:40111",
      pac_url: "http://127.0.0.1:40111/proxy.pac",
      generated_at_ms: 1_700_000_000_000,
      cli_mode: "ai_only",
      apps: [
        {
          id: "browsers",
          name: "Браузеры",
          category: "browser",
          installed: true,
          status: "confirmed",
          requests_seen: 12,
          ai_requests: 12,
          pac_fetches: 1,
          last_seen_ms: null,
          manual_steps: [],
          detail: "OK",
        },
        {
          id: "chatgpt-desktop",
          name: "ChatGPT Desktop",
          category: "desktop",
          installed: true,
          status: "configured",
          requests_seen: 0,
          ai_requests: 0,
          pac_fetches: 0,
          last_seen_ms: null,
          manual_steps: [],
          detail: "OK",
        },
        {
          id: "antigravity",
          name: "Antigravity",
          category: "ide",
          installed: true,
          status: "confirmed",
          requests_seen: 5,
          ai_requests: 5,
          pac_fetches: 0,
          last_seen_ms: null,
          manual_steps: [],
          detail: "OK",
        },
        {
          id: "cursor",
          name: "Cursor",
          category: "ide",
          installed: true,
          status: "confirmed",
          requests_seen: 4,
          ai_requests: 4,
          pac_fetches: 0,
          last_seen_ms: null,
          manual_steps: [],
          detail: "OK",
        },
      ],
    },
    cleanRooms: null,
    claudeProfiles: {
      profiles: [
        {
          id: "default",
          name: "Основной",
          isolated_device_id: "id-1",
          created_at: 1_700_000_000,
          last_used_at: 1_700_000_000,
          is_active: true,
          has_saved_session: true,
        },
      ],
      active_profile_id: "default",
      claude_desktop_installed: true,
      storage_dir: "~/.zastava/claude_profiles",
    },
    osTz: {
      synced: true,
      current_os_tz: "America/New_York",
      original_os_tz: "Europe/Moscow",
      synced_target_tz: "America/New_York",
      auto_restore_pending: true,
      already_matches_target: true,
      target_tz: "America/New_York",
    },
    claudeTelemetry: {
      profile: "strict",
      verification: "protected",
      applied_at_unix: 1_700_000_000,
      strict_mode: true,
      include_shell_env: true,
      gateway_shield_active: true,
      telemetry_blocked_count: 3,
      settings_files: [],
      unapplied_targets: [],
      claude_desktop_detected: true,
      claude_desktop_dirs: [],
      claude_desktop_config_exists: true,
      live_processes: [],
      stale_processes_count: 0,
    },
    ...overrides,
  };
}

describe("AccountsRiskV4Screen (§11.5 #21 & DS v4)", () => {
  it("renders multi-AI health matrix, RiskRing (.za-ring), self-check list (.za-check), AntiKycWarningCard, and multi-AI trace cleanup", () => {
    const html = renderToStaticMarkup(
      createElement(AccountsRiskV4Screen, {
        initialReport: makeReport({
          score: 38,
          level: "medium",
          self_check: {
            bought_or_grey_account: false,
            virtual_sms_used: true,
            reseller_payment_used: false,
            multi_account_same_browser: false,
          },
          factors: [
            {
              id: "tz_mismatch",
              source: "technical",
              label: "Часовой пояс не совпадает с IP",
              detail: "Москва вместо Амстердама",
              weight: 35,
              active: true,
              fix_target: "sync_os_tz",
            },
          ],
        }),
        initialHealthData: makeHealthInput(),
        onFixTarget: vi.fn(),
        onNavigateToCleanRoom: vi.fn(),
      }),
    );

    expect(html).toContain('data-testid="accounts-risk-v4-screen"');
    expect(html).toContain('data-testid="accounts-health-matrix-card"');
    expect(html).toContain("Здоровье всех ИИ-аккаунтов");
    expect(html).toContain("Claude");
    expect(html).toContain("ChatGPT / OpenAI");
    expect(html).toContain("Gemini / Antigravity");
    expect(html).toContain("Codex / Cursor");
    expect(html).toContain("Защищён");
    expect(html).toContain("Риск проверки личности и блокировки ИИ-аккаунтов");
    expect(html).toContain("za5-arc");
    expect(html).toContain("za5-arcn");
    expect(html).toContain("var(--warn)");
    expect(html).not.toContain("za-ring");
    expect(html).toContain("stroke-dasharray");
    expect(html).toContain("38");
    expect(html).toContain("Средний");
    expect(html).toContain("Часовой пояс не совпадает с IP (+35)");
    expect(html).toContain("Синхронизировать пояс системы");
    expect(html).toContain('role="switch"');
    expect(html).toContain('aria-checked="true"');
    expect(html).toContain('aria-checked="false"');
    expect(html).toContain("Следы на компьютере");
    expect(html).toContain("Claude Desktop");
    expect(html).toContain("ChatGPT Desktop");
    expect(html).toContain("Antigravity / Gemini");
    expect(html).toContain("Очистить кэш входа");
    expect(html).toContain("Браузерные аккаунты ведите в «Чистой комнате»");
    expect(html).toContain('data-explain="clean"');
    expect(html).toContain("Безопасный выход (смена IP / VPN)");
    expect(html).toContain("Не загружайте документы РФ, чтобы не потерять аккаунт");
  });

  it("renders High-Risk emergency banner with Bunker backup & Clean Room CTA", () => {
    const html = renderToStaticMarkup(
      createElement(AccountsRiskV4Screen, {
        initialReport: makeReport({
          score: 82,
          level: "high",
        }),
        initialHealthData: makeHealthInput(),
        onNavigateToCleanRoom: vi.fn(),
        onNavigateToBunker: vi.fn(),
      }),
    );

    expect(html).toContain("za5-arc");
    expect(html).toContain("var(--danger)");
    expect(html).not.toContain("za-ring");
    expect(html).toContain("82");
    expect(html).toContain("Высокий");
    expect(html).toContain("Экстренный бэкап в Бункер");
    expect(html).toContain("Перейти в Чистую комнату");
  });

  it("omits foreground arc circle when score is 0", () => {
    const html = renderToStaticMarkup(
      createElement(AccountsRiskV4Screen, {
        initialReport: makeReport({ score: 0, level: "low" }),
        initialHealthData: makeHealthInput(),
      }),
    );
    const arcMatch = html.match(/<svg class="za5-arc"[\s\S]*?<\/svg>/);
    expect(arcMatch).toBeTruthy();
    expect((arcMatch![0].match(/<circle /g) ?? []).length).toBe(1);
  });

  it("buildAccountsHealthMatrix accurately computes protected, attention, and unconfigured statuses across all 4 ecosystems", () => {
    const healthy = buildAccountsHealthMatrix(makeHealthInput());
    expect(healthy).toHaveLength(4);
    expect(healthy.every((r) => r.status === "protected")).toBe(true);
    expect(healthy[0].summary).toContain("Нидерланды (NL)");
    expect(healthy[1].summary).toContain("Соединенные Штаты (US)");

    const attention = buildAccountsHealthMatrix(
      makeHealthInput({
        state: {
          pinned_ip: null,
          strict_pinning_enabled: false,
          ip_history: {},
          session_allowed_providers: [],
          blocked_providers: [],
          sync_ai_tz_enabled: false,
          clean_room: { profiles: [], active_profile_id: null, tainted_ips: {} },
        },
        osTz: {
          synced: false,
          current_os_tz: "Europe/Moscow",
          original_os_tz: null,
          synced_target_tz: null,
          auto_restore_pending: false,
          already_matches_target: false,
          target_tz: "America/New_York",
        },
        coverage: {
          sysproxy_enabled: true,
          cli_protection_enabled: true,
          gateway_addr: "127.0.0.1:40111",
          pac_url: "http://127.0.0.1:40111/proxy.pac",
          generated_at_ms: 1_700_000_000_000,
          cli_mode: "ai_only",
          apps: [
            {
              id: "codex-desktop",
              name: "Codex Desktop",
              category: "desktop",
              installed: true,
              status: "off",
              requests_seen: 0,
              ai_requests: 0,
              pac_fetches: 0,
              last_seen_ms: null,
              manual_steps: [],
              detail: "MSIX",
            },
          ],
        },
      }),
    );
    expect(attention.every((r) => r.status === "attention")).toBe(true);
    expect(attention[2].actionKind).toBe("sync_os_tz");
    expect(attention[3].summary).toContain("Codex Desktop");

    const off = buildAccountsHealthMatrix(
      makeHealthInput({
        coverage: {
          sysproxy_enabled: false,
          cli_protection_enabled: false,
          gateway_addr: null,
          pac_url: null,
          generated_at_ms: 1_700_000_000_000,
          cli_mode: "ai_only",
          apps: [],
        },
      }),
    );
    expect(off.every((r) => r.status === "unconfigured")).toBe(true);
    expect(off.every((r) => r.actionKind === "open_connect")).toBe(true);

    // Отсутствие Чистой комнаты при включённой защите, покрытых приложениях и согласованном поясе — НЕ риск («Защищён»)
    const noCleanRoomHealthy = buildAccountsHealthMatrix(
      makeHealthInput({
        state: {
          pinned_ip: "185.212.102.40",
          strict_pinning_enabled: true,
          ip_history: {},
          session_allowed_providers: [],
          blocked_providers: [],
          sync_ai_tz_enabled: true,
          synced_ai_timezone: "America/New_York",
          clean_room: { profiles: [], active_profile_id: null, tainted_ips: {} },
        },
      }),
    );
    expect(noCleanRoomHealthy.every((r) => r.status === "protected")).toBe(true);
    expect(noCleanRoomHealthy.every((r) => !r.summary.includes("Комната: нет"))).toBe(true);

    // Tainted комната — реальный риск («Нужно внимание»)
    const taintedRoom = buildAccountsHealthMatrix(
      makeHealthInput({
        state: {
          pinned_ip: "185.212.102.40",
          strict_pinning_enabled: true,
          ip_history: {},
          session_allowed_providers: [],
          blocked_providers: [],
          sync_ai_tz_enabled: true,
          synced_ai_timezone: "America/New_York",
          clean_room: {
            profiles: [
              {
                id: "cr-bad",
                label: "Старая",
                provider: "anthropic",
                browser_engine: "chrome",
                bound_route_id: "r-nl",
                last_exit_ip: "185.212.102.40",
                last_exit_country: "NL",
                status: "tainted",
                created_at: 1_700_000_000,
                last_opened_at: null,
                warmup_started_at: null,
                launchpad_step: 4,
                completed_checklist: [],
              },
            ],
            active_profile_id: "cr-bad",
            tainted_ips: {},
          },
        },
      }),
    );
    expect(taintedRoom.find((r) => r.id === "claude")?.status).toBe("attention");
    expect(taintedRoom.find((r) => r.id === "claude")?.summary).toContain("Комната: после бана");
  });
});
