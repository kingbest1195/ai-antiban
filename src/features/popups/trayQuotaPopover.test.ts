import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { QuotaCockpitSnapshot } from "../../utils/api/quotaCockpit";
import { DEFAULT_MOCK_TUNNEL_STATUS } from "../../utils/api/tunnel";
import {
  DEFAULT_TRAY_STATE,
  buildTrayQuotaItems,
  formatTrayQuotaForMode,
  formatTrayQuotaSummary,
  resolveTrayConnectionMeta,
  resolveTrayStatusMeta,
} from "./trayPopoverModel";
import { measureTrayPopoverNaturalHeight } from "./trayPopoverSize";
import { TrayConnectionCard } from "./TrayConnectionCard";
import { TrayPopoverWindow } from "./TrayPopoverWindow";

describe("F2 TrayPopover: компактная строка квот", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });
  it("formatTrayQuotaSummary ограничивает до 3 провайдеров и адаптивно сжимает разделители", () => {
    expect(formatTrayQuotaSummary(null)).toBeNull();
    expect(formatTrayQuotaSummary("   ")).toBeNull();

    expect(formatTrayQuotaSummary("Codex 84% · Claude 5ч · AG OK · DS $12")).toBe(
      "Codex 84% · Claude 5ч · AG OK",
    );

    const tightened = formatTrayQuotaSummary("Codex 84% · Claude 12.4k · AG 429", 30);
    expect(tightened).toBe("Codex 84%·Claude 12.4k·AG 429");

    const truncated = formatTrayQuotaSummary("Codex 84% (5ч) · Claude 12.4k · AG 429 (15м)", 32);
    expect(truncated?.length).toBeLessThanOrEqual(32);
    expect(truncated?.endsWith("…")).toBe(true);
  });

  it("TrayPopoverWindow рендерит визуальный мини-виджет квот с прогресс-барами остатка и подсказку при пустых данных", () => {
    const now = Math.floor(Date.now() / 1000);
    const snap: QuotaCockpitSnapshot = {
      collectedAt: now,
      proAllowed: false,
      includeNetwork: false,
      codex: {
        installedOrSeen: true,
        sessionFile: null,
        updatedAt: now,
        planType: "plus",
        primaryUsedPercent: 26,
        primaryRemainingPct: 74,
        primaryResetsAt: now + 2 * 3600 + 15 * 60,
        primaryResetInSecs: 2 * 3600 + 15 * 60,
        primaryWindowMinutes: 300,
        secondaryUsedPercent: null,
        secondaryRemainingPct: null,
        secondaryResetsAt: null,
        secondaryResetInSecs: null,
        secondaryWindowMinutes: null,
        windowExpired: false,
        creditsBalance: null,
        creditsHasCredits: false,
        creditsUnlimited: false,
      },
      claude: {
        installedOrSeen: true,
        activeModel: "claude-sonnet-4-6",
        window5hActive: true,
        window5hStart: now - 600,
        window5hResetsAt: now + 3600,
        window5hResetInSecs: 3600,
        tokens5h: { inputTokens: 100, outputTokens: 50, cacheCreationInputTokens: 0, cacheReadInputTokens: 0 },
        tokens7d: { inputTokens: 500, outputTokens: 200, cacheCreationInputTokens: 0, cacheReadInputTokens: 0 },
        orca5hUsedPct: 70,
        orca5hResetsAt: now + 3600,
        usd5h: 0.5,
        usd7d: 2.0,
        sessionsCount: 1,
        filesScanned: 1,
        filesCached: 1,
        filesParsed: 0,
      },
      antigravity: {
        installedOrSeen: true,
        oauthTokenPresent: true,
        oauthTokenMtime: now,
        cliLogPath: null,
        activeModel: "gemini-2.5-pro",
        authMethod: "oauth",
        rateLimited: false,
        failedPrecondition: false,
        last429At: null,
        lastFailedPreconditionAt: null,
        recoveryResetsAt: null,
        recoveryRemainingSecs: null,
        sourceLabel: "Orca",
        healthProbes: [],
        orcaGemini5h: { usedPct: 90, resetsAt: now + 45 * 60 },
      },
      deepseek: {
        provider: "deepseek",
        proRequired: true,
        configured: false,
        keyHint: null,
        balanceUsd: null,
        currency: null,
        limitRemainingUsd: null,
        usageDailyUsd: null,
        usageWeeklyUsd: null,
        fetchedAt: null,
        stale: false,
        offline: true,
        status: "pro_required",
        error: null,
      },
      openrouter: {
        provider: "openrouter",
        proRequired: true,
        configured: false,
        keyHint: null,
        balanceUsd: null,
        currency: null,
        limitRemainingUsd: null,
        usageDailyUsd: null,
        usageWeeklyUsd: null,
        fetchedAt: null,
        stale: false,
        offline: true,
        status: "pro_required",
        error: null,
      },
      traySummary: null,
    };

    const items = buildTrayQuotaItems(snap, null, now);
    expect(items).toEqual([
      { id: "claude", name: "Claude", remainingPct: 30, valueText: "30% · 1ч", tone: "warn" },
      { id: "codex", name: "Codex", remainingPct: 74, valueText: "74% · 2ч 15м", tone: "ok" },
      { id: "gemini", name: "Gemini", remainingPct: 10, valueText: "10% · 45м", tone: "bad" },
    ]);

    const withQuota = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: DEFAULT_TRAY_STATE,
        quotaSnapshot: snap,
      }),
    );
    expect(withQuota).toContain('data-testid="tray-quota-widget"');
    expect(withQuota).toContain("Квоты ИИ");
    expect(withQuota).toContain("zp-quota-mini__fill--ok");
    expect(withQuota).toContain("zp-quota-mini__fill--warn");
    expect(withQuota).toContain("zp-quota-mini__fill--bad");
    expect(withQuota).toContain("74%");
    expect(withQuota).toContain("role=\"progressbar\"");

    const withoutQuota = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...DEFAULT_TRAY_STATE,
          quota_summary: null,
        },
      }),
    );
    expect(withoutQuota).not.toContain('data-testid="tray-quota-widget"');
    expect(withoutQuota).toContain('data-testid="tray-quota-empty"');
    expect(withoutQuota).toContain("Появятся после первого запроса в ИИ");
  });

  it("TrayPopoverWindow и resolveTrayStatusMeta раздельно показывают ИИ: США и Остальное: напрямую при TZ Europe/Minsk и Europe/Moscow", () => {
    for (const tz of ["Europe/Minsk", "Europe/Moscow"]) {
      const state = {
        ...DEFAULT_TRAY_STATE,
        is_selective_ai_route: true,
        default_route_is_direct: false,
        ai_exit_country: "US",
        ai_exit_label: null,
        synced_target_tz: tz,
      };
      const meta = resolveTrayStatusMeta("ok", state);
      expect(meta.sub).toBe("ИИ: США · Остальное: напрямую");

      const html = renderToStaticMarkup(createElement(TrayPopoverWindow, { initialState: state }));
      expect(html).toContain("ИИ: США · Остальное: напрямую");
      expect(html).not.toContain(`Выход: ${tz}`);
    }
  });

  it("R2A: resolveTrayStatusMeta честно показывает «Через ваш VPN», гибрид и выключенную защиту при vpn_connected", () => {
    const userVpn = resolveTrayStatusMeta("ok", {
      ...DEFAULT_TRAY_STATE,
      vpn_connected: true,
      default_route_is_direct: true,
      key_routed_providers: [],
      is_selective_ai_route: false,
    });
    expect(userVpn.sub).toBe("Весь трафик: через ваш VPN");

    const hybridWithVpn = resolveTrayStatusMeta("ok", {
      ...DEFAULT_TRAY_STATE,
      vpn_connected: true,
      default_route_is_direct: true,
      key_routed_providers: ["Antigravity", "Gemini"],
      ai_exit_label: "США",
      is_selective_ai_route: true,
    });
    expect(hybridWithVpn.sub).toBe("Antigravity, Gemini: США · Остальное: через ваш VPN");

    const fullKeyWithVpn = resolveTrayStatusMeta("ok", {
      ...DEFAULT_TRAY_STATE,
      vpn_connected: true,
      default_route_is_direct: false,
      key_routed_providers: [],
      ai_exit_label: "Нидерланды",
      is_selective_ai_route: true,
    });
    expect(fullKeyWithVpn.sub).toBe("ИИ: Нидерланды · Остальное: через ваш VPN");

    const offWithVpn = resolveTrayStatusMeta("off", {
      ...DEFAULT_TRAY_STATE,
      protection_active: false,
      vpn_connected: true,
    });
    expect(offWithVpn.sub).toBe("Трафик идёт через ваш VPN");
  });

  it("строит визуальные строки квот из строки quota_summary и сохраняет конвертацию formatTrayQuotaForMode", () => {
    expect(
      formatTrayQuotaForMode("Codex: ост. 62% · Claude: ост. 100% · AG: ост. 68%"),
    ).toBe("Codex 38% · Claude 0% · AG 32%");
    expect(
      formatTrayQuotaForMode("Codex 38% · Claude 0% · AG 32%", "remaining"),
    ).toBe("Codex: ост. 62% · Claude: ост. 100% · AG: ост. 68%");

    const htmlFromSummary = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...DEFAULT_TRAY_STATE,
          quota_summary: "Codex: ост. 62% · Claude: ост. 100% · AG: ост. 68%",
        },
      }),
    );
    expect(htmlFromSummary).toContain('data-testid="tray-quota-widget"');
    expect(htmlFromSummary).toContain("Codex");
    expect(htmlFromSummary).toContain("62%");
    expect(htmlFromSummary).toContain("Gemini");
    expect(htmlFromSummary).toContain("68%");
  });

  it("Wave 3B: F3 TunnelChannelPill и мини-карточка «Подключение» в TrayPopoverWindow", () => {
    const htmlStopped = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: DEFAULT_TRAY_STATE,
        tunnelStatus: { ...DEFAULT_MOCK_TUNNEL_STATUS, state: "stopped", channel_status: "inactive" },
      }),
    );
    expect(htmlStopped).not.toContain('data-testid="tray-tunnel-channel"');
    expect(htmlStopped).not.toContain('data-testid="tray-tunnel-channel-pill"');
    expect(htmlStopped).toContain('data-testid="tray-connection-card"');
    expect(htmlStopped).toContain("Поверх вашего VPN");
    expect(htmlStopped).toContain("Настроить");

    const htmlSelective = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: { ...DEFAULT_TRAY_STATE, is_selective_ai_route: true },
      }),
    );
    expect(htmlSelective).toContain("VPN Заставы");
    expect(htmlSelective).toContain("Настроить");

    const htmlLoadedStopped = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: DEFAULT_TRAY_STATE,
        tunnelStatus: {
          ...DEFAULT_MOCK_TUNNEL_STATUS,
          state: "stopped",
          profile_id: "p1",
          profile_name: "Нидерланды VIP",
          active_node: "Нидерланды #1",
        },
      }),
    );
    expect(htmlLoadedStopped).toContain("Нидерланды #1");
    expect(htmlLoadedStopped).toContain("Отключено");
    expect(htmlLoadedStopped).toContain("Подключить");
    expect(htmlLoadedStopped).toContain("Только ИИ");
    expect(htmlLoadedStopped).toContain("Весь интернет");

    for (const [channel_status, expectedLabel] of [
      ["primary", "Основной сервер"],
      ["backup_stable", "Запасной сервер"],
      ["manual", "Выбран вручную"],
    ] as const) {
      const htmlRunning = renderToStaticMarkup(
        createElement(TrayPopoverWindow, {
          initialState: DEFAULT_TRAY_STATE,
          tunnelStatus: {
            ...DEFAULT_MOCK_TUNNEL_STATUS,
            state: "running",
            profile_id: "p1",
            profile_name: "Профиль",
            channel_status,
          },
        }),
      );
      expect(htmlRunning).toContain('data-testid="tray-tunnel-channel"');
      expect(htmlRunning).toContain('data-testid="tray-tunnel-channel-pill"');
      expect(htmlRunning).toContain(expectedLabel);
      expect(htmlRunning).toContain("Отключить");
    }
  });

  it("шапка имеет живую пульсирующую точку при активной защите, а measureTrayPopoverNaturalHeight учитывает скрытый скролл .zp-rows", () => {
    const activeHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, { initialState: DEFAULT_TRAY_STATE }),
    );
    expect(activeHtml).toContain('data-testid="tray-head-dot"');
    expect(activeHtml).toContain("za-dot za-dot--ok za-dot--live");

    const offMeta = resolveTrayConnectionMeta(null, { ...DEFAULT_TRAY_STATE, protection_active: false });
    expect(offMeta.dotTone).toBe("muted");
    expect(offMeta.pulse).toBe(false);

    const fakeEl = {
      getBoundingClientRect: () => ({ height: 428 }),
      querySelector: () => ({ scrollHeight: 320, clientHeight: 200 }),
    } as unknown as HTMLElement;
    expect(measureTrayPopoverNaturalHeight(fakeEl)).toBe(548);
  });

  it("macOS UI-гейт в трее: дизейблит «Весь интернет» при tun_available=false и авто-разблокирует при tun_available=true", () => {
    const gatedStatus = {
      ...DEFAULT_MOCK_TUNNEL_STATUS,
      state: "stopped" as const,
      profile_id: "p1",
      profile_name: "Профиль",
      tun_available: false,
      tunnel_mode: "smart_ai_tunnel" as const,
    };

    const gatedHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: DEFAULT_TRAY_STATE,
        tunnelStatus: gatedStatus,
        osPlatform: "macos",
      }),
    );
    expect(gatedHtml).toContain('data-testid="tray-tunnel-mode-full_vpn_except_ru"');
    expect(gatedHtml).toContain('aria-disabled="true"');
    expect(gatedHtml).toContain('title="Откроется автоматически после подписи Apple для macOS"');
    expect(gatedHtml).toContain("zp-conn__opt--gated");

    const onSetTunnelMode = vi.fn();
    const meta = resolveTrayConnectionMeta(gatedStatus, DEFAULT_TRAY_STATE);
    const gatedTree = TrayConnectionCard({
      meta,
      tunnelStatus: gatedStatus,
      osPlatform: "macos",
      busy: false,
      onToggleTunnel: vi.fn(),
      onSetTunnelMode,
      onOpenConnect: vi.fn(),
    });
    const findButtons = (node: unknown, out: Array<Record<string, unknown>> = []): Array<Record<string, unknown>> => {
      if (!node || typeof node !== "object") return out;
      if (Array.isArray(node)) {
        for (const item of node) findButtons(item, out);
        return out;
      }
      const el = node as { type?: unknown; props?: Record<string, unknown> };
      if (el.type === "button" && el.props) out.push(el.props);
      if (el.props?.children) findButtons(el.props.children, out);
      return out;
    };
    const gatedFullBtn = findButtons(gatedTree).find(
      (p) => p["data-testid"] === "tray-tunnel-mode-full_vpn_except_ru",
    );
    expect(gatedFullBtn?.disabled).toBe(true);
    expect(gatedFullBtn?.["aria-disabled"]).toBe("true");
    (gatedFullBtn?.onClick as () => void)();
    expect(onSetTunnelMode).not.toHaveBeenCalled();

    const unlockedStatus = { ...gatedStatus, tun_available: true };
    const unlockedHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: DEFAULT_TRAY_STATE,
        tunnelStatus: unlockedStatus,
        osPlatform: "macos",
      }),
    );
    expect(unlockedHtml).not.toContain("zp-conn__opt--gated");
    expect(unlockedHtml).not.toContain('aria-disabled="true"');

    const unlockedTree = TrayConnectionCard({
      meta: resolveTrayConnectionMeta(unlockedStatus, DEFAULT_TRAY_STATE),
      tunnelStatus: unlockedStatus,
      osPlatform: "macos",
      busy: false,
      onToggleTunnel: vi.fn(),
      onSetTunnelMode,
      onOpenConnect: vi.fn(),
    });
    const unlockedFullBtn = findButtons(unlockedTree).find(
      (p) => p["data-testid"] === "tray-tunnel-mode-full_vpn_except_ru",
    );
    expect(unlockedFullBtn?.disabled).toBe(false);
    (unlockedFullBtn?.onClick as () => void)();
    expect(onSetTunnelMode).toHaveBeenCalledWith("full_vpn_except_ru");
  });
});
