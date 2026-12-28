import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { createOffConfirmController, OFF_CONFIRM_SECONDS } from "./useOffConfirm";
import { buildOverviewIpMenuItems, formatHeroPinBadge } from "./overviewIpMenu";
import { balanceOverviewColumns } from "./overviewColumnBalance";
import { ShellV4Layout, useShellV4Compact } from "../shell-v4";
import { OverviewV4Screen } from "./OverviewV4Screen";
import { OverviewHeroV4 } from "./OverviewHeroV4";
import { ERROR_CATALOG } from "../../shared/errors";
import { refreshExpiredRouteAndSync } from "../connect/routeDisableModel";
import * as routesApi from "../../utils/api/routes";
import { getProxyPerplexity, setProxyPerplexity } from "../../utils/api";
import type { RouteView } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { DEFAULT_MOCK_TUNNEL_STATUS } from "../../utils/api/tunnel";

function createFakeIntervalTimers() {
  let nextId = 1;
  const tasks = new Map<number, () => void>();
  return {
    timers: {
      setInterval: (fn: () => void, _ms: number) => {
        const id = nextId++;
        tasks.set(id, fn);
        return id as unknown as ReturnType<typeof setInterval>;
      },
      clearInterval: (id: ReturnType<typeof setInterval>) => {
        tasks.delete(id as unknown as number);
      },
    },
    tickSeconds(n: number) {
      for (let i = 0; i < n; i++) {
        for (const fn of Array.from(tasks.values())) {
          fn();
        }
      }
    },
    activeCount: () => tasks.size,
  };
}

describe("useOffConfirm (2-клик подтверждение выключения)", () => {
  it("1-й клик не выключает защиту, запускает отсчёт 4 → 1 с и вызывает onFirstClick", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();
    const onFirstClick = vi.fn();

    const res = ctrl.handleToggle({
      on: true,
      onEnable,
      onDisable,
      onFirstClick,
    });

    expect(res).toBe("armed");
    expect(ctrl.getState()).toEqual({ offConfirm: true, offLeft: OFF_CONFIRM_SECONDS });
    expect(onDisable).not.toHaveBeenCalled();
    expect(onFirstClick).toHaveBeenCalledTimes(1);
    expect(fake.activeCount()).toBe(1);

    fake.tickSeconds(1);
    expect(ctrl.getState()).toEqual({ offConfirm: true, offLeft: 3 });
    fake.tickSeconds(2);
    expect(ctrl.getState()).toEqual({ offConfirm: true, offLeft: 1 });
  });

  it("2-й клик за < 4 с выключает защиту и сбрасывает таймер", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();

    ctrl.handleToggle({ on: true, onEnable, onDisable });
    fake.tickSeconds(2);
    expect(ctrl.getState().offLeft).toBe(2);

    const res2 = ctrl.handleToggle({ on: true, onEnable, onDisable });
    expect(res2).toBe("disabled");
    expect(onDisable).toHaveBeenCalledTimes(1);
    expect(ctrl.getState()).toEqual({ offConfirm: false, offLeft: OFF_CONFIRM_SECONDS });
    expect(fake.activeCount()).toBe(0);
  });

  it("1-й клик + 4 с без повторного клика отменяет подтверждение", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();

    ctrl.handleToggle({ on: true, onEnable, onDisable });
    fake.tickSeconds(4);

    expect(onDisable).not.toHaveBeenCalled();
    expect(ctrl.getState()).toEqual({ offConfirm: false, offLeft: OFF_CONFIRM_SECONDS });
    expect(fake.activeCount()).toBe(0);
  });

  it("включение при выключенной защите срабатывает в 1 клик без подтверждения", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();

    const res = ctrl.handleToggle({ on: false, onEnable, onDisable });
    expect(res).toBe("enabled");
    expect(onEnable).toHaveBeenCalledTimes(1);
    expect(ctrl.getState().offConfirm).toBe(false);
  });

  it("игнорирует клик при locked === true", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();

    const res = ctrl.handleToggle({ on: true, locked: true, onEnable, onDisable });
    expect(res).toBe("ignored");
    expect(onEnable).not.toHaveBeenCalled();
    expect(onDisable).not.toHaveBeenCalled();
  });
});

describe("overviewIpMenu (меню адреса и бейдж пина)", () => {
  it("скрывает пункт строгого режима, если адрес не закреплён (pinned === false)", () => {
    const items = buildOverviewIpMenuItems({
      pinned: false,
      strictPin: false,
      onCopyIp: vi.fn(),
      onTogglePin: vi.fn(),
      onToggleStrictPin: vi.fn(),
    });

    expect(items.map((i) => i.id)).toEqual(["copy-ip", "toggle-pin"]);
    expect(items.find((i) => i.id === "toggle-strict")).toBeUndefined();
    expect(items[1]?.label).toBe("Закрепить адрес");
    expect(formatHeroPinBadge(false, false).label).toBe("Адрес не закреплён");
  });

  it("показывает пункт строгого режима при pinned === true", () => {
    const itemsOff = buildOverviewIpMenuItems({
      pinned: true,
      strictPin: false,
      onCopyIp: vi.fn(),
      onTogglePin: vi.fn(),
      onToggleStrictPin: vi.fn(),
    });
    expect(itemsOff.map((i) => i.id)).toEqual(["copy-ip", "toggle-pin", "toggle-strict"]);
    expect(itemsOff[1]?.label).toBe("Открепить адрес");
    expect(itemsOff[2]?.label).toBe("Включить строгий режим");
    expect(formatHeroPinBadge(true, false).label).toBe("Адрес закреплён");

    const itemsOn = buildOverviewIpMenuItems({
      pinned: true,
      strictPin: true,
      onCopyIp: vi.fn(),
      onTogglePin: vi.fn(),
      onToggleStrictPin: vi.fn(),
    });
    expect(itemsOn[2]?.label).toBe("Выключить строгий режим");
    expect(formatHeroPinBadge(true, true).label).toBe("Закреплён · строгий");
  });
});

describe("overviewColumnBalance (балансировка колонок Обзора)", () => {
  it("при малом количестве советов отправляет карточки в более короткую правую колонку и подстраивает feedRows (5..10)", () => {
    const res = balanceOverviewColumns({
      compact: false,
      attnCount: 0,
      showWeek: true,
      showStar: true,
    });
    expect(res.weekRight).toBe(true);
    expect(res.weekLeft).toBe(false);
    expect(res.starRight).toBe(true);
    expect(res.starLeft).toBe(false);
    expect(res.feedRows).toBeGreaterThanOrEqual(5);
    expect(res.feedRows).toBeLessThanOrEqual(10);
  });

  it("при большом количестве советов переносит «Твою неделю в ИИ» в более короткую левую колонку", () => {
    const res = balanceOverviewColumns({
      compact: false,
      attnCount: 3,
      showWeek: true,
      showStar: true,
    });
    expect(res.weekLeft).toBe(true);
    expect(res.weekRight).toBe(false);
    expect(res.feedRows).toBeGreaterThanOrEqual(5);
    expect(res.feedRows).toBeLessThanOrEqual(10);
  });

  it("в compact-режиме всегда фиксирует 6 строк ленты и правую/единую колонку", () => {
    const res = balanceOverviewColumns({
      compact: true,
      attnCount: 4,
      showWeek: true,
      showStar: true,
    });
    expect(res.feedRows).toBe(6);
    expect(res.weekRight).toBe(true);
    expect(res.starRight).toBe(true);
  });

  it("ShellV4Layout пробрасывает isCompact через useShellV4Compact()", () => {
    function CompactProbe() {
      const compact = useShellV4Compact();
      return createElement("div", { "data-probe-compact": String(compact) });
    }

    const compactHtml = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection: vi.fn(),
          status: {
            protectionOn: true,
            version: "4.0.1",
          },
          compact: true,
        },
        createElement(CompactProbe),
      ),
    );
    expect(compactHtml).toContain('data-compact="true"');
    expect(compactHtml).toContain('data-probe-compact="true"');

    const wideHtml = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection: vi.fn(),
          status: {
            protectionOn: true,
            version: "4.0.1",
          },
          compact: false,
        },
        createElement(CompactProbe),
      ),
    );
    expect(wideHtml).toContain('data-compact="false"');
    expect(wideHtml).toContain('data-probe-compact="false"');
  });
});

describe("B1-4: getProxyPerplexity / setProxyPerplexity", () => {
  it("по умолчанию выключен и сохраняет переключение в mock-слое", async () => {
    expect(await getProxyPerplexity()).toBe(false);
    expect(await setProxyPerplexity(true)).toBe(true);
    expect(await getProxyPerplexity()).toBe(true);
    expect(await setProxyPerplexity(false)).toBe(false);
    expect(await getProxyPerplexity()).toBe(false);
  });
});

describe("F1: OverviewV4Screen неперекрываемый баннер обновления", () => {
  const baseProps = {
    reports: {},
    activeReport: null,
    state: null,
    refreshing: false,
    auditError: "Не удалось проверить соединение",
    startupPending: false,
    partial: null,
    currentIp: "185.1.1.1",
    trustScore: 80,
    gatewayStats: null,
    sysproxyActive: true,
    cliProtected: true,
    killswitchFrozen: false,
    onToggleSysproxy: vi.fn(),
    onToggleCli: vi.fn(),
    onToggleKillswitch: vi.fn(),
    onCopyIp: vi.fn(),
    onPinIp: vi.fn(),
    onUnpinIp: vi.fn(),
    onToggleStrict: vi.fn(),
    onAllowProvider: vi.fn(),
    onUnblockProvider: vi.fn(),
    onRetry: vi.fn(),
    onOpenChecks: vi.fn(),
    onFixService: vi.fn(),
    onOpenTimezone: vi.fn(),
    onOpenUpdate: vi.fn(),
    onOpenCrashTest: vi.fn(),
    onOpenConnect: vi.fn(),
  };

  it("показывает инфо-баннер обновления при update_available=true даже при жёлтом замечании (auditError)", () => {
    const html = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        updateInfo: {
          current_version: "4.0.1",
          latest_version: "4.1.0",
          update_available: true,
          release_name: "Zastava v4.1.0",
          release_notes: "",
          release_url: "https://example.com",
        },
      }),
    );
    expect(html).toContain("Не удалось обновить проверку адреса");
    expect(html).toContain("Доступно обновление v4.1.0");
    expect(html).toContain("Zastava v4.1.0");
    expect(html).toContain("Обновить");
  });

  it("не показывает баннер обновления, когда update_available=false", () => {
    const html = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        auditError: null,
        updateInfo: {
          current_version: "4.1.0",
          latest_version: "4.1.0",
          update_available: false,
          release_name: "Zastava v4.1.0",
          release_notes: "",
          release_url: "https://example.com",
        },
      }),
    );
    expect(html).not.toContain("Доступно обновление");
  });
});

describe("F2: OverviewV4Screen баннер триала (24ч), совместный рендер с F1 и expired recovery", () => {
  const makeRoute = (over: Partial<RouteView> = {}): RouteView => ({
    id: "zst_gift_trial42",
    label: "Триал Прокси США",
    country: "US",
    exit_ip: "185.10.10.5",
    enabled: true,
    added_at: 1_760_000_000,
    entries: [{ proto: "https", host: "entry.example.net", port: 443, has_password: false }],
    status: "active",
    is_default: true,
    bound_providers: [],
    is_profile_route: false,
    tier: "trial",
    ...over,
  });

  const baseProps = {
    reports: {},
    activeReport: null,
    state: null,
    refreshing: false,
    auditError: null,
    startupPending: false,
    partial: null,
    currentIp: "185.1.1.1",
    trustScore: 80,
    gatewayStats: null,
    updateInfo: null,
    sysproxyActive: true,
    cliProtected: true,
    killswitchFrozen: false,
    onToggleSysproxy: vi.fn(),
    onToggleCli: vi.fn(),
    onToggleKillswitch: vi.fn(),
    onCopyIp: vi.fn(),
    onPinIp: vi.fn(),
    onUnpinIp: vi.fn(),
    onToggleStrict: vi.fn(),
    onAllowProvider: vi.fn(),
    onUnblockProvider: vi.fn(),
    onRetry: vi.fn(),
    onOpenChecks: vi.fn(),
    onFixService: vi.fn(),
    onOpenTimezone: vi.fn(),
    onOpenUpdate: vi.fn(),
    onOpenCrashTest: vi.fn(),
    onOpenConnect: vi.fn(),
  };

  it("показывает баннер expiringRoute для триала <24ч с текстом про прогрев и кнопкой «🔒 Оставить этот IP» рядом с баннером обновления F1", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const trialSoon = makeRoute({
      id: "zst_gift_trial42",
      tier: "trial",
      issued_at: nowSec - 102 * 3600,
      expires_at: nowSec + 18 * 3600,
    });
    const html = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        routesSnapshot: {
          routes: [trialSoon],
          provider_routes: {},
          default_route_id: trialSoon.id,
          effective: {},
          dangling: [],
        },
        updateInfo: {
          current_version: "4.0.1",
          latest_version: "4.1.0",
          update_available: true,
          release_name: "Zastava v4.1.0",
          release_notes: "",
          release_url: "https://example.com",
        },
      }),
    );
    expect(html).toContain("Пробный ключ заканчивается");
    expect(html).toContain("Если уже прогреваете аккаунт на этом IP — не меняйте адрес, чтобы не попасть на верификацию/бан");
    expect(html).toContain("🔒 Оставить этот IP");
    expect(html).toContain("Доступно обновление v4.1.0");
  });

  it("не показывает баннер expiringRoute для триала >=24ч, а для платного ключа сохраняет «Продлить»", () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const freshTrial = makeRoute({
      id: "zst_gift_fresh",
      tier: "trial",
      issued_at: nowSec - 24 * 3600,
      expires_at: nowSec + 30 * 3600,
    });
    const freshHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        routesSnapshot: {
          routes: [freshTrial],
          provider_routes: {},
          default_route_id: freshTrial.id,
          effective: {},
          dangling: [],
        },
      }),
    );
    expect(freshHtml).not.toContain("🔒 Оставить этот IP");

    const paidExpiring = makeRoute({
      id: "zst_isp_paid1",
      label: "Старт 3 ГБ",
      tier: "isp",
      issued_at: nowSec - 28 * 86_400,
      expires_at: nowSec + 2 * 86_400,
    });
    const paidHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        routesSnapshot: {
          routes: [paidExpiring],
          provider_routes: {},
          default_route_id: paidExpiring.id,
          effective: {},
          dangling: [],
        },
      }),
    );
    expect(paidHtml).toContain("Срок VPN Заставы заканчивается");
    expect(paidHtml).toContain("Продлить");
    expect(paidHtml).not.toContain("🔒 Оставить этот IP");
  });

  it("при routeUnavailableBanner.reason='expired' заменяет «Проверить ещё раз» на «🔒 Оставить этот IP (продлить)» и «Обновить статус»", async () => {
    const html = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        routeUnavailableBanner: {
          route_id: "zst_gift_trial42",
          provider: "anthropic",
          reason: "expired",
          message: "срок действия ключа истёк",
        },
      }),
    );
    expect(html).toContain(ERROR_CATALOG.ROUTE_EXPIRED.title);
    expect(html).toContain(ERROR_CATALOG.ROUTE_EXPIRED.description);
    expect(html).toContain("🔒 Оставить этот IP (продлить)");
    expect(html).toContain("Обновить статус");
    expect(html).not.toContain("Проверить ещё раз");

    const refreshedSpy = vi.spyOn(routesApi, "refreshRouteSubscription").mockResolvedValueOnce(
      makeRoute({ status: "active", tier: "isp", expires_at: Math.floor(Date.now() / 1000) + 30 * 86_400 }),
    );
    const onRefreshRoutes = vi.fn(async () => {});
    const onRefreshState = vi.fn(async () => {});
    const onAuditRefresh = vi.fn(async () => {});
    const onToast = vi.fn();
    const onRecovered = vi.fn();
    const ok = await refreshExpiredRouteAndSync({
      routeId: "zst_gift_trial42",
      provider: "anthropic",
      onRefreshRoutes,
      onRefreshState,
      onAuditRefresh,
      onToast,
      onRecovered,
    });
    expect(ok).toBe(true);
    expect(refreshedSpy).toHaveBeenCalledWith("zst_gift_trial42");
    expect(onRefreshRoutes).toHaveBeenCalledTimes(1);
    expect(onRefreshState).toHaveBeenCalledTimes(1);
    expect(onAuditRefresh).toHaveBeenCalledWith("anthropic");
    expect(onRecovered).toHaveBeenCalledTimes(1);
    refreshedSpy.mockRestore();
  });

  it("formatHeroPinBadge(false, false) включает понятный tooltip, почему важно закрепить адрес", () => {
    const badge = formatHeroPinBadge(false, false);
    expect(badge.label).toBe("Адрес не закреплён");
    expect(badge.tooltip).toContain(
      "Закрепите адрес, если IP постоянный — без этого Застава ставит ИИ на паузу при любой смене IP",
    );
  });

  it("при активной паузе защиты показывает «ИИ на паузе», gate_reason, кнопки и не дублирует футтер .za-overview-bug-footer (Single-Surface F0.6.3)", () => {
    const overviewOnlyHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        trustScore: 100,
        guardPauseStatus: {
          paused: true,
          mode: "until_network_change",
          gate: "blocked",
          gate_reason: "Сменился IP — ждём восстановления сети",
          manual_killswitch: false,
          pending_providers: [],
          blocked_providers: ["anthropic"],
        },
      }),
    );

    expect(overviewOnlyHtml).not.toContain("za-overview-bug-footer");
    expect(overviewOnlyHtml).not.toContain("Отправить отчёт без секретов");
    expect(overviewOnlyHtml).not.toContain("Нашли баг?");

    const html = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection: vi.fn(),
          status: { protectionOn: true, version: "4.2.0" },
        },
        createElement(OverviewV4Screen, {
          ...baseProps,
          trustScore: 100,
          guardPauseStatus: {
            paused: true,
            mode: "until_network_change",
            gate: "blocked",
            gate_reason: "Сменился IP — ждём восстановления сети",
            manual_killswitch: false,
            pending_providers: [],
            blocked_providers: ["anthropic"],
          },
        }),
      ),
    );

    expect(html).toContain("Доверие к адресу 100 из 100");
    expect(html).toContain("ИИ на паузе");
    expect(html).not.toContain("Высокий риск");
    expect(html).toContain("Сменился IP — ждём восстановления сети");
    expect(html).toContain("Разблокировать");
    expect(html).toContain("Закрепить этот адрес");
    expect(html).toContain("Реакция при смене сети");
    expect(html).toContain("Нашли баг?");
  });

  it("F0.2: при stopped === true (killswitchFrozen === true) сохраняет красный stop-экран без PAC-override и VPN-подсказок", () => {
    const htmlWithProtection = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        sysproxyActive: true,
        killswitchFrozen: true,
        coverageSnapshot: {
          sysproxy_enabled: true,
          cli_protection_enabled: true,
          gateway_addr: "127.0.0.1:40111",
          pac_url: "http://127.0.0.1:40111/proxy.pac",
          generated_at_ms: 1,
          cli_mode: "ai_only",
          apps: [],
          system_proxy_effective: false,
          vpn_connected: ["V2BOX Pro"],
          third_party_vpn_conflict: {
            vpn_name: "V2BOX Pro",
            vpn_names: ["V2BOX Pro"],
            summary: "V2BOX Pro перехватывает системный маршрут.",
            effective_pac_enabled: false,
            effective_url_matches: false,
            browser_pac_policy_active: false,
          },
        },
      }),
    );

    expect(htmlWithProtection).toContain('data-hero-state="stopped"');
    expect(htmlWithProtection).toContain("Трафик к ИИ остановлен вручную");
    expect(htmlWithProtection).toContain("Возобновить");
    expect(htmlWithProtection).not.toContain("Переключить Заставу в «Через ваш VPN»");
    expect(htmlWithProtection).not.toContain("Застава страхует ИИ-приложения поверх вашего VPN");
    expect(htmlWithProtection).not.toContain("hero-selective-split");

    const htmlWithSysproxyOff = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseProps,
        sysproxyActive: false,
        killswitchFrozen: true,
        coverageSnapshot: {
          sysproxy_enabled: false,
          cli_protection_enabled: false,
          gateway_addr: "127.0.0.1:40111",
          pac_url: "http://127.0.0.1:40111/proxy.pac",
          generated_at_ms: 1,
          cli_mode: "ai_only",
          apps: [],
          system_proxy_effective: false,
          vpn_connected: ["V2BOX Pro"],
        },
      }),
    );

    expect(htmlWithSysproxyOff).toContain('data-hero-state="stopped"');
    expect(htmlWithSysproxyOff).toContain("Трафик к ИИ остановлен вручную");
    expect(htmlWithSysproxyOff).toContain("Возобновить");
    expect(htmlWithSysproxyOff).not.toContain("Защита выключена · трафик идёт через ваш VPN");
    expect(htmlWithSysproxyOff).not.toContain("Включите Заставу, чтобы страховать ИИ-приложения поверх вашего VPN");
  });

  it("Wave 3B: F3 TunnelChannelPill в OverviewV4Screen рендерится ТОЛЬКО при tunnelStatus.state === 'running'", () => {
    const stoppedStatus: TunnelStatusDto = { ...DEFAULT_MOCK_TUNNEL_STATUS, state: "stopped", channel_status: "inactive" };
    const htmlStopped = renderToStaticMarkup(
      createElement(OverviewV4Screen, { ...baseProps, initialTunnelStatus: stoppedStatus }),
    );
    expect(htmlStopped).not.toContain('data-testid="overview-tunnel-channel-pill"');
    expect(htmlStopped).not.toContain("Основной сервер");

    const htmlDefault = renderToStaticMarkup(createElement(OverviewV4Screen, { ...baseProps }));
    expect(htmlDefault).not.toContain('data-testid="overview-tunnel-channel-pill"');

    for (const [channel_status, expectedLabel] of [
      ["primary", "Основной сервер"],
      ["backup_stable", "Запасной сервер"],
      ["manual", "Выбран вручную"],
    ] as const) {
      const runningHtml = renderToStaticMarkup(
        createElement(OverviewV4Screen, {
          ...baseProps,
          initialTunnelStatus: { ...DEFAULT_MOCK_TUNNEL_STATUS, state: "running", channel_status },
        }),
      );
      expect(runningHtml).toContain('data-testid="overview-tunnel-channel-pill"');
      expect(runningHtml).toContain(expectedLabel);
    }
  });

  it("OverviewHeroV4 и OverviewRouteDiagram сохраняют подписи «Защита», «Остановить ИИ» и не вешают data-explain на обёртку Menu ⋯", () => {
    const heroHtml = renderToStaticMarkup(createElement(OverviewHeroV4, {
      protectionOn: true, stopped: false, alert: false, currentIp: "185.1.1.1", trustScore: 95,
      pinned: true, strictPin: false, hideIpMode: false, onToggleHideIp: vi.fn(), onCopyIp: vi.fn(),
      onTogglePin: vi.fn(), onToggleStrictPin: vi.fn(), onEnableProtection: vi.fn(), onDisableProtection: vi.fn(),
      onStopTraffic: vi.fn(), onResumeTraffic: vi.fn(),
    }));
    expect(heroHtml).toContain('aria-label="Защита"');
    expect(heroHtml).toContain("<span>Остановить ИИ</span>");
    const screenHtml = renderToStaticMarkup(createElement(OverviewV4Screen, baseProps));
    expect(screenHtml).toContain('aria-label="Действия с адресом"');
    expect(screenHtml).not.toContain('<span data-explain="unpin"><div class="zs-menu');
  });

  it("v5.1: OverviewHeroV4 рендерит все 8 состояний including force («Снова проверять» + «Остановить ИИ»)", () => {
    const base = { currentIp: "185.1.1.1", trustScore: 95, pinned: true, strictPin: false, hideIpMode: false, onToggleHideIp: vi.fn(), onCopyIp: vi.fn(), onTogglePin: vi.fn(), onToggleStrictPin: vi.fn(), onEnableProtection: vi.fn(), onDisableProtection: vi.fn(), onStopTraffic: vi.fn(), onResumeTraffic: vi.fn() };
    for (const [heroStateOverride, text, tone] of [["on", "Можно", "is-ok"], ["wait", "Включаем", "za5-hero"], ["ask", "Точно", "is-wrn"], ["drop", "Связь упала", "is-bad"], ["cool", "Пока не входите", "is-wrn"], ["force", "без защиты", "is-wrn"], ["off", "выключена", "za5-hero"], ["stopped", "на паузе", "za5-hero"]] as const) {
      const html = renderToStaticMarkup(createElement(OverviewHeroV4, { ...base, protectionOn: heroStateOverride !== "off", stopped: heroStateOverride === "stopped", alert: heroStateOverride === "drop", heroStateOverride, cooldownText: heroStateOverride === "cool" ? "03:41:12" : undefined }));
      expect(html).toContain(`data-hero-state="${heroStateOverride}"`);
      expect(html).toContain(text);
      expect(html).toContain(tone);
      if (heroStateOverride === "force") { expect(html).toContain("Снова проверять"); expect(html).toContain("Остановить ИИ"); }
      if (heroStateOverride === "cool") expect(html).toContain("03:41:12");
    }
  });

  it("#6: OverviewFeedV4 не растягивается через za-fill и облегает свой контент", () => {
    const html = renderToStaticMarkup(createElement(OverviewV4Screen, baseProps));
    expect(html).toContain('aria-label="Лента запросов"');
    expect(html).not.toMatch(/class="[^"]*za-fill[^"]*"[^>]*aria-label="Лента запросов"/);
  });
});
