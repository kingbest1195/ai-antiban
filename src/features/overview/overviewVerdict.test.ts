import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { OverviewV4Screen } from "./OverviewV4Screen";
import { OverviewHeroV4 } from "./OverviewHeroV4";
import { resolveUnifiedVerdict } from "./overviewHeroModel";
// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";

describe("Wave 3A: единый pure-резолвер статуса/тона DS v4 и правка 420×660", () => {
  const mkCheck = (status: import("../../types").CheckStatus = "ok", code = "OK"): import("../../types").CheckResult => ({ status, code, message: status });
  const mkReport = (over: Partial<import("../../types").RiskReport> = {}): import("../../types").RiskReport => ({
    provider: "anthropic",
    overall_status: "green",
    trust_score: 100,
    telemetry: { ip: "185.1.1.1", country_code: "DE", resolved_at: 1 },
    geo_result: mkCheck(),
    pinning_result: mkCheck(),
    travel_result: mkCheck(),
    dnsbl_result: mkCheck(),
    dnsbl_clean_count: "",
    asn_result: mkCheck(),
    ipv6_result: mkCheck(),
    timezone_result: mkCheck(),
    checks: [mkCheck()],
    ...over,
  });

  const baseOverviewProps = {
    reports: {},
    activeReport: null,
    state: null,
    refreshing: false,
    auditError: null,
    startupPending: false,
    partial: null,
    currentIp: "178.120.1.1",
    trustScore: 0,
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

  it("кейс Олега: BY, trustScore=0, paused=true, 4 заблокированных провайдера → danger, НЕ «Можно работать», красный RouteDiagram и CTA «Сменить сервер»", () => {
    const byReport = mkReport({
      overall_status: "red",
      trust_score: 0,
      telemetry: { ip: "178.120.1.1", country_code: "BY", resolved_at: 1 },
      geo_result: mkCheck("critical", "SANCTIONED_COUNTRY"),
    });
    const html = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        activeReport: byReport,
        reports: { anthropic: byReport, openai: byReport, gemini: byReport, antigravity: byReport },
        trustScore: 0,
        guardPauseStatus: {
          paused: true,
          mode: "until_network_change",
          gate: "blocked",
          gate_reason: "Неподдерживаемая страна BY",
          manual_killswitch: false,
          pending_providers: [],
          blocked_providers: ["anthropic", "openai", "gemini", "antigravity"],
        },
      }),
    );
    expect(html).toContain('data-verdict-kind="sanctioned"');
    expect(html).toContain("Неподдерживаемая страна");
    expect(html).toContain("is-bad");
    expect(html).toContain("Сменить сервер");
    expect(html).toContain('data-route-tone="danger"');
    expect(html).not.toContain("Можно\nработать");
    expect(html).not.toContain("Можно работать");
    expect(html).not.toContain("za5-gfl");
  });

  it("санкционные страны RU, IR, HK, CN, KP, SY, CU, MO → danger/sanctioned", () => {
    for (const cc of ["RU", "BY", "IR", "KP", "SY", "CU", "HK", "CN", "MO"]) {
      const v = resolveUnifiedVerdict({
        sysproxyActive: true,
        killswitchFrozen: false,
        activeReport: mkReport({ overall_status: "green", trust_score: 100, telemetry: { ip: "1.2.3.4", country_code: cc, resolved_at: 1 } }),
        countryCode: cc,
        trustScore: 100,
      });
      expect(v.kind).toBe("sanctioned");
      expect(v.tone).toBe("danger");
      expect(v.mood).toBe("m-bad");
      expect(v.routeState).toBe("danger");
    }
  });

  it("overall_status='red' без санкционной страны → danger/blocked", () => {
    const v = resolveUnifiedVerdict({
      sysproxyActive: true,
      killswitchFrozen: false,
      activeReport: mkReport({ overall_status: "red", trust_score: 20, telemetry: { ip: "1.2.3.4", country_code: "DE", resolved_at: 1 } }),
      countryCode: "DE",
      trustScore: 20,
    });
    expect(v.kind).toBe("blocked");
    expect(v.tone).toBe("danger");
    expect(v.title).toContain("Опасный адрес");
  });

  it("guardPauseStatus.paused без санкций → warn/paused и янтарный RouteDiagram", () => {
    const v = resolveUnifiedVerdict({
      sysproxyActive: true,
      killswitchFrozen: false,
      activeReport: mkReport({ overall_status: "green", trust_score: 100, telemetry: { ip: "1.2.3.4", country_code: "DE", resolved_at: 1 } }),
      guardPauseStatus: {
        paused: true,
        mode: "until_network_change",
        gate: "blocked",
        gate_reason: "IP сменился",
        manual_killswitch: false,
        pending_providers: [],
        blocked_providers: ["anthropic"],
      },
      countryCode: "DE",
      trustScore: 100,
    });
    expect(v.kind).toBe("paused");
    expect(v.tone).toBe("warn");
    expect(v.routeState).toBe("warn");
  });

  it("partial / incomplete / auditError → warn/partial", () => {
    const baseInput = {
      sysproxyActive: true,
      killswitchFrozen: false,
      countryCode: "DE",
      trustScore: 100,
    };
    expect(resolveUnifiedVerdict({ ...baseInput, activeReport: mkReport({ incomplete: true }) }).tone).toBe("warn");
    expect(resolveUnifiedVerdict({ ...baseInput, activeReport: mkReport(), auditError: "timeout" }).tone).toBe("warn");
    expect(resolveUnifiedVerdict({ ...baseInput, activeReport: null }).tone).toBe("warn");
  });

  it("здоровый DE/GB (trustScore=100, green, !paused) → ok («Можно работать»)", () => {
    for (const cc of ["DE", "GB"]) {
      const report = mkReport({ overall_status: "green", trust_score: 100, telemetry: { ip: "185.1.1.1", country_code: cc, resolved_at: 1 } });
      const v = resolveUnifiedVerdict({
        sysproxyActive: true,
        killswitchFrozen: false,
        activeReport: report,
        countryCode: cc,
        trustScore: 100,
      });
      expect(v.kind).toBe("on");
      expect(v.tone).toBe("ok");
      expect(v.mood).toBe("m-on");
      expect(v.title).toContain("Можно");
    }
  });

  it("CSS: компактное правило расширено до @media (max-width: 480px) в shell и overview", () => {
    const shellCss = readFileSync(new URL("../../styles/za-v51-shell.css", import.meta.url), "utf8");
    const overviewCss = readFileSync(new URL("../../styles/za-v51-overview.css", import.meta.url), "utf8");
    expect(shellCss).toContain("@media (max-width: 480px)");
    expect(overviewCss).toContain("@media (max-width: 480px)");
    expect(overviewCss).toContain("@media (max-width: 380px)");
    expect(overviewCss).toContain(".za5-hero--overview");
    expect(overviewCss).toContain(".za5-nd.is-gt.is-wrn");
    expect(overviewCss).toContain("svg.za5-l.is-wrn");
  });

  it("L1B: закреплённый зелёный GB IP при остаточном cooldownActive → зелёный on («Можно работать»)", () => {
    const gbReport = mkReport({
      overall_status: "green",
      trust_score: 100,
      telemetry: { ip: "185.212.102.40", country_code: "GB", resolved_at: 1 },
    });
    const html = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        currentIp: "185.212.102.40",
        trustScore: 100,
        activeReport: gbReport,
        reports: { anthropic: gbReport },
        state: {
          pinned_ip: "185.212.102.40",
          ip_change_cooldown_until: Math.floor(Date.now() / 1000) + 3600,
        } as unknown as import("../../types").AppStateData,
      }),
    );
    expect(html).toContain('data-verdict-kind="on"');
    expect(html).toContain('data-hero-state="on"');
    expect(html).toContain("is-ok");
    expect(html).not.toContain("Осталось подождать:");
  });

  it("L1B: новый незакреплённый IP при cooldownActive → жёлтый cool с cooldownText; без cooldownText — без висящего двоеточия", () => {
    const otherReport = mkReport({
      overall_status: "green",
      trust_score: 95,
      telemetry: { ip: "91.199.1.2", country_code: "NL", resolved_at: 1 },
    });
    const futureUntil = Math.floor(Date.now() / 1000) + 3 * 3600 + 42 * 60 + 30;
    const screenHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        currentIp: "91.199.1.2",
        trustScore: 95,
        activeReport: otherReport,
        reports: { anthropic: otherReport },
        state: {
          pinned_ip: "185.212.102.40",
          ip_change_cooldown_until: futureUntil,
        } as unknown as import("../../types").AppStateData,
      }),
    );
    expect(screenHtml).toContain('data-verdict-kind="cool"');
    expect(screenHtml).toContain("is-wrn");
    expect(screenHtml).toContain("Осталось подождать:");
    expect(screenHtml).toMatch(/\d+\sч\s\d+\sмин|\d+\sмин/);

    const heroNoTextHtml = renderToStaticMarkup(
      createElement(OverviewHeroV4, {
        protectionOn: true,
        stopped: false,
        alert: false,
        heroStateOverride: "cool",
        cooldownActive: true,
        cooldownText: "",
        currentIp: "91.199.1.2",
        trustScore: 95,
        pinned: false,
        strictPin: false,
        hideIpMode: false,
        onToggleHideIp: vi.fn(),
        onCopyIp: vi.fn(),
        onTogglePin: vi.fn(),
        onToggleStrictPin: vi.fn(),
        onEnableProtection: vi.fn(),
        onDisableProtection: vi.fn(),
        onStopTraffic: vi.fn(),
        onResumeTraffic: vi.fn(),
      }),
    );
    expect(heroNoTextHtml).toContain('data-hero-state="cool"');
    expect(heroNoTextHtml).not.toContain("Осталось подождать:");
    expect(heroNoTextHtml).toContain("Подождите немного");
    expect(heroNoTextHtml).not.toContain('data-testid="overview-cooldown-dismiss-btn"');
  });

  it("F1B: при активном cool рендерит кнопку «Снять паузу» (overview-cooldown-dismiss-btn) и вызывает onCooldownDismiss по клику", async () => {
    const otherReport = mkReport({
      overall_status: "green",
      trust_score: 95,
      telemetry: { ip: "91.199.1.2", country_code: "NL", resolved_at: 1 },
    });
    const futureUntil = Math.floor(Date.now() / 1000) + 2 * 3600;
    const screenHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        currentIp: "91.199.1.2",
        trustScore: 95,
        activeReport: otherReport,
        reports: { anthropic: otherReport },
        state: {
          pinned_ip: "185.212.102.40",
          ip_change_cooldown_until: futureUntil,
        } as unknown as import("../../types").AppStateData,
      }),
    );
    expect(screenHtml).toContain('data-verdict-kind="cool"');
    expect(screenHtml).toContain('data-testid="overview-cooldown-dismiss-btn"');
    expect(screenHtml).toContain("Снять паузу");
    expect(screenHtml).toContain("is-multi");

    const onHtml = renderToStaticMarkup(
      createElement(OverviewHeroV4, {
        protectionOn: true,
        stopped: false,
        alert: false,
        heroStateOverride: "on",
        cooldownActive: false,
        onCooldownDismiss: vi.fn(),
        currentIp: "185.212.102.40",
        trustScore: 100,
        pinned: true,
        strictPin: false,
        hideIpMode: false,
        onToggleHideIp: vi.fn(),
        onCopyIp: vi.fn(),
        onTogglePin: vi.fn(),
        onToggleStrictPin: vi.fn(),
        onEnableProtection: vi.fn(),
        onDisableProtection: vi.fn(),
        onStopTraffic: vi.fn(),
        onResumeTraffic: vi.fn(),
      }),
    );
    expect(onHtml).not.toContain('data-testid="overview-cooldown-dismiss-btn"');

    const busyHtml = renderToStaticMarkup(
      createElement(OverviewHeroV4, {
        protectionOn: true,
        stopped: false,
        alert: false,
        heroStateOverride: "cool",
        cooldownActive: true,
        cooldownText: "2 ч 0 мин",
        cooldownDismissing: true,
        onCooldownDismiss: vi.fn(),
        currentIp: "91.199.1.2",
        trustScore: 95,
        pinned: false,
        strictPin: false,
        hideIpMode: false,
        onToggleHideIp: vi.fn(),
        onCopyIp: vi.fn(),
        onTogglePin: vi.fn(),
        onToggleStrictPin: vi.fn(),
        onEnableProtection: vi.fn(),
        onDisableProtection: vi.fn(),
        onStopTraffic: vi.fn(),
        onResumeTraffic: vi.fn(),
      }),
    );
    expect(busyHtml).toContain('data-testid="overview-cooldown-dismiss-btn"');
    expect(busyHtml).toContain("Снимаем…");
    expect(busyHtml).toContain("disabled");

    // Verify click handler wiring directly on the rendered OverviewHeroV4 tree
    vi.resetModules();
    vi.doMock("react", async () => {
      const actual = await vi.importActual<typeof import("react")>("react");
      return {
        ...actual,
        useState: (init: unknown) => [typeof init === "function" ? (init as () => unknown)() : init, vi.fn()],
        useRef: (init: unknown) => ({ current: init }),
        useEffect: vi.fn(),
        useCallback: (fn: unknown) => fn,
      };
    });
    const { OverviewHeroV4: MockedHero } = await import("./OverviewHeroV4");
    const onCooldownDismiss = vi.fn();
    const tree = MockedHero({
      protectionOn: true,
      stopped: false,
      alert: false,
      heroStateOverride: "cool",
      cooldownActive: true,
      cooldownText: "2 ч 0 мин",
      onCooldownDismiss,
      currentIp: "91.199.1.2",
      trustScore: 95,
      pinned: false,
      strictPin: false,
      hideIpMode: false,
      onToggleHideIp: vi.fn(),
      onCopyIp: vi.fn(),
      onTogglePin: vi.fn(),
      onToggleStrictPin: vi.fn(),
      onEnableProtection: vi.fn(),
      onDisableProtection: vi.fn(),
      onStopTraffic: vi.fn(),
      onResumeTraffic: vi.fn(),
    });
    const findByTestId = (node: unknown, id: string): { props?: Record<string, unknown> } | null => {
      if (!node || typeof node !== "object") return null;
      if (Array.isArray(node)) {
        for (const item of node) {
          const hit = findByTestId(item, id);
          if (hit) return hit;
        }
        return null;
      }
      const el = node as { props?: Record<string, unknown> };
      if (el.props?.["data-testid"] === id) return el;
      return findByTestId(el.props?.children, id);
    };
    const btn = findByTestId(tree, "overview-cooldown-dismiss-btn");
    expect(btn).not.toBeNull();
    (btn!.props!.onClick as () => void)();
    expect(onCooldownDismiss).toHaveBeenCalledTimes(1);
    vi.doUnmock("react");
    vi.resetModules();
  });
});
