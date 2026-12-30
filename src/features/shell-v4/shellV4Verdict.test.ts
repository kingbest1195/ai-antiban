// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { buildShellV4Status } from "../../app/shellV4Status";
import type { CheckResult, RiskReport } from "../../types";
import { ShellV4Layout, Sidebar, Topbar } from "./index";
import { resolveSidebarMascot } from "./sidebarModel";
import type { ShellV4Status } from "./index";

const BASE_STATUS: ShellV4Status = {
  protectionOn: true,
  checksPassed: 12,
  checksTotal: 13,
  attentionCount: 1,
  claudeSilenceOn: false,
  antigravityConfigured: false,
  bunkerLastTime: "11:07",
  locationLabel: "Нидерланды",
  compactLocationLabel: "NL",
  latencyMs: 18,
  version: "4.1.0",
};

describe("shell-v4 verdict / power / capsule", () => {
  it("rc.4: красный бейдж маскота НИКОГДА не показывает 12/12 при hygieneCriticalCount > 0 (риски с плюрализацией) и Topbar не обрезает заголовок на 960px", () => {
    const cases: Array<[number, string]> = [
      [1, "1 риск"],
      [2, "2 риска"],
      [4, "4 риска"],
      [5, "5 рисков"],
      [11, "11 рисков"],
      [21, "21 риск"],
    ];
    for (const [count, expected] of cases) {
      const st: ShellV4Status = { ...BASE_STATUS, checksPassed: 12, checksTotal: 12, hygieneCriticalCount: count, hygieneIssueCount: count };
      const mascot = resolveSidebarMascot(st, null, false);
      expect(mascot.badgeTone).toBe("danger");
      expect(mascot.badgeText).toBe(expected);
      expect(mascot.badgeText).not.toBe("12/12");
      const html = renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: st }));
      expect(html).not.toContain("za-mascot__badge");
      expect(html).not.toContain(">12/12<");
    }
    const netFail = resolveSidebarMascot({ ...BASE_STATUS, checksPassed: 11, checksTotal: 12, hygieneCriticalCount: 1 }, null, false);
    expect(netFail.badgeTone).toBe("danger");
    expect(netFail.badgeText).toBe("11/12");

    const layoutCss = readFileSync(new URL("../../styles/za-layout.css", import.meta.url), "utf8");
    expect(layoutCss).toMatch(/\.za-win \.za-top__title\s*\{[^}]*flex:\s*0 0 auto;/s);
    expect(layoutCss).toContain("@media (max-width: 1020px)");
    expect(layoutCss).toContain("@media (max-width: 419px)");
  });

  it("Wave 3A: кейс Олега (BY, trustScore=0, paused=true) — Sidebar, Topbar и ShellV4Layout показывают danger, НЕ «ИИ под защитой» и НЕ zs-badge--ok", () => {
    const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
    const byReport: RiskReport = {
      provider: "anthropic",
      overall_status: "red",
      trust_score: 0,
      telemetry: { ip: "178.120.1.1", country_code: "BY", resolved_at: 1 },
      geo_result: { status: "critical", code: "SANCTIONED_COUNTRY", message: "BY" },
      pinning_result: ok(),
      travel_result: ok(),
      dnsbl_result: ok(),
      dnsbl_clean_count: "",
      asn_result: ok(),
      ipv6_result: ok(),
      timezone_result: ok(),
      checks: [ok()],
    };
    const status = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: byReport,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "5.1.2",
      currentCountry: "BY",
      scanLatencyMs: 40,
      trustScore: 0,
      guardPauseStatus: {
        paused: true,
        mode: "until_network_change",
        gate: "blocked",
        gate_reason: "BY",
        manual_killswitch: false,
        pending_providers: [],
        blocked_providers: ["anthropic", "openai", "gemini", "antigravity"],
      },
    });
    expect(status.floodTone).toBe("danger");
    expect(status.mascotMood).toBe("m-bad");

    // На Overview Sidebar НЕ прячет danger под quiet!
    const sideHtml = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        status,
      }),
    );
    expect(sideHtml).toContain("za5-cap za5-ton is-bad");
    expect(sideHtml).toContain("Регион запрещён");
    expect(sideHtml).not.toContain("ИИ под защитой");

    const topHtml = renderToStaticMarkup(
      createElement(Topbar, { section: "connect", status }),
    );
    expect(topHtml).toContain("zs-badge--danger");
    expect(topHtml).not.toContain("zs-badge--ok");
    expect(topHtml).toContain("BY · Опасно");

    const shellHtml = renderToStaticMarkup(
      createElement(ShellV4Layout, {
        section: "overview",
        onSelectSection: vi.fn(),
        status,
      }),
    );
    expect(shellHtml).toContain("za5-bar za5-ton is-bad");
  });

  it("Wave 3A: RU/IR/HK/CN, red, paused, partial/auditError НЕ дают zs-badge--ok и «ИИ под защитой», а здоровый DE даёт ok", () => {
    const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
    const mkReport = (cc: string, overall_status: "green" | "yellow" | "red", trust_score: number, incomplete = false): RiskReport => ({
      provider: "anthropic",
      overall_status,
      trust_score,
      incomplete,
      telemetry: { ip: "185.1.1.1", country_code: cc, resolved_at: 1 },
      geo_result: ok(),
      pinning_result: ok(),
      travel_result: ok(),
      dnsbl_result: ok(),
      dnsbl_clean_count: "",
      asn_result: ok(),
      ipv6_result: ok(),
      timezone_result: ok(),
      checks: [ok()],
    });
    const base = {
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "5.1.2",
      scanLatencyMs: 30,
    };

    for (const cc of ["RU", "IR", "HK", "CN"]) {
      const s = buildShellV4Status({ ...base, activeReport: mkReport(cc, "green", 100), currentCountry: cc, trustScore: 100 });
      expect(s.floodTone).toBe("danger");
      expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: s }))).not.toContain("zs-badge--ok");
      expect(renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: s }))).not.toContain("ИИ под защитой");
    }

    const redS = buildShellV4Status({ ...base, activeReport: mkReport("DE", "red", 10), currentCountry: "DE", trustScore: 10 });
    expect(redS.floodTone).toBe("danger");

    const pausedS = buildShellV4Status({
      ...base,
      activeReport: mkReport("DE", "green", 100),
      currentCountry: "DE",
      trustScore: 100,
      guardPauseStatus: {
        paused: true,
        mode: "until_network_change",
        gate: "blocked",
        gate_reason: "Смена IP",
        manual_killswitch: false,
        pending_providers: [],
        blocked_providers: ["anthropic"],
      },
    });
    expect(pausedS.floodTone).toBe("warn");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: pausedS }))).toContain("zs-badge--warn");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: pausedS }))).toContain("za5-cap za5-ton is-wrn");

    const partialS = buildShellV4Status({ ...base, activeReport: mkReport("DE", "green", 100, true), currentCountry: "DE", trustScore: 100 });
    expect(partialS.floodTone).toBe("warn");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: partialS }))).toContain("zs-badge--warn");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: partialS }))).toContain("<b>Есть замечания</b>");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: { ...partialS, attentionCount: 0 } }))).toContain("<b>Частично</b>");

    const pausedAndCooldownS = buildShellV4Status({
      ...base,
      activeReport: mkReport("DE", "green", 100),
      currentCountry: "DE",
      trustScore: 100,
      state: { ip_change_cooldown_until: Math.floor(Date.now() / 1000) + 600 } as unknown as import("../../types").AppStateData,
      guardPauseStatus: {
        paused: true,
        mode: "until_network_change",
        gate: "blocked",
        gate_reason: "Смена IP",
        manual_killswitch: false,
        pending_providers: [],
        blocked_providers: ["anthropic"],
      },
    });
    expect(pausedAndCooldownS.cooldownActive).toBe(true);
    expect(pausedAndCooldownS.guardPaused).toBe(true);
    const pausedCooldownSide = renderToStaticMarkup(createElement(Sidebar, { section: "overview", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: pausedAndCooldownS }));
    expect(pausedCooldownSide).toContain("ИИ на паузе");
    expect(pausedCooldownSide).not.toContain("Подождите");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: pausedAndCooldownS }))).toContain("ИИ на паузе");

    const errS = buildShellV4Status({ ...base, activeReport: mkReport("DE", "green", 100), currentCountry: "DE", trustScore: 100, auditError: "boom" });
    expect(errS.floodTone).toBe("warn");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: errS }))).not.toContain("zs-badge--ok");

    const healthyDe = buildShellV4Status({ ...base, activeReport: mkReport("DE", "green", 100), currentCountry: "DE", trustScore: 100 });
    expect(healthyDe.floodTone).toBe("ok");
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: healthyDe }))).toContain("zs-badge--ok");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "checks", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: healthyDe }))).toContain("ИИ под защитой");

    const pinnedGreenGb = buildShellV4Status({
      ...base,
      activeReport: {
        ...mkReport("GB", "green", 100),
        telemetry: { ip: "185.212.102.40", country_code: "GB", resolved_at: 1 },
      },
      currentIp: "185.212.102.40",
      currentCountry: "GB",
      trustScore: 100,
      state: {
        pinned_ip: "185.212.102.40",
        ip_change_cooldown_until: Math.floor(Date.now() / 1000) + 3600,
      } as unknown as import("../../types").AppStateData,
    });
    expect(pinnedGreenGb.heroState).toBe("on");
    expect(pinnedGreenGb.floodTone).toBe("ok");
    expect(pinnedGreenGb.cooldownActive).toBe(false);
    expect(renderToStaticMarkup(createElement(Topbar, { section: "checks", status: pinnedGreenGb }))).toContain("zs-badge--ok");
    expect(renderToStaticMarkup(createElement(Sidebar, { section: "checks", onSelectSection: vi.fn(), onOpenPalette: vi.fn(), status: pinnedGreenGb }))).toContain("ИИ под защитой");
  });

  it("кнопка питания .za5-cap-key вызывает onTogglePower (не no-op) и подключена в AppShell", async () => {
    const appShellSrc = readFileSync(new URL("../../app/AppShell.tsx", import.meta.url), "utf8");
    expect(appShellSrc).toContain("onTogglePower={() => void toggles.handleToggleSysproxy()}");

    const htmlOn = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        onTogglePower: vi.fn(),
        status: { ...BASE_STATUS, protectionOn: true },
      }),
    );
    expect(htmlOn).toContain('aria-label="Выключить защиту"');

    const htmlOff = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        onTogglePower: vi.fn(),
        status: { ...BASE_STATUS, protectionOn: false },
      }),
    );
    expect(htmlOff).toContain('aria-label="Включить защиту"');

    // Реальный клик по .za5-cap-key вызывает onTogglePower, а не onSelectSection
    const onTogglePower = vi.fn();
    const onSelectSection = vi.fn();
    vi.resetModules();
    vi.doMock("react", async () => {
      const actual = await vi.importActual<typeof import("react")>("react");
      return {
        ...actual,
        useState: (init: unknown) => [typeof init === "function" ? (init as () => unknown)() : init, vi.fn()],
        useRef: (init: unknown) => ({ current: init }),
        useEffect: () => {},
        useLayoutEffect: () => {},
        useCallback: (fn: unknown) => fn,
      };
    });
    try {
      const { Sidebar: IsolatedSidebar } = await import("./Sidebar");
      const tree = IsolatedSidebar({
        section: "overview",
        onSelectSection,
        onOpenPalette: vi.fn(),
        onTogglePower,
        status: BASE_STATUS,
      });
      const findByClass = (node: unknown, cls: string): { props?: { onClick?: () => void } } | null => {
        if (!node || typeof node !== "object") return null;
        if (Array.isArray(node)) {
          for (const item of node) {
            const hit = findByClass(item, cls);
            if (hit) return hit;
          }
          return null;
        }
        const el = node as { props?: { className?: string; onClick?: () => void; children?: unknown } };
        if (typeof el.props?.className === "string" && el.props.className.split(/\s+/).includes(cls)) {
          return el;
        }
        return findByClass(el.props?.children, cls);
      };
      const powerBtn = findByClass(tree, "za5-cap-key");
      expect(powerBtn?.props?.onClick).toBeTypeOf("function");
      powerBtn?.props?.onClick?.();
      expect(onTogglePower).toHaveBeenCalledTimes(1);
      expect(onSelectSection).not.toHaveBeenCalled();
    } finally {
      vi.doUnmock("react");
      vi.resetModules();
    }
  });
});
