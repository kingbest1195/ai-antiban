import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { HeroFacts } from "../overview/HeroFacts";
import type { OverviewScreenProps } from "../overview/OverviewScreen";
import type { OverviewView } from "./types";
import { SectionList } from "./SectionList";
import type { AppStateData, RoutesSnapshot } from "../../types";

function makeSnapshot(effective: Record<string, string | null>): RoutesSnapshot {
  return {
    routes: [
      {
        id: "r1",
        label: "NL Relay",
        country: "NL",
        exit_ip: "1.2.3.4",
        enabled: true,
        added_at: 1000,
        entries: [{ proto: "https", host: "1.2.3.4", port: 443, has_password: false }],
        status: "active",
        is_default: true,
        bound_providers: [],
        is_profile_route: false,
      },
    ],
    provider_routes: {},
    effective,
    dangling: [],
  };
}

function makeOverview(overrides: Partial<OverviewScreenProps> = {}): OverviewScreenProps {
  return {
    reports: {},
    activeReport: null,
    state: null,
    refreshing: false,
    auditError: null,
    startupPending: false,
    partial: null,
    currentIp: "185.220.101.5",
    trustScore: 98,
    gatewayStats: null,
    updateInfo: null,
    coverageSnapshot: null,
    routesSnapshot: null,
    hideIpMode: false,
    dataAgeMinutes: null,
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
    onFixService: vi.fn(),
    onOpenChecks: vi.fn(),
    onOpenTimezone: vi.fn(),
    onOpenUpdate: vi.fn(),
    onOpenCrashTest: vi.fn(),
    ...overrides,
  };
}

function makeView(): OverviewView {
  return {
    loading: false,
    failed: false,
    progress: { done: 14, total: 14 },
    model: {
      verdict: "Вы защищены",
      tone: "ok",
      checksPassed: 14,
      checksTotal: 14,
      checksUnknown: 0,
      checksLabel: "14 из 14",
      pinState: "none",
      providerName: "Claude",
      banner: null,
      services: [{ id: "anthropic", status: "ok" }],
    },
  };
}

describe("F6 hasRoute calculation", () => {
  it("SectionList shows 'Через ваш VPN' when routes exist as active/enabled but effective is empty or __direct__", () => {
    const htmlEmpty = renderToStaticMarkup(
      createElement(SectionList, {
        overview: makeOverview({ routesSnapshot: makeSnapshot({}) }),
        view: makeView(),
        state: null,
        personaRisk: null,
        onPushRoute: vi.fn(),
      }),
    );
    expect(htmlEmpty).toContain("Через ваш VPN");
    expect(htmlEmpty).not.toContain("Ключ Заставы");

    const htmlDirect = renderToStaticMarkup(
      createElement(SectionList, {
        overview: makeOverview({ routesSnapshot: makeSnapshot({ anthropic: "__direct__" }) }),
        view: makeView(),
        state: null,
        personaRisk: null,
        onPushRoute: vi.fn(),
      }),
    );
    expect(htmlDirect).toContain("Через ваш VPN");
    expect(htmlDirect).not.toContain("Ключ Заставы");
  });

  it("SectionList shows 'Ключ Заставы' when effective has a real route or upstream_proxy is enabled", () => {
    const htmlEffective = renderToStaticMarkup(
      createElement(SectionList, {
        overview: makeOverview({ routesSnapshot: makeSnapshot({ anthropic: "r1" }) }),
        view: makeView(),
        state: null,
        personaRisk: null,
        onPushRoute: vi.fn(),
      }),
    );
    expect(htmlEffective).toContain("Ключ Заставы");

    const upstreamState = {
      upstream_proxy: {
        enabled: true,
        scheme: "socks5",
        host: "127.0.0.1",
        port: 1080,
        username: null,
        password: null,
      },
    } as unknown as AppStateData;

    const htmlUpstream = renderToStaticMarkup(
      createElement(SectionList, {
        overview: makeOverview({ routesSnapshot: makeSnapshot({}) }),
        view: makeView(),
        state: upstreamState,
        personaRisk: null,
        onPushRoute: vi.fn(),
      }),
    );
    expect(htmlUpstream).toContain("Ключ Заставы");
  });

  it("HeroFacts omits key badge when effective is empty or __direct__ and renders it for real effective route", () => {
    const view = makeView();
    const htmlDirect = renderToStaticMarkup(
      createElement(HeroFacts, {
        model: view.model,
        ...makeOverview({ routesSnapshot: makeSnapshot({ anthropic: "__direct__" }) }),
      }),
    );
    expect(htmlDirect).not.toContain("ВПН Заставы");

    const htmlRouted = renderToStaticMarkup(
      createElement(HeroFacts, {
        model: view.model,
        ...makeOverview({ routesSnapshot: makeSnapshot({ anthropic: "r1" }) }),
      }),
    );
    expect(htmlRouted).toContain("ВПН Заставы");
  });
});
