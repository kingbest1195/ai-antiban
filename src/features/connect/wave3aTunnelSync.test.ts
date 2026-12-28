import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { buildShellV4Status } from "../../app/shellV4Status";
import type { RouteView } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { DEFAULT_MOCK_TUNNEL_STATUS } from "../../utils/api/tunnel";
import { OverviewV4Screen } from "../overview/OverviewV4Screen";
import { Sidebar, Topbar } from "../shell-v4";

const baseOverviewProps = {
  reports: {},
  activeReport: null,
  state: null,
  refreshing: false,
  auditError: null,
  startupPending: false,
  partial: null,
  currentIp: "45.142.212.61",
  trustScore: 95,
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

const STALE_SWEDEN_ROUTE: RouteView = {
  id: "r-se-stale",
  label: "VPN Заставы",
  country: "SE",
  exit_ip: "70.34.208.239",
  enabled: true,
  added_at: 1,
  entries: [],
  status: "active",
  is_default: true,
  bound_providers: [],
  is_profile_route: false,
  health: { reachable: true, observed_country: "SE", latency_ms: 410, checked_at: 1 },
};

const ACTIVE_ZVIP_TUNNEL: TunnelStatusDto = {
  ...DEFAULT_MOCK_TUNNEL_STATUS,
  state: "running",
  active_backend: "mixed_port_sidecar",
  tunnel_mode: "smart_ai_tunnel",
  channel_status: "manual",
  profile_id: "sub_zvip",
  profile_name: "zVIP",
  node_count: 1,
  active_node: "Нидерланды · zVIP",
  profiles: [
    {
      id: "sub_zvip",
      name: "zVIP",
      kind: "subscription",
      has_source_url: true,
      updated_at: 100,
      nodes: [
        {
          name: "Нидерланды · zVIP",
          display_name: "Нидерланды · zVIP",
          protocol: "VLESS",
          country_code: "NL",
          exit_ip: "45.142.212.61",
          latency_ms: 52,
          profile_id: "sub_zvip",
        },
      ],
    },
  ],
};

describe("Wave 3A: Overview, Topbar и Sidebar sync с активным встроенным туннелем", () => {
  it("OverviewV4Screen показывает активный сервер туннеля и режим (ИИ-трафик / Весь интернет), игнорируя устаревший legacy default_route_id (Швеция)", () => {
    const htmlSmart = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        routesSnapshot: {
          routes: [STALE_SWEDEN_ROUTE],
          default_route_id: "r-se-stale",
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        initialTunnelStatus: ACTIVE_ZVIP_TUNNEL,
      }),
    );
    expect(htmlSmart).toContain("ИИ-трафик");
    expect(htmlSmart).toContain("Нидерланды (NL) · 45.142.212.61");
    expect(htmlSmart).toContain("(Нидерланды · zVIP)");
    expect(htmlSmart).not.toContain("70.34.208.239");
    expect(htmlSmart).not.toContain("Швеция (SE)");

    const htmlFull = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        initialTunnelStatus: {
          ...ACTIVE_ZVIP_TUNNEL,
          tunnel_mode: "full_vpn_except_ru",
          active_backend: "tun_gated",
          tun_elevated: true,
        },
      }),
    );
    expect(htmlFull).toContain("Весь интернет");
    expect(htmlFull).toContain("Нидерланды (NL) · 45.142.212.61");
  });

  it("buildShellV4Status синхронизирует Topbar pill и Sidebar Connect badge (NL / Вкл) с активным туннелем", () => {
    const status = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: null,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "5.0.0",
      currentCountry: "SE",
      scanLatencyMs: 410,
      routesSnapshot: {
        routes: [STALE_SWEDEN_ROUTE],
        default_route_id: "r-se-stale",
        provider_routes: {},
        effective: {},
        dangling: [],
      },
      tunnelStatus: ACTIVE_ZVIP_TUNNEL,
    });

    expect(status.locationLabel).toBe("Нидерланды (NL)");
    expect(status.latencyMs).toBe(52);
    expect(status.connectHint).toBe("NL");
    expect(status.connectDot).toBe("ok");

    const topHtml = renderToStaticMarkup(createElement(Topbar, { section: "connect", status }));
    expect(topHtml).toContain("Нидерланды (NL) · 52 мс");
    expect(topHtml).not.toContain("Швеция");

    const sideHtml = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        status,
      }),
    );
    expect(sideHtml).toContain('data-country="NL"');
    expect(sideHtml).not.toContain("Подключено");
    expect(sideHtml).not.toContain("Ваш VPN");
  });
});
