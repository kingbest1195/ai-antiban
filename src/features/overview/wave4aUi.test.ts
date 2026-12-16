import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { CheckResult, CoverageSnapshot, RiskReport, RouteView } from "../../types";
import { classifyConnectInput } from "../connect/keyInputDetection";
import { ConnectV4KeyCard } from "../connect/ConnectV4KeyCard";
import { RouteListSection } from "../connect/RouteListSection";
import { CoverageAppRow } from "../coverage/CoverageAppRow";
import { ProgramsCustomRulesCard } from "../coverage/ProgramsCustomRulesCard";
import { ChecksV4Screen } from "../checks/ChecksV4Screen";
import { buildChecks, countChecks, resolveEffectiveCheckCounts } from "../checks/checksModel";
import { OverviewV4Screen } from "./OverviewV4Screen";
import { DEFAULT_TRAY_STATE, countsFromReport, resolveTrayDisplayLabels, resolveTrayStatusMeta } from "../popups/trayPopoverModel";
import { TrayPopoverWindow } from "../popups/TrayPopoverWindow";

const noop = () => {};
const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
const dnsUnknown = (code: string): CheckResult => ({ status: "unknown", code, message: "dns", reason: "timeout" });

function makeReport(over: Partial<RiskReport> = {}): RiskReport {
  const checks = Array.from({ length: 14 }, (_, i) => ok(`C${i}`));
  return {
    provider: "anthropic",
    overall_status: "green",
    trust_score: 100,
    telemetry: { ip: "185.212.102.40", country_code: "US", timezone: "America/New_York", resolved_at: 1 },
    geo_result: checks[0],
    pinning_result: checks[1],
    travel_result: checks[2],
    dnsbl_result: checks[3],
    dnsbl_clean_count: "4/4 Чисто",
    asn_result: checks[4],
    ipv6_result: checks[5],
    timezone_result: checks[7],
    checks,
    ...over,
  };
}

describe("Wave 4A: /sub/ перехват, ZSTV-PRO и режим ключа", () => {
  it("classifyConnectInput распознаёт /sub/, vless://, vmess://, ZSTV-PRO- и zastava://pro/", () => {
    expect(classifyConnectInput("https://panel.example.com/sub/abc123")).toBe("full_vpn_sub");
    expect(classifyConnectInput("vless://uuid@host:443?security=reality#happ")).toBe("full_vpn_sub");
    expect(classifyConnectInput("vmess://eyJhZGQiOiIxLjIuMy40In0=")).toBe("full_vpn_sub");
    expect(classifyConnectInput("ZSTV-PRO-AB12-CD34")).toBe("pro_token");
    expect(classifyConnectInput("zastava://pro/payload.sig")).toBe("pro_token");
    expect(classifyConnectInput("ZSTV-ABCD-2345")).toBe("setup_bundle");
    expect(classifyConnectInput("zastava://eyJpZCI6MX0=")).toBe("route_key");
  });

  it("ConnectV4KeyCard при вставке /sub/ показывает подсказку и кнопку «Через ваш VPN», а при ZSTV-PRO — «Активировать Pro»", () => {
    const subHtml = renderToStaticMarkup(
      createElement(ConnectV4KeyCard, {
        inputKey: "https://vpn.example.com/sub/token",
        addScope: "all",
        error: null,
        connecting: false,
        onInputKeyChange: noop,
        onAddScopeChange: noop,
        onAddKey: noop,
        onSwitchToUserVpn: noop,
      }),
    );
    expect(subHtml).toContain("Это ссылка полного VPN для Happ / v2rayN");
    expect(subHtml).toContain("Переключиться в «Через ваш VPN»");

    const proHtml = renderToStaticMarkup(
      createElement(ConnectV4KeyCard, {
        inputKey: "ZSTV-PRO-AB12-CD34",
        addScope: "all",
        error: null,
        connecting: false,
        onInputKeyChange: noop,
        onAddScopeChange: noop,
        onAddKey: noop,
      }),
    );
    expect(proHtml).toContain("Zastava Pro");
    expect(proHtml).toContain("Активировать Pro");
  });

  it("RouteListSection показывает честный охват ключа («Для всех ИИ» и «Для N сервисов») без хардкода «Режим: Только ИИ»", () => {
    const defaultRoute: RouteView = {
      id: "p_us_1",
      label: "США",
      country: "US",
      exit_ip: "185.10.10.5",
      enabled: true,
      added_at: 1,
      entries: [{ proto: "https", host: "entry.example", port: 443, has_password: false }],
      status: "active",
      is_default: true,
      bound_providers: [],
      is_profile_route: false,
    };
    const selectiveRoute: RouteView = {
      ...defaultRoute,
      id: "p_de_2",
      label: "Германия",
      country: "DE",
      is_default: false,
      bound_providers: ["antigravity", "gemini"],
    };
    const html = renderToStaticMarkup(
      createElement(RouteListSection, {
        routes: [defaultRoute, selectiveRoute],
        upstream: null,
        currentIp: "185.10.10.5",
        currentCountry: "US",
        hideIpMode: false,
        addScope: "all",
        setAddScope: noop,
        inputKey: "",
        onInputKeyChange: noop,
        error: null,
        connecting: false,
        testingId: null,
        togglingId: null,
        deletingId: null,
        onAddKey: noop,
        onToggleRoute: noop,
        onTestRoute: noop,
        onSetDefaultRoute: noop,
        onRemoveRoute: noop,
        onLegacyToggle: noop,
        onLegacyDisconnect: noop,
      }),
    );
    expect(html).toContain("Для всех ИИ");
    expect(html).toContain("Для 2 сервисов");
    expect(html).not.toContain("Режим: Только ИИ");
  });
});

describe("Wave 4A: CoverageAppRow UDP/QUIC и ProgramsCustomRulesCard AI-Креатор", () => {
  it("CoverageAppRow честно помечает ChatGPT Desktop, Codex Desktop и Antigravity подсказкой про UDP/QUIC и Happ до v5.0.0", () => {
    const snap: CoverageSnapshot = {
      sysproxy_enabled: true,
      cli_protection_enabled: true,
      gateway_addr: "127.0.0.1:40111",
      pac_url: "http://127.0.0.1:40111/proxy.pac",
      generated_at_ms: 1,
      cli_mode: "ai_only",
      apps: [],
    };
    for (const id of ["chatgpt-desktop", "codex-desktop", "antigravity"]) {
      const html = renderToStaticMarkup(
        createElement(CoverageAppRow, {
          app: {
            id,
            name: id,
            category: "desktop",
            installed: true,
            status: "configured",
            requests_seen: 0,
            ai_requests: 0,
            pac_fetches: 0,
            last_seen_ms: null,
            manual_steps: [],
            detail: "PAC включён",
          },
          snapshot: snap,
          waiting: {},
          now: 1000,
          open: false,
          onToggle: noop,
          copiedId: null,
          onCopy: noop,
          onConfirm: noop,
          busy: null,
          onEnable: noop,
          onAskDisable: noop,
          canControl: false,
          canRestart: false,
          restarting: false,
          onAskRestart: noop,
        }),
      );
      expect(html).toContain("UDP/QUIC");
      expect(html).toContain("v5.0.0");
      expect(html).toContain("Через ваш VPN / Happ");
    }
  });

  it("ProgramsCustomRulesCard рендерит тумблер «Пресет: AI-Креатор»", () => {
    const html = renderToStaticMarkup(
      createElement(ProgramsCustomRulesCard, {
        initialDomains: ["v0.dev"],
        initialCreatorPreset: true,
      }),
    );
    expect(html).toContain("Пресет: AI-Креатор");
    expect(html).toContain("Midjourney");
    expect(html).toContain("Higgsfield");
    expect(html).toContain("v0.dev");
  });
});

describe("Wave 4A: Раздельный статус в TrayPopover и OverviewHeroV4 + 12 из 12 + VPN-конфликт", () => {
  it("TrayPopoverModel/Window при селективном ключе показывает «ИИ: США · Остальное: напрямую» и не красит зелёным при tz_matches_exit=false", () => {
    const trayState = {
      ...DEFAULT_TRAY_STATE,
      protection_active: true,
      tz_synced: false,
      home_tz: "Europe/Minsk",
      home_tz_label: "Минск",
      synced_target_tz: "America/New_York",
      current_os_tz: "Europe/Minsk",
      tz_matches_exit: false,
      is_selective_ai_route: true,
      ai_exit_country: "US",
      ai_exit_label: "США",
      ai_exit_tz: "America/New_York",
      direct_exit_label: "Минск",
      direct_exit_tz: "Europe/Minsk",
      checks_passed: 12,
      checks_total: 12,
    };

    const meta = resolveTrayStatusMeta("ok", trayState);
    expect(meta.sub).toBe("ИИ: США · Остальное: напрямую");

    const labels = resolveTrayDisplayLabels(trayState, "ok", 12, 12);
    expect(labels.tzMatched).toBe(false);

    const html = renderToStaticMarkup(createElement(TrayPopoverWindow, { initialState: trayState }));
    expect(html).toContain("ИИ: США · Остальное: напрямую");
    expect(html).not.toContain("Выход: Europe/Minsk");
    expect(html).not.toContain("tray-tz-matched");
    expect(html).not.toContain("совпадает с выходом");
  });

  it("checksModel & ChecksV4Screen показывают 12 из 12 и спокойный статус при DNS_WHOAMI_* (и не освобождают fake-IP)", () => {
    const r = makeReport();
    r.checks[6] = dnsUnknown("DNS_WHOAMI_TIMEOUT");
    r.checks[10] = dnsUnknown("DNS_WHOAMI_DISAGREE");

    const built = buildChecks(r, null);
    expect(built.dnsProbeExempt).toBe(true);
    expect(built.effectivePassed).toBe(12);
    expect(built.effectiveTotal).toBe(12);
    expect(countsFromReport(r)).toEqual({ passed: 12, total: 12 });

    const html = renderToStaticMarkup(
      createElement(ChecksV4Screen, {
        report: r,
        partial: null,
        auditError: null,
        startupPending: false,
        provider: "anthropic",
        state: null,
        rechecking: false,
        showCoverage: false,
        onToast: noop,
        onNavigateToGuide: noop,
        onSimulate: noop,
        onPinCurrentIp: noop,
        onSyncTimezone: noop,
        onOpenCrashTest: noop,
        onRecheck: noop,
      }),
    );
    expect(html).toContain("12 из 12");
    expect(html).toContain("Чисто");
    expect(html).toContain("DNS-проба ограничена сетью, утечек нет");

    const fakeIpReport = makeReport();
    fakeIpReport.checks[6] = dnsUnknown("DNS_WHOAMI_FAKE_IP");
    const fakeEff = resolveEffectiveCheckCounts(fakeIpReport, fakeIpReport.checks, countChecks(fakeIpReport.checks));
    expect(fakeEff.dnsProbeExempt).toBe(false);
    expect(fakeEff.effectiveTotal).toBe(14);
  });

  it("OverviewV4Screen показывает раздельный статус выхода, нейтральный бейдж DNS и баннер конфликта стороннего VPN", () => {
    const r = makeReport();
    r.checks[6] = dnsUnknown("DNS_WHOAMI_TIMEOUT");
    r.checks[10] = dnsUnknown("DNS_WHOAMI_DISAGREE");
    const route: RouteView = {
      id: "p_us_1",
      label: "США",
      country: "US",
      exit_ip: "185.212.102.40",
      enabled: true,
      added_at: 1,
      entries: [{ proto: "https", host: "entry.example", port: 443, has_password: false }],
      status: "active",
      is_default: true,
      bound_providers: [],
      is_profile_route: false,
    };

    const html = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        reports: { anthropic: r },
        activeReport: r,
        state: {
          pinned_ip: "185.212.102.40",
          strict_pinning_enabled: true,
          ip_history: {},
          session_allowed_providers: [],
          blocked_providers: [],
          onboarding_v3_done: true,
        },
        routesSnapshot: {
          routes: [route],
          provider_routes: {},
          default_route_id: route.id,
          effective: { anthropic: route.id, openai: route.id, gemini: route.id, antigravity: route.id },
          dangling: [],
        },
        coverageSnapshot: {
          sysproxy_enabled: true,
          cli_protection_enabled: true,
          gateway_addr: "127.0.0.1:40111",
          pac_url: "http://127.0.0.1:40111/proxy.pac",
          generated_at_ms: 1,
          cli_mode: "ai_only",
          apps: [],
          third_party_vpn_conflict: {
            vpn_name: "TunnelBear",
            vpn_names: ["TunnelBear"],
            summary: "TunnelBear перехватывает системный маршрут.",
            effective_pac_enabled: false,
            effective_url_matches: false,
            browser_pac_policy_active: false,
          },
        },
        refreshing: false,
        auditError: null,
        currentIp: "185.212.102.40",
        trustScore: 100,
        gatewayStats: null,
        updateInfo: null,
        sysproxyActive: true,
        cliProtected: true,
        killswitchFrozen: false,
        onToggleSysproxy: noop,
        onToggleCli: noop,
        onToggleKillswitch: noop,
        onCopyIp: noop,
        onPinIp: noop,
        onUnpinIp: noop,
        onToggleStrict: noop,
        onAllowProvider: noop,
        onUnblockProvider: noop,
        onRetry: noop,
        onFixService: noop,
        onOpenChecks: noop,
        onOpenTimezone: noop,
        onOpenUpdate: noop,
        onOpenCrashTest: noop,
      }),
    );

    expect(html).toContain("hero-selective-split");
    expect(html).toContain("ИИ-трафик");
    expect(html).toContain("ключ Заставы");
    expect(html).toContain("РФ-сайты и остальные программы");
    expect(html).toContain("Через ваш VPN");
    expect(html).toContain("Защита активна · DNS-проверка недоступна");
    expect(html).not.toContain("Риск: есть замечания");
    expect(html).toContain("TunnelBear");
    expect(html).toContain("Переключить Заставу в «Через ваш VPN»");
  });

  it("R2A: OverviewV4Screen честно показывает 3 сценария (Через ваш VPN, гибрид, выключена+VPN) и title у хоста в Ленте", () => {
    const r = makeReport({ telemetry: { ip: "91.10.10.1", country_code: "NL", timezone: "Europe/Amsterdam", resolved_at: 1 } });
    const baseOverviewProps = {
      reports: { anthropic: r },
      activeReport: r,
      state: null,
      refreshing: false,
      auditError: null,
      currentIp: "91.10.10.1",
      trustScore: 100,
      gatewayStats: {
        protected_ai_requests: 1,
        intercepted_leaks: 0,
        direct_bypassed_requests: 0,
        active_ai_tunnels: 1,
        uptime_seconds: 120,
        last_protected_host: "very-long-subdomain.cloudcode-pa.googleapis.com",
        recent_events: [
          {
            timestamp: 1765000000,
            host: "very-long-subdomain.cloudcode-pa.googleapis.com",
            provider: "antigravity",
            action: "PROTECTED",
            country: "US",
          },
        ],
      },
      updateInfo: null,
      sysproxyActive: true,
      cliProtected: true,
      killswitchFrozen: false,
      onToggleSysproxy: noop,
      onToggleCli: noop,
      onToggleKillswitch: noop,
      onCopyIp: noop,
      onPinIp: noop,
      onUnpinIp: noop,
      onToggleStrict: noop,
      onAllowProvider: noop,
      onUnblockProvider: noop,
      onRetry: noop,
      onFixService: noop,
      onOpenChecks: noop,
      onOpenTimezone: noop,
      onOpenUpdate: noop,
      onOpenCrashTest: noop,
    };

    const userVpnHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        routesSnapshot: {
          routes: [],
          provider_routes: {},
          default_route_id: "__direct__",
          effective: {},
          dangling: [],
        },
        coverageSnapshot: {
          sysproxy_enabled: true,
          cli_protection_enabled: true,
          gateway_addr: "127.0.0.1:40111",
          pac_url: "http://127.0.0.1:40111/proxy.pac",
          generated_at_ms: 1,
          cli_mode: "ai_only",
          apps: [],
          vpn_connected: ["AmneziaVPN"],
        },
      }),
    );
    expect(userVpnHtml).toContain("Весь трафик");
    expect(userVpnHtml).toContain("Через ваш VPN");
    expect(userVpnHtml).toContain("Застава страхует ИИ-приложения поверх вашего VPN");
    expect(userVpnHtml).toContain('title="very-long-subdomain.cloudcode-pa.googleapis.com"');

    const agRoute: RouteView = {
      id: "p_us_ag",
      label: "США AG",
      country: "US",
      exit_ip: "185.212.102.40",
      enabled: true,
      added_at: 1,
      entries: [{ proto: "https", host: "entry.example", port: 443, has_password: false }],
      status: "active",
      is_default: false,
      bound_providers: ["antigravity", "gemini"],
      is_profile_route: false,
    };
    const hybridHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        routesSnapshot: {
          routes: [agRoute],
          provider_routes: { gemini: agRoute.id, antigravity: agRoute.id },
          default_route_id: "__direct__",
          effective: {
            anthropic: "__direct__",
            openai: "__direct__",
            gemini: agRoute.id,
            antigravity: agRoute.id,
          },
          dangling: [],
        },
        coverageSnapshot: {
          sysproxy_enabled: true,
          cli_protection_enabled: true,
          gateway_addr: "127.0.0.1:40111",
          pac_url: "http://127.0.0.1:40111/proxy.pac",
          generated_at_ms: 1,
          cli_mode: "ai_only",
          apps: [],
          vpn_connected: ["AmneziaVPN"],
        },
      }),
    );
    expect(hybridHtml).toContain("Gemini, Antigravity");
    expect(hybridHtml).toContain("185.212.102.40");
    expect(hybridHtml).toContain("Остальной интернет и другие ИИ");
    expect(hybridHtml).toContain("Через ваш VPN");

    const offWithVpnHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...baseOverviewProps,
        sysproxyActive: false,
        coverageSnapshot: {
          sysproxy_enabled: false,
          cli_protection_enabled: false,
          gateway_addr: "127.0.0.1:40111",
          pac_url: "http://127.0.0.1:40111/proxy.pac",
          generated_at_ms: 1,
          cli_mode: "ai_only",
          apps: [],
          vpn_connected: ["AmneziaVPN"],
        },
      }),
    );
    expect(offWithVpnHtml).toContain("Защита выключена · трафик идёт через ваш VPN");
    expect(offWithVpnHtml).not.toContain("Запросы к ИИ идут напрямую");
  });
});
