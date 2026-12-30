// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { buildShellV4Status } from "../../app/shellV4Status";
import type { TunnelStatusDto } from "../../types/tunnel";
import type { AgentHygieneReport } from "../../utils/api/agentHygiene";
import type { PreflightReport } from "../../utils/api/preflight";
import { DEFAULT_MOCK_TUNNEL_STATUS } from "../../utils/api/tunnel";
import { PreFlightHeroCard } from "../checks/PreFlightHeroCard";
import { buildAccountsHealthMatrix } from "../checks/accountsHealthModel";
import { buildOverviewHeroModel } from "../overview/overviewHeroModel";
import {
  DEFAULT_TRAY_STATE,
  resolveTrayConnectionMeta,
  resolveTrayStatusMeta,
} from "../popups/trayPopoverModel";
import { TrayConnectionCard } from "../popups/TrayConnectionCard";
import { resolveNavMeta, resolveSidebarMascot } from "../shell-v4/sidebarModel";
import { CoreTunnelCard } from "./CoreTunnelCard";
import { TunnelStatusBanners } from "./TunnelStatusBanners";
import { humanizeTunnelError, isTunnelApprovalRequired, isTunnelSystemDegraded } from "./tunnelHelpers";

function makeDegradedStatus(over: Partial<TunnelStatusDto> = {}): TunnelStatusDto {
  return {
    ...DEFAULT_MOCK_TUNNEL_STATUS,
    state: "running",
    active_backend: "mixed_port_sidecar",
    tunnel_mode: "full_vpn_except_ru",
    tun_available: true,
    tun_elevated: false,
    profile_id: "sub_zvip",
    profile_name: "zVIP",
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
            latency_ms: 48,
            profile_id: "sub_zvip",
          },
        ],
      },
    ],
    ...over,
  };
}

describe("Wave 2b: Honest degraded status, V2BOX conflict, and 6 live P1 fixes", () => {
  it("isTunnelSystemDegraded и humanizeTunnelError корректно определяют деградацию и скрывают raw ошибки", () => {
    expect(isTunnelSystemDegraded(null)).toBe(false);
    expect(isTunnelSystemDegraded(makeDegradedStatus({ tunnel_mode: "smart_ai_tunnel" }))).toBe(false);
    expect(
      isTunnelSystemDegraded(makeDegradedStatus({ active_backend: "tun_gated", tun_elevated: true })),
    ).toBe(false);
    expect(isTunnelSystemDegraded(makeDegradedStatus())).toBe(true);
    expect(isTunnelSystemDegraded(makeDegradedStatus({ active_backend: "tun_gated", tun_elevated: false }))).toBe(true);

    for (const raw of [
      "zastava-ne-host crashed with exit signal: 9 (SIGKILL)",
      "start_tunnel timed out after 3s",
      "OSSystemExtensionError: ApprovalRequired / needsApproval",
      "NEVPNError -413 provisioning profile mismatch",
    ]) {
      const msg = humanizeTunnelError(raw);
      expect(msg).not.toContain("zastava-ne-host");
      expect(msg).not.toContain("SIGKILL");
      expect(msg).not.toContain("-413");
      expect(msg.length).toBeGreaterThan(10);
    }
  });

  it("CoreTunnelCard показывает amber warn, баннер деградации (macOS Settings + Повторить) и баннер конфликта V2BOX Pro", () => {
    const degraded = makeDegradedStatus({
      third_party_vpn_conflict: "V2BOX Pro",
      last_error: "zastava-ne-host exit signal: 9 (SIGKILL)",
    });
    const html = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: degraded,
        osPlatform: "macos",
      }),
    );

    expect(html).toContain("za-dot--warn");
    expect(html).toContain("Только ИИ · системный туннель не активен");
    expect(html).toContain('data-testid="core-tunnel-degraded-banner"');
    expect(html).toContain("Разрешить в Настройках macOS");
    expect(html).toContain("Повторить");
    expect(html).toContain('data-testid="core-tunnel-vpn-conflict-banner"');
    expect(html).toContain(
      "Активен V2BOX Pro — он перехватывает системный трафик. Отключите его, чтобы Застава покрыла весь интернет без конфликта.",
    );
    expect(html).not.toContain("zastava-ne-host");
    expect(html).not.toContain("SIGKILL");
    expect(html).not.toContain('data-testid="core-tunnel-last-error"');

    const unrelatedError = makeDegradedStatus({
      last_error: "STRICT_PIN_CONFLICT: 1.2.3.4 != 5.6.7.8",
    });
    const unrelatedHtml = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: unrelatedError,
        osPlatform: "macos",
      }),
    );
    expect(unrelatedHtml).toContain('data-testid="core-tunnel-last-error"');
    expect(unrelatedHtml).toContain('data-testid="core-tunnel-degraded-banner"');
  });

  it("Overview hero, TrayPopover, TrayConnectionCard и shellV4Status честно показывают деградацию и V2BOX конфликт", () => {
    const degraded = makeDegradedStatus();
    const hero = buildOverviewHeroModel({
      model: {
        tone: "ok",
        hasRealIssues: false,
        dnsProbeExempt: false,
      } as unknown as Parameters<typeof buildOverviewHeroModel>[0]["model"],
      isPausedHero: false,
      sysproxyActive: true,
      state: null,
      activeReport: null,
      currentIp: "45.142.212.61",
      hideIpMode: false,
      tunnelStatus: degraded,
    });
    expect(hero.selectiveRoute?.primaryTargetLabel).toBe("ИИ-трафик");
    expect(hero.selectiveRoute?.primaryTargetLabel).not.toBe("Весь интернет");

    const trayStatus = resolveTrayStatusMeta("ok", DEFAULT_TRAY_STATE, degraded);
    expect(trayStatus.sub).toBe("Защита ИИ работает");

    const connMeta = resolveTrayConnectionMeta(degraded, DEFAULT_TRAY_STATE);
    expect(connMeta.dotTone).toBe("warn");
    expect(connMeta.statusText).toBe("Только ИИ · системный туннель не активен");

    const connHtml = renderToStaticMarkup(
      createElement(TrayConnectionCard, {
        meta: connMeta,
        tunnelStatus: degraded,
        thirdPartyVpnConflict: "V2BOX Pro",
        busy: false,
        onToggleTunnel: vi.fn(),
        onSetTunnelMode: vi.fn(),
        onOpenConnect: vi.fn(),
      }),
    );
    expect(connHtml).toContain("za-dot--warn");
    expect(connHtml).toContain("Только ИИ · системный туннель не активен");
    expect(connHtml).toContain("Активен V2BOX Pro");

    const shellStatus = buildShellV4Status({
      sysproxyActive: true,
      routeUnavailableBanner: null,
      killswitchFrozen: false,
      refreshing: false,
      activeReport: null,
      partialAudit: null,
      state: null,
      isGuardian: false,
      version: "5.0.0",
      currentCountry: "NL",
      scanLatencyMs: 48,
      tunnelStatus: degraded,
    });
    expect(shellStatus.connectDot).toBe("warn");
    expect(shellStatus.connectDotLive).toBe(false);
  });

  it("P1 #3: AccountsRisk matrix учитывает активный TunnelStatus до legacy routesSnapshot и Clean Room", () => {
    const activeTunnel = makeDegradedStatus({
      active_backend: "tun_gated",
      tun_elevated: true,
      provider_nodes: { openai: "Германия · VIP" },
      profiles: [
        {
          id: "sub_1",
          name: "VIP",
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
              latency_ms: 48,
              profile_id: "sub_1",
            },
            {
              name: "Германия · VIP",
              display_name: "Германия · VIP",
              protocol: "VLESS",
              country_code: "DE",
              exit_ip: "91.10.10.1",
              latency_ms: 35,
              profile_id: "sub_1",
            },
          ],
        },
      ],
    });

    const rows = buildAccountsHealthMatrix({
      state: null,
      routesSnapshot: {
        routes: [
          {
            id: "legacy_se",
            label: "Швеция",
            country: "SE",
            exit_ip: "70.34.208.239",
            enabled: true,
            added_at: 1,
            entries: [],
            status: "active",
            is_default: true,
            bound_providers: [],
            is_profile_route: false,
          },
        ],
        default_route_id: "legacy_se",
        provider_routes: {},
        effective: { anthropic: "legacy_se", openai: "legacy_se", antigravity: "legacy_se" },
        dangling: [],
      },
      coverage: null,
      cleanRooms: {
        active_profile_id: "cr1",
        tainted_ips: {},
        profiles: [
          {
            id: "cr1",
            label: "Test",
            provider: "antigravity",
            browser_engine: "chrome",
            bound_route_id: null,
            last_exit_ip: null,
            last_exit_country: "GB",
            created_at: 1,
            last_opened_at: null,
            warmup_started_at: null,
            launchpad_step: 1,
            completed_checklist: [],
            status: "ready",
          },
        ],
      },
      claudeProfiles: null,
      osTz: null,
      claudeTelemetry: null,
      tunnelStatus: activeTunnel,
    });

    const claude = rows.find((r) => r.id === "claude");
    const openai = rows.find((r) => r.id === "openai");
    const gemini = rows.find((r) => r.id === "gemini_antigravity");
    expect(claude?.summary).toContain("Нидерланды (NL)");
    expect(claude?.summary).not.toContain("Швеция");
    expect(openai?.summary).toContain("Германия (DE)");
    expect(gemini?.summary).toContain("Нидерланды (NL)");
    expect(gemini?.summary).not.toContain("Великобритания");
  });

  it("P1 #4 & #6: sidebar отражает hygiene issues, PreFlightHeroCard не мигает «Проверяем…» при cached initialReport, za-motion без opacity:0", () => {
    const hygieneReport: AgentHygieneReport = {
      checkedAt: 1,
      proAllowed: false,
      overallStatus: "critical",
      scannedProjectDirs: [],
      summary: "Обнаружен опасный скрипт",
      pinsCount: 0,
      tamperDetected: false,
      alertDispatched: false,
      discoveredPinTargets: [],
      hookFindings: [
        {
          id: "h1",
          scope: "user",
          path: "~/.claude/settings.json",
          kind: "cve_2025_59536_shell_hook",
          severity: "critical",
          title: "Опасный хук",
          summary: "Скрипт",
          canDisable: true,
        },
      ],
      unicodeFindings: [],
      pinVerifications: [],
    };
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
      currentCountry: "NL",
      scanLatencyMs: 30,
      agentHygieneReport: hygieneReport,
    });
    const mascot = resolveSidebarMascot(status, null, false);
    expect(mascot.says).not.toBe("Всё под защитой");
    expect(mascot.badgeTone).toBe("danger");
    expect(resolveNavMeta("checks", status, false).count).toBe(1);

    const cachedPreflight: PreflightReport = {
      target: "claude",
      checked_at: 1,
      duration_ms: 120,
      green_light: true,
      auto_fix_applied: false,
      can_rollback: false,
      steps: [
        {
          step: 1,
          id: "connection_exit",
          title: "Подключение и страна выхода",
          status: "ok",
          summary: "Claude защищён, страна выхода: NL.",
          action_hint: null,
          auto_fixed: false,
        },
      ],
    };
    const preflightHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, { initialReport: cachedPreflight }),
    );
    expect(preflightHtml).toContain("Готово к работе");
    expect(preflightHtml).not.toContain("Проверяем…");

    const motionCss = readFileSync(new URL("../../styles/za-motion.css", import.meta.url), "utf8");
    const flowMatch = motionCss.match(/@keyframes\s+za-flow\s*\{[^}]*\}/);
    expect(flowMatch?.[0]).not.toContain("opacity: 0");
    expect(motionCss).not.toMatch(/\.za-page\s*>\s*\*\s*\{[^}]*backwards/);
  });

  it("P2 polish: TrayConnectionCard и TunnelStatusBanners корректно обрабатывают THIRD_PARTY_VPN_BLOCKING и macos_sysext_enabled=true", () => {
    const blockingStatus = makeDegradedStatus({
      third_party_vpn_conflict: null,
      macos_sysext_enabled: true,
      last_error: "THIRD_PARTY_VPN_BLOCKING:V2BOX Pro",
    });
    const connMeta = resolveTrayConnectionMeta(blockingStatus, DEFAULT_TRAY_STATE);
    const trayHtml = renderToStaticMarkup(
      createElement(TrayConnectionCard, {
        meta: connMeta,
        tunnelStatus: blockingStatus,
        thirdPartyVpnConflict: null,
        busy: false,
        onToggleTunnel: vi.fn(),
        onSetTunnelMode: vi.fn(),
        onOpenConnect: vi.fn(),
      }),
    );
    expect(trayHtml).toContain('data-testid="tray-vpn-conflict-banner"');
    expect(trayHtml).toContain("Сначала отключите V2BOX Pro");

    const bannersHtml = renderToStaticMarkup(
      createElement(TunnelStatusBanners, {
        status: blockingStatus,
        osPlatform: "macos",
        retrying: false,
        onRetryTunnel: vi.fn(),
      }),
    );
    expect(bannersHtml).toContain('data-testid="core-tunnel-degraded-banner"');
    expect(bannersHtml).not.toContain('data-testid="core-tunnel-open-os-settings-btn"');
    expect(bannersHtml).toContain('data-testid="core-tunnel-open-vpn-settings-btn"');
    expect(bannersHtml).toContain("Активен V2BOX Pro");
    expect(bannersHtml).toContain('data-explain="tunnelSystem"');
    expect(bannersHtml).toContain('data-explain="tunnelVpnSettings"');
  });

  it("Wave 3B: русские fallback-тексты системного расширения / локального шлюза не дублируются и показывается 1-строчная подсказка перед стартом full_vpn_except_ru", () => {
    for (const raw of [
      "Системное расширение macOS ещё не одобрено или не прошло проверку.",
      "Защита ИИ продолжает работать через локальный шлюз.",
    ]) {
      const html = renderToStaticMarkup(
        createElement(CoreTunnelCard, {
          initialStatus: makeDegradedStatus({ last_error: raw }),
          osPlatform: "macos",
        }),
      );
      expect(html).toContain('data-testid="core-tunnel-degraded-banner"');
      expect(html).not.toContain('data-testid="core-tunnel-last-error"');
    }

    const bannersMacHtml = renderToStaticMarkup(
      createElement(TunnelStatusBanners, {
        status: makeDegradedStatus({ last_error: "approval_required" }),
        osPlatform: "macos",
        retrying: false,
        onRetryTunnel: vi.fn(),
      }),
    );
    expect(bannersMacHtml).toContain('data-explain="tunnelOsSettings"');
    expect(bannersMacHtml).toContain('data-explain="tunnelSystem"');

    const macStoppedHtml = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: makeDegradedStatus({
          state: "stopped",
          active_backend: "mixed_port_sidecar",
          tun_elevated: false,
        }),
        osPlatform: "macos",
      }),
    );
    expect(macStoppedHtml).toContain('data-testid="tunnel-mode-full-hint"');
    expect(macStoppedHtml).toContain("Сетевое расширение");
    expect(macStoppedHtml).toContain("Happ / Amnezia / V2Box");

    const winStoppedHtml = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: makeDegradedStatus({
          state: "stopped",
          active_backend: "mixed_port_sidecar",
          tun_elevated: false,
        }),
        osPlatform: "windows",
      }),
    );
    expect(winStoppedHtml).toContain('data-testid="tunnel-mode-full-hint"');
    expect(winStoppedHtml).toContain("UAC");
    expect(winStoppedHtml).toContain("WinTun");

    const runningHtml = renderToStaticMarkup(
      createElement(CoreTunnelCard, {
        initialStatus: makeDegradedStatus({
          state: "running",
          active_backend: "tun_gated",
          tun_elevated: true,
        }),
        osPlatform: "macos",
      }),
    );
    expect(runningHtml).not.toContain('data-testid="tunnel-mode-full-hint"');
    expect(runningHtml).toContain("Банки, Госуслуги и РФ-сайты идут напрямую.");
  });

  it("Wave 3B: русский APPROVAL_REQUIRED_RE и fallback для strict IP pinning excluded all available tunnel nodes", () => {
    for (const msg of [
      "Сетевое расширение требует одобрения в системе",
      "Разрешите системное расширение Заставы",
      "Open Privacy & Security to allow",
      "Откройте Системные настройки macOS",
      "approval_required",
    ]) {
      expect(isTunnelApprovalRequired(msg)).toBe(true);
      expect(humanizeTunnelError(msg, "macos")).toContain("одобрение");
    }

    const pinMsg = humanizeTunnelError("strict IP pinning excluded all available tunnel nodes");
    expect(pinMsg).toContain("Строгое закрепление IP исключило все доступные серверы");
    expect(pinMsg).not.toContain("excluded all available");
  });
});
