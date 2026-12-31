import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AppStateData, RiskReport, RouteView } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { splitLeadingCountryFlag } from "../../shared/lib/country";
import { backup, coverage, guides, subscription } from "../../shared/copy/ru";
import { EX_TEXTS } from "../../shared/copy/ru/exTexts";
import { sosCopy } from "../../shared/copy/ru/sos";
import { ChecksV51Hero } from "../checks/ChecksV51Hero";
import { reconcilePreflightSteps } from "../checks/PreFlightHeroCard";
import { AccountsRiskSummaryCard } from "../checks/AccountsRiskSummaryCard";
import { OverviewRouteBanners } from "../overview/OverviewRouteBanners";
import { resolveTrayConnectionMeta } from "../popups/trayQuotaModel";
import { DEFAULT_TRAY_STATE } from "../popups/trayPopoverModel";
import { TunnelStatusBanners } from "../tunnel/TunnelStatusBanners";
import { humanizeTunnelError } from "../tunnel/tunnelHelpers";
import { resolveConnectHero } from "./connectHeroModel";

function makeTunnelStatus(overrides: Partial<TunnelStatusDto> = {}): TunnelStatusDto {
  return {
    state: "stopped",
    active_backend: "mixed_port_sidecar",
    tunnel_mode: "smart_ai_tunnel",
    transport_mode: "auto",
    failover_policy: "manual",
    channel_status: "inactive",
    tun_available: true,
    tun_elevated: false,
    signing_gate_reason: null,
    profile_id: "p1",
    profile_name: "Застава",
    node_count: 1,
    active_node: "🇸🇪 Застава | Швеция (Резерв XHTTP)",
    nodes: [
      {
        name: "🇸🇪 Застава | Швеция (Резерв XHTTP)",
        protocol: "VLESS",
        country_code: "SE",
        delay_ms: 99,
        alive: true,
        is_backup: false,
      },
    ],
    integrity_error: null,
    fail_closed_active: false,
    ...overrides,
  };
}

function makeGbRoute(): RouteView {
  return {
    id: "zst_gb_1",
    label: "Великобритания ISP",
    country: "GB",
    enabled: true,
    is_default: true,
    status: "ok",
    tier: "isp",
    health: { ok: true, latency_ms: 68, exit_ip: "81.2.69.142", country_code: "GB" },
  } as unknown as RouteView;
}

describe("Wave 4B — UI Truth, Collisions & Windows Polish", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("resolveConnectHero показывает активный GB-прокси и флаг GB вместо неактивной VLESS-ноды Швеции", () => {
    const hero = resolveConnectHero({
      activeStatus: makeTunnelStatus({ state: "stopped" }),
      routes: [makeGbRoute()],
      hasUpstreamEnabled: false,
      currentCountry: "GB",
      vpnConflict: null,
      state: null,
    });
    expect(hero.heroTitle).toBe("Великобритания ISP");
    expect(hero.heroCountry).toBe("GB");
    expect(hero.heroTitle).not.toContain("Швеция");
  });

  it("resolveConnectHero не показывает зелёное «Соединение защищено» при паузе / ошибке / санкционной стране", () => {
    const pausedHero = resolveConnectHero({
      activeStatus: makeTunnelStatus({ state: "running", active_backend: "tun_gated", tun_elevated: true }),
      routes: [],
      hasUpstreamEnabled: false,
      currentCountry: "SE",
      vpnConflict: null,
      state: { blocked_providers: ["anthropic"] } as AppStateData,
    });
    expect(pausedHero.heroSub).not.toContain("Соединение защищено");
    expect(pausedHero.heroBadgeTone).toBe("warn");

    const irHero = resolveConnectHero({
      activeStatus: makeTunnelStatus({ state: "running", active_backend: "tun_gated", tun_elevated: true }),
      routes: [],
      hasUpstreamEnabled: false,
      currentCountry: "IR",
      vpnConflict: null,
      state: null,
    });
    expect(irHero.heroSub).not.toContain("Соединение защищено");
    expect(irHero.heroBadgeTone).toBe("danger");
  });

  it("TunnelStatusBanners скрывает «(с правами)», когда tun_elevated уже true или ошибка не про UAC", () => {
    const elevated = makeTunnelStatus({
      state: "running",
      tunnel_mode: "full_vpn_except_ru",
      active_backend: "mixed_port_sidecar",
      tun_elevated: true,
      last_error: "THIRD_PARTY_VPN_BLOCKING:V2BOX Pro",
    });
    const htmlElevated = renderToStaticMarkup(
      createElement(TunnelStatusBanners, {
        status: elevated,
        osPlatform: "windows",
        retrying: false,
        onRetryTunnel: vi.fn(),
      }),
    );
    expect(htmlElevated).not.toContain("Повторить (с правами)");
    expect(htmlElevated).toContain("Повторить");
  });

  it("humanizeTunnelError убирает жаргон fail-closed из текстов ошибок", () => {
    const msg = humanizeTunnelError(
      "Защита fail-closed заблокировала запуск туннеля: Защита сети временно заблокировала запуск туннеля после смены IP",
      "windows",
    );
    expect(msg.toLowerCase()).not.toContain("fail-closed");
    expect(msg).toContain("Защита сети приостановила");
  });

  it("reconcilePreflightSteps перебивает протухший кэш BE / зелёный DNS живым IR и утечкой IPv6", () => {
    const cachedSteps = [
      {
        step: 1,
        id: "connection_exit",
        title: "Подключение и страна выхода",
        status: "ok" as const,
        summary: "Claude защищён, страна выхода: BE.",
        action_hint: null,
        auto_fixed: false,
      },
      {
        step: 2,
        id: "dns_webrtc",
        title: "Скрытие DNS и звонков браузера",
        status: "ok" as const,
        summary: "DNS, IPv6 и WebRTC/STUN защищены от утечки.",
        action_hint: null,
        auto_fixed: false,
      },
      {
        step: 3,
        id: "os_tz_locale",
        title: "Время и язык системы",
        status: "ok" as const,
        summary: "Часовой пояс совпадает.",
        action_hint: null,
        auto_fixed: false,
      },
    ];
    const liveAudit = {
      overall_status: "red",
      telemetry: { ip: "5.160.1.1", country_code: "IR", resolved_at: 1 },
      geo_result: { status: "critical", code: "SANCTIONED_COUNTRY", message: "IR", reason: null, guide_ref: null },
      checks: [
        { status: "critical", code: "IPV6_LEAK", message: "Обнаружена утечка IPv6!", reason: null, guide_ref: null },
      ],
    } as unknown as RiskReport;

    const reconciled = reconcilePreflightSteps(cachedSteps, {
      auditReport: liveAudit,
      countryCode: "IR",
      osTzSynced: false,
      osTzLabel: "Europe/Moscow",
    });

    expect(reconciled[0].status).toBe("blocked");
    expect(reconciled[0].summary).toContain("IR");
    expect(reconciled[0].summary).not.toContain("BE");
    expect(reconciled[1].status).toBe("blocked");
    expect(reconciled[1].summary).toContain("IPv6");
    expect(reconciled[2].status).toBe("warning");
    expect(reconciled[2].summary).toContain("Europe/Moscow");
  });

  it("ChecksV51Hero показывает единый счётчик замечаний, совпадающий с бейджем сайдбара (11-7=4)", () => {
    const html = renderToStaticMarkup(
      createElement(ChecksV51Hero, {
        items: [],
        busy: false,
        passed: 7,
        total: 11,
        failed: 3,
        remaining: 4,
        unknownCount: 1,
      }),
    );
    expect(html).toContain("Осталось замечаний: 4 (3 · не проверено: 1)");
  });

  it("OverviewRouteBanners скрывает «Закрепить этот адрес» при canPinCurrentIp=false (санкционный IP)", () => {
    const html = renderToStaticMarkup(
      createElement(OverviewRouteBanners, {
        hasActiveAlertWindow: false,
        alertActive: false,
        loading: false,
        auditError: null,
        killswitchFrozen: false,
        blockedProviders: ["anthropic"],
        blockedProviderNames: "Claude",
        unblocking: false,
        onUnblockProviders: vi.fn(),
        pinned: false,
        canPinCurrentIp: false,
        onPinCurrentIp: vi.fn(),
        updateInfo: null,
        onRetry: vi.fn(),
        onOpenUpdate: vi.fn(),
      }),
    );
    expect(html).not.toContain("Закрепить этот адрес");
  });

  it("splitLeadingCountryFlag и resolveTrayConnectionMeta убирают сырой emoji-флаг и выделяют ISO-код", () => {
    expect(splitLeadingCountryFlag("🇳🇱 Нидерланды")).toEqual({ code: "NL", label: "Нидерланды" });
    expect(splitLeadingCountryFlag("🇸🇪 Застава | Швеция")).toEqual({ code: "SE", label: "Застава | Швеция" });
    expect(splitLeadingCountryFlag("Без флага")).toEqual({ code: null, label: "Без флага" });

    const meta = resolveTrayConnectionMeta(
      makeTunnelStatus({ active_node: "🇸🇪 Застава | Швеция", nodes: [] }),
      DEFAULT_TRAY_STATE,
    );
    expect(meta.title).toBe("Застава | Швеция");
    expect(meta.countryCode).toBe("SE");
  });

  it("AccountsRiskSummaryCard убирает жаргон cooldown и двойной заголовок «Высокий», AntiKyc не дублирует заголовок", () => {
    const html = renderToStaticMarkup(
      createElement(AccountsRiskSummaryCard, {
        report: {
          score: 80,
          level: "high",
          factors: [
            {
              id: "asn_jump",
              source: "technical",
              label: "Прыжок ASN/страны < 4ч или активный cooldown",
              detail: "Смена страны",
              weight: 40,
              active: true,
              fix_target: "switch_route",
            },
          ],
          self_check: {
            bought_or_grey_account: false,
            virtual_sms_used: false,
            reseller_payment_used: false,
            multi_account_same_browser: false,
          },
          recommended_actions: [],
          evaluated_at: 1,
        },
        loading: false,
        backingUp: false,
        hideRing: true,
        onEmergencyBackup: vi.fn(),
      }),
    );
    expect(html).not.toContain("cooldown");
    expect(html).toContain("активная пауза после смены сети (+40)");
    expect(html).toContain("Нужна экстренная защита");
    expect(subscription.antiKyc.warning.startsWith(subscription.antiKyc.title)).toBe(false);
  });

  it("на Windows платформенные тексты не содержат Cmd+Q, Keychain и ~/.claude", () => {
    vi.stubGlobal("navigator", { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" });
    expect(coverage.statusSub.configured).not.toContain("Cmd+Q");
    expect(coverage.statusSub.configured).toContain("Alt+F4");
    expect(coverage.steps.antigravity.launch.text).not.toContain("Cmd+Q");
    expect(guides.vps.pitchText).not.toContain("Cmd+Q");
    expect(sosCopy.persona.step1Desc).not.toContain("~/.claude");
    expect(sosCopy.persona.step1Desc).toContain("%USERPROFILE%\\.claude");
    expect(sosCopy.banned.causes.join(" ")).not.toContain("Cmd+Q");
    expect(backup.profiles.scopeBadges.join(" ")).not.toContain("Keychain");
    expect(backup.profiles.scopeSteps.join(" ")).not.toContain("Keychain");
    expect(EX_TEXTS.claudeMultiAccount.text).not.toContain("Keychain");
  });
});
