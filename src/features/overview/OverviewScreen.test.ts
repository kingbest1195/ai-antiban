import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { CheckResult, CoverageSnapshot, RiskReport } from "../../types";
import { overview as copy, status as words, toast as toastCopy } from "../../shared/copy/ru";
import { checkCliProtectionStatus, toggleSysproxy, toggleSysproxyPrivileged } from "../../utils/api";
import { CoverageSection } from "../coverage/CoverageSection";
import { executeAllowSequence, OverviewScreen } from "./OverviewScreen";
import { buildOverviewAdviceItems, OverviewV4Screen } from "./OverviewV4Screen";
import type { OverviewScreenProps } from "./OverviewScreen";
import { ServiceRow } from "./ServiceRow";

const ok = (code: string): CheckResult => ({ status: "ok", code, message: "ok" });

function report(over: Partial<RiskReport> = {}): RiskReport {
  const checks = Array.from({ length: 13 }, (_, i) => ok(`C${i}`));
  return {
    provider: "anthropic",
    overall_status: "green",
    trust_score: 100,
    telemetry: { ip: "1.1.1.1", country_code: "NL", resolved_at: 1 },
    geo_result: checks[0],
    pinning_result: checks[1],
    travel_result: checks[2],
    dnsbl_result: checks[3],
    dnsbl_clean_count: "",
    asn_result: checks[4],
    ipv6_result: checks[5],
    timezone_result: checks[7],
    checks,
    ...over,
  };
}

const noop = () => {};

function baseProps(over: Partial<OverviewScreenProps> = {}): OverviewScreenProps {
  const active = report();
  return {
    reports: { anthropic: active, openai: report({ provider: "openai" }) },
    activeReport: active,
    state: {
      pinned_ip: null,
      strict_pinning_enabled: false,
      ip_history: {},
      session_allowed_providers: [],
      blocked_providers: [],
    },
    refreshing: false,
    auditError: null,
    currentIp: "1.1.1.1",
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
    ...over,
  };
}

describe("WP-4 & WP-5: OverviewScreen, CoverageSection и CLI sync", () => {
  it("при выключенной защите показывает нейтральное «Без защиты» вместо устаревших статусов провайдеров", () => {
    const html = renderToStaticMarkup(
      createElement(OverviewScreen, baseProps({ sysproxyActive: false, cliProtected: false })),
    );

    expect(html).toContain(copy.service.unprotected);
    expect(html).toContain(copy.service.unprotectedNote);
    expect(html).not.toContain(words.available);
    expect(html).not.toContain("zs-badge--danger");
  });

  it("держит «Браузеры» и «Десктопные приложения» раздельными строками внутри общей группы прокси", () => {
    const html = renderToStaticMarkup(createElement(OverviewScreen, baseProps()));

    expect(html).toContain("zs-linked-group");
    expect(html).toContain(copy.linkedProxy.label);
    expect(html).toContain(copy.browsers.title);
    expect(html).toContain(copy.desktopApps.title);
    expect(html).toContain(copy.editors.title);
    expect(html).toContain('class="zs-info-i"');
  });

  it("выключение и включение системного прокси синхронизирует статус CLI-защиты", async () => {
    await toggleSysproxy(false);
    expect(await checkCliProtectionStatus()).toBe(false);

    await toggleSysproxy(true);
    expect(await checkCliProtectionStatus()).toBe(true);

    await toggleSysproxy(false);
    await toggleSysproxyPrivileged();
    expect(await checkCliProtectionStatus()).toBe(true);
  });

  it("использует понятные тосты включения и выключения защиты", () => {
    expect(toastCopy.guard.onText).toContain("Браузеры, приложения, редакторы кода и терминал");
    expect(toastCopy.guard.offText).toContain("напрямую");
  });

  it("в CoverageSection показывает сворачиваемую расшифровку «Что значат статусы»", () => {
    const snapshot: CoverageSnapshot = {
      sysproxy_enabled: true,
      cli_protection_enabled: true,
      gateway_addr: "127.0.0.1:18080",
      pac_url: "http://127.0.0.1:18080/proxy.pac",
      generated_at_ms: 1,
      cli_mode: "ai_only",
      apps: [],
    };
    const html = renderToStaticMarkup(
      createElement(CoverageSection, { variant: "overview", initialSnapshot: snapshot }),
    );

    expect(html).toContain("Что значат статусы");
    expect(html).toContain("zs-cov__legend-toggle");
    expect(html).toContain('aria-expanded="false"');
  });

  it("для отключённого в Настройках провайдера показывает нейтральный статус «Мониторинг отключён» без ложной тревоги и CTA", () => {
    const redGemini = report({
      provider: "gemini",
      overall_status: "red",
      geo_result: { status: "critical", code: "GEMINI_GEO_BLOCKED", message: "blocked" },
    });
    const html = renderToStaticMarkup(
      createElement(
        OverviewScreen,
        baseProps({
          reports: { anthropic: report(), openai: report({ provider: "openai" }), gemini: redGemini },
          state: {
            pinned_ip: null,
            strict_pinning_enabled: false,
            ip_history: {},
            session_allowed_providers: [],
            blocked_providers: [],
            disabled_providers: ["gemini"],
          },
        }),
      ),
    );

    expect(html).toContain(copy.service.monitoringDisabled);
    expect(html).toContain(copy.service.monitoringDisabledNote);
    expect(html).not.toContain(words.blocked);
    expect(html).not.toContain(copy.service.forceAllow);
  });

  it("для жёлтых предупреждений мягко пишет «Есть замечания» без утверждения о блокировке", () => {
    const warnGpt = report({
      provider: "openai",
      overall_status: "yellow",
      asn_result: { status: "warning", code: "ASN_WARN", message: "shared pool" },
    });
    warnGpt.checks[4] = { status: "warning", code: "ASN_WARN", message: "shared pool" };

    const html = renderToStaticMarkup(
      createElement(
        OverviewScreen,
        baseProps({
          reports: { anthropic: report(), openai: warnGpt },
        }),
      ),
    );

    expect(html).toContain(copy.service.warnBadge);
    expect(html).toContain(copy.service.warnNote);
    expect(html).not.toContain(words.blocked);
  });

  it("executeAllowSequence ждёт завершения unblock строго перед вызовом allow", async () => {
    const order: string[] = [];
    let releaseUnblock!: () => void;
    const unblockGate = new Promise<void>((resolve) => {
      releaseUnblock = resolve;
    });

    const p = executeAllowSequence(
      "anthropic",
      true,
      async () => {
        order.push("unblock:start");
        await unblockGate;
        order.push("unblock:done");
      },
      async () => {
        order.push("allow:start");
        order.push("allow:done");
      },
    );

    await Promise.resolve();
    expect(order).toEqual(["unblock:start"]);
    releaseUnblock();
    await p;
    expect(order).toEqual(["unblock:start", "unblock:done", "allow:start", "allow:done"]);
  });

  it("копирайт «Разрешить принудительно» объясняет постоянное исключение для сервиса и текущего IP выхода", () => {
    expect(copy.service.forceHint).toContain("постоянное исключение");
    expect(copy.service.forceHint).toContain("Настройках");
    expect(copy.service.confirm.text("Claude")).toContain("Настройках");
  });

  it("§7.6: ServiceRow разделяет подписи для trusted_exception, session и pinned_travel без ложного исключения", () => {
    const trustedHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "openai", status: "allowed", allowReason: "trusted_exception" },
        report: report({ provider: "openai" }),
        state: null,
        blockedByUser: false,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(trustedHtml).toContain(copy.service.session);

    const sessionHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "openai", status: "allowed", allowReason: "session" },
        report: report({ provider: "openai" }),
        state: null,
        blockedByUser: false,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(sessionHtml).toContain(copy.service.sessionOnly);
    expect(sessionHtml).not.toContain("исключение в Настройках");

    const pinnedHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "anthropic", status: "allowed", allowReason: "pinned_travel" },
        report: report({ provider: "anthropic" }),
        state: null,
        blockedByUser: false,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(pinnedHtml).toContain(copy.service.pinnedTravel);
    expect(pinnedHtml).not.toContain("исключение в Настройках");
  });

  it("ServiceRow маскирует IPv4 и dash/dot PTR-токены в first.result.message при hideIpMode=true", () => {
    const ptrMessage =
      "Выход 185.220.101.5 через ip64-176-194-110.isp.net и ec2-54-12-34-56.compute-1.amazonaws.com (дата 2026-11-25)";
    const warnChecks = Array.from({ length: 14 }, (_, i) => ok(`C${i}`));
    warnChecks[0] = { status: "warning", code: "GEO_WARN", message: ptrMessage };
    const warnReport = report({
      provider: "openai",
      overall_status: "yellow",
      geo_result: warnChecks[0],
      checks: warnChecks,
    });

    const maskedHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "openai", status: "warn" },
        report: warnReport,
        state: null,
        blockedByUser: false,
        hideIpMode: true,
        defaultOpen: true,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(maskedHtml).not.toContain("185.220.101.5");
    expect(maskedHtml).not.toContain("64-176-194-110");
    expect(maskedHtml).not.toContain("54-12-34-56");
    expect(maskedHtml).toContain("•••.•••.•••.5");
    expect(maskedHtml).toContain("ip•••-•••-•••-110.isp.net");
    expect(maskedHtml).toContain("ec2-•••-•••-•••-56.compute-1.amazonaws.com");
    expect(maskedHtml).toContain("2026-11-25");

    const rawHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "openai", status: "warn" },
        report: warnReport,
        state: null,
        blockedByUser: false,
        hideIpMode: false,
        defaultOpen: true,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(rawHtml).toContain("185.220.101.5");
    expect(rawHtml).toContain("ip64-176-194-110.isp.net");
  });

  it("Баг #1: при неблокирующем warn показывает «Принять замечание» и спокойную подпись вместо «Разрешить принудительно»", () => {
    const warnReport = report({
      provider: "openai",
      overall_status: "yellow",
      asn_result: { status: "warning", code: "ASN_WARN", message: "shared pool" },
    });
    warnReport.checks[4] = { status: "warning", code: "ASN_WARN", message: "shared pool" };

    const warnHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "openai", status: "warn" },
        report: warnReport,
        state: null,
        blockedByUser: false,
        defaultOpen: true,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(warnHtml).toContain(copy.service.acceptWarn);
    expect(warnHtml).toContain(copy.service.warnAllowHint);
    expect(warnHtml).toContain(copy.service.fix);
    expect(warnHtml).not.toContain(copy.service.forceAllow);
    expect(warnHtml).not.toContain(copy.service.forceHint);

    const criticalReport = report({
      provider: "anthropic",
      overall_status: "red",
      geo_result: { status: "critical", code: "GEO_BLOCKED", message: "blocked" },
    });
    criticalReport.checks[0] = { status: "critical", code: "GEO_BLOCKED", message: "blocked" };

    const criticalHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "anthropic", status: "critical" },
        report: criticalReport,
        state: null,
        blockedByUser: false,
        defaultOpen: true,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(criticalHtml).toContain(copy.service.forceAllow);
    expect(criticalHtml).toContain(copy.service.forceHint);
    expect(criticalHtml).not.toContain(copy.service.acceptWarn);

    const blockedHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "openai", status: "warn" },
        report: warnReport,
        state: null,
        blockedByUser: true,
        defaultOpen: true,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(blockedHtml).toContain(copy.service.unblock);
    expect(blockedHtml).toContain(copy.service.unblockHint);
    expect(blockedHtml).not.toContain(copy.service.acceptWarn);
    expect(blockedHtml).not.toContain(copy.service.forceAllow);
  });

  it("ServiceRow по умолчанию раскрыт и показывает inline-кнопку «Разблокировать» при blockedByUser или status='critical'", () => {
    const criticalReport = report({
      provider: "anthropic",
      overall_status: "red",
      geo_result: { status: "critical", code: "GEO_BLOCKED", message: "blocked" },
    });
    criticalReport.checks[0] = { status: "critical", code: "GEO_BLOCKED", message: "blocked" };

    const blockedCollapsedHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "openai", status: "warn" },
        report: report({ provider: "openai" }),
        state: null,
        blockedByUser: true,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(blockedCollapsedHtml).toContain("Разблокировать");
    expect(blockedCollapsedHtml).toContain(copy.service.unblockHint);

    const criticalCollapsedHtml = renderToStaticMarkup(
      createElement(ServiceRow, {
        service: { id: "anthropic", status: "critical" },
        report: criticalReport,
        state: null,
        blockedByUser: false,
        onFix: noop,
        onAllow: noop,
      }),
    );
    expect(criticalCollapsedHtml).toContain("Разблокировать");
    expect(criticalCollapsedHtml).toContain(copy.service.forceHint);
  });

  it("OverviewV4Screen показывает баннер с именами заблокированных провайдеров и кнопкой «Разблокировать» (но не при killswitchFrozen)", () => {
    const html = renderToStaticMarkup(
      createElement(
        OverviewV4Screen,
        baseProps({
          state: {
            pinned_ip: null,
            strict_pinning_enabled: false,
            ip_history: {},
            session_allowed_providers: [],
            blocked_providers: ["anthropic", "openai"],
          },
        }),
      ),
    );
    expect(html).toContain("Claude");
    expect(html).toContain("ChatGPT");
    expect(html).toContain("Разблокировать");
    expect(html).toContain("на паузе");

    const frozenHtml = renderToStaticMarkup(
      createElement(
        OverviewV4Screen,
        baseProps({
          killswitchFrozen: true,
          state: {
            pinned_ip: null,
            strict_pinning_enabled: false,
            ip_history: {},
            session_allowed_providers: [],
            blocked_providers: ["anthropic"],
          },
        }),
      ),
    );
    expect(frozenHtml).not.toContain("Сервис Claude на паузе");
  });

  it("OverviewV4Screen и buildOverviewAdviceItems при model.tone === 'warn' никогда не показывают «Всё в порядке — Всё настроено»", () => {
    const warnCheck: CheckResult = {
      status: "warning",
      code: "DNS_LEAK_RISK",
      message: "DNS идёт через провайдера",
    };
    const yellowChecks = Array.from({ length: 13 }, (_, i) => (i === 6 ? warnCheck : ok(`C${i}`)));
    const yellowReport = report({
      overall_status: "yellow",
      checks: yellowChecks,
    });

    const items = buildOverviewAdviceItems({
      osTzStatus: { synced: true, already_matches_target: true },
      state: {
        pinned_ip: null,
        strict_pinning_enabled: false,
        ip_history: {},
        session_allowed_providers: [],
        blocked_providers: [],
        onboarding_v3_done: true,
      },
      activeReport: yellowReport,
      reports: { anthropic: yellowReport },
      tone: "warn",
      sysproxyActive: true,
      onSyncOsTimezone: noop,
      onOpenChecks: noop,
    });
    expect(items.length).toBeGreaterThan(0);
    expect(items[0].action).toBe("Открыть «Проверки»");

    const html = renderToStaticMarkup(
      createElement(
        OverviewV4Screen,
        baseProps({
          activeReport: yellowReport,
          reports: { anthropic: yellowReport },
          state: {
            pinned_ip: null,
            strict_pinning_enabled: false,
            ip_history: {},
            session_allowed_providers: [],
            blocked_providers: [],
            onboarding_v3_done: true,
          },
        }),
      ),
    );
    expect(html).toContain("Риск: есть замечания");
    expect(html).not.toContain("Всё в порядке");
    expect(html).not.toContain("Всё настроено");
    expect(html).toContain("Открыть «Проверки»");

    // Даже при incomplete без конкретных warn-строк (или !sysproxyActive) карточка «Советы» не показывает «Всё настроено»
    const clean14Checks = Array.from({ length: 14 }, (_, i) => ok(`C${i}`));
    const incompleteReport = report({ overall_status: "green", incomplete: true, checks: clean14Checks });
    const incompleteItems = buildOverviewAdviceItems({
      osTzStatus: { synced: true, already_matches_target: true },
      state: {
        pinned_ip: null,
        strict_pinning_enabled: false,
        ip_history: {},
        session_allowed_providers: [],
        blocked_providers: [],
        onboarding_v3_done: true,
      },
      activeReport: incompleteReport,
      tone: "warn",
      sysproxyActive: false,
      onSyncOsTimezone: noop,
      onOpenChecks: noop,
    });
    expect(incompleteItems.length).toBe(1);
    expect(incompleteItems[0].id).toBe("checks-attention");

    const offHtml = renderToStaticMarkup(
      createElement(
        OverviewV4Screen,
        baseProps({
          sysproxyActive: false,
          state: {
            pinned_ip: null,
            strict_pinning_enabled: false,
            ip_history: {},
            session_allowed_providers: [],
            blocked_providers: [],
            onboarding_v3_done: true,
          },
        }),
      ),
    );
    expect(offHtml).not.toContain("Всё в порядке");
    expect(offHtml).not.toContain("Всё настроено");
    expect(offHtml).toContain("Открыть «Проверки»");
  });
});
