import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { CheckResult, RiskReport } from "../../types";
import type { PreflightReport } from "../../utils/api/preflight";
import { EX_TEXTS } from "../../shared/copy/ru/exTexts";

const tauriMocks = vi.hoisted(() => ({
  isTauri: vi.fn(() => false),
  invoke: vi.fn(async () => null as unknown),
}));

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: tauriMocks.isTauri,
  invoke: tauriMocks.invoke,
}));

import { PreFlightHeroCard } from "./PreFlightHeroCard";
import { ChecksV4Screen } from "./ChecksV4Screen";

describe("PreFlightHeroCard и ChecksV4Screen", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    tauriMocks.isTauri.mockReturnValue(false);
    tauriMocks.invoke.mockReset();
  });

  it("renders PreFlightHeroCard with calm explanation, shimmer while auto-checking, and staggered steps", () => {
    const html = renderToStaticMarkup(createElement(PreFlightHeroCard, {}));

    expect(html).toContain('data-testid="preflight-hero-card"');
    expect(html).toContain("Зелёный свет перед запуском Claude");
    expect(html).toContain("za-shimmer");
    expect(html).toContain("zs-preflight__step--stagger");
    expect(html).toContain("Проверяем…");
  });

  it("renders ChecksV4Screen with shimmer and staggered busy rows when rechecking is true", () => {
    const html = renderToStaticMarkup(
      createElement(ChecksV4Screen, {
        report: null,
        partial: null,
        auditError: null,
        startupPending: false,
        provider: "anthropic",
        state: null,
        rechecking: true,
        showCoverage: false,
        onToast: vi.fn(),
        onNavigateToGuide: vi.fn(),
        onSimulate: vi.fn(),
        onPinCurrentIp: vi.fn(),
        onSyncTimezone: vi.fn(),
        onOpenCrashTest: vi.fn(),
        onRecheck: vi.fn(),
      }),
    );

    expect(html).toContain("za-shimmer");
    expect(html).toContain("zs-checks-v4__rows--busy");
    expect(html).toContain("Проверяем…");
  });

  it("matches passed badge count (✓ 12) with counts.ok and 12 из 12 when 2 checks are not_applicable", () => {
    const ok = (code = "OK"): CheckResult => ({ status: "ok", code, message: "ok" });
    const na = (): CheckResult => ({ status: "unknown", code: "CHECK_NA", message: "Не применимо", reason: "not_applicable" });
    const checks = Array.from({ length: 14 }, (_, i) => (i === 8 || i === 12 ? na() : ok(`C${i}`)));
    const report: RiskReport = {
      provider: "anthropic", overall_status: "green", trust_score: 100,
      telemetry: { ip: "1.1.1.1", country_code: "NL", resolved_at: 1 },
      geo_result: checks[0], pinning_result: checks[1], travel_result: checks[2], dnsbl_result: checks[3],
      dnsbl_clean_count: "", asn_result: checks[4], ipv6_result: checks[5], timezone_result: checks[7],
      checks, applicable_count: 12,
    };

    const html = renderToStaticMarkup(
      createElement(ChecksV4Screen, {
        report, partial: null, auditError: null, startupPending: false, provider: "anthropic", state: null,
        rechecking: false, showCoverage: false, onToast: vi.fn(), onNavigateToGuide: vi.fn(),
        onSimulate: vi.fn(), onPinCurrentIp: vi.fn(), onSyncTimezone: vi.fn(), onOpenCrashTest: vi.fn(), onRecheck: vi.fn(),
      }),
    );
    expect(html).toContain("12 из 12");
    expect(html).toContain("12 пройдены");
    expect(html).toContain("za5-hero za5-ton is-nite");
    expect(html).toContain("za5-cks");
    expect(html).toContain("za5-ck");
    expect(html).toContain("za5-sheet");
    expect(html).toContain("za-flag");
    expect(html).toContain("zs-checks-v4__svc-seg");
    expect(html).toContain('role="radiogroup"');
  });

  it("PreFlightHeroCard оставляет чистый спокойный «Готово к работе» без кнопки «Поделиться» и дубля пилюль сервисов", () => {
    const okReport: PreflightReport = {
      target: "claude", checked_at: 1, duration_ms: 120, green_light: true, auto_fix_applied: false, can_rollback: false,
      steps: [
        { step: 1, id: "connection_exit", title: "Подключение", status: "ok", summary: "Ок", auto_fixed: false },
        { step: 2, id: "dns_webrtc", title: "DNS", status: "ok", summary: "Ок", auto_fixed: false },
        { step: 3, id: "os_tz_locale", title: "Часовой пояс", status: "ok", summary: "Ок", auto_fixed: false },
        { step: 4, id: "vpn_conflict", title: "VPN", status: "ok", summary: "Ок", auto_fixed: false },
        { step: 5, id: "client_privacy", title: "Приватность", status: "ok", summary: "Ок", auto_fixed: false },
      ],
    };

    const okHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, { initialReport: okReport }),
    );
    expect(okHtml).toContain("Готово к работе");
    expect(okHtml).not.toContain("Зелёный свет — можно входить и работать");
    expect(okHtml).toContain("zs-row__icon--ok");
    expect(okHtml).not.toContain("za-step__mark");
    expect(okHtml).not.toContain("za-svc");
    expect(okHtml).not.toContain("Уровень защиты:");
    expect(okHtml).not.toContain("97/100");
    expect(okHtml).not.toContain('data-testid="survival-meta"');
    expect(okHtml).not.toContain('data-testid="survival-card-share-btn"');
    expect(okHtml).not.toContain("Поделиться");
    expect(okHtml).not.toContain("zs-badge--warn");
    expect(okHtml).not.toContain("zs-badge--danger");
    expect(okHtml).not.toContain("Карточка PNG");
    expect(okHtml).not.toContain("Проверить снова");

    const warnReport: PreflightReport = {
      ...okReport,
      steps: okReport.steps.map((s, i) => (i === 2 ? { ...s, status: "warning" } : s)),
    };
    const warnHtml = renderToStaticMarkup(createElement(PreFlightHeroCard, { initialReport: warnReport }));
    expect(warnHtml).not.toContain("Можно запускать · есть замечания");
    expect(warnHtml).toContain("Исправить всё в 1 клик");
    expect(warnHtml).toContain("zs-row__icon--warn");
    expect(warnHtml).not.toContain("Поделиться");

    const blockedReport: PreflightReport = {
      ...okReport,
      green_light: false,
      steps: okReport.steps.map((s, i) => (i === 3 ? { ...s, status: "blocked" } : s)),
    };
    const blockedHtml = renderToStaticMarkup(createElement(PreFlightHeroCard, { initialReport: blockedReport }));
    expect(blockedHtml).toContain("zs-row__icon--danger");
    expect(blockedHtml).toContain("zs-badge--danger");
    expect(blockedHtml).toContain("Заблокировано");
  });

  it("F8: EX_TEXTS.silence содержит «Добавлю 8 параметров»", () => {
    expect(EX_TEXTS.silence.text).toContain("Добавлю 8 параметров");
    expect(EX_TEXTS.silence.text).not.toContain("6 строк");
  });

  it("Wave 4C: getSurvivalSummary() кормит GuardBridge/диагностику и не дублирует trustScore в PreFlightHeroCard", async () => {
    const { getSurvivalSummary } = await import("../../utils/api/preflight");
    const summary = await getSurvivalSummary();
    expect(typeof summary.last_xray_score).toBe("number");
    expect(typeof summary.zero_leak_streak_days).toBe("number");

    const okHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: {
          target: "claude", checked_at: 1, duration_ms: 100, green_light: true, auto_fix_applied: false, can_rollback: false,
          steps: [{ step: 1, id: "connection_exit", title: "Подключение", status: "ok", summary: "Ок", auto_fixed: false }],
        },
      }),
    );
    expect(okHtml).not.toContain(`${summary.zero_leak_streak_days} дн.`);
    expect(okHtml).not.toContain("Доверие к адресу");
  });

  it("v5.1.4: PreFlightHeroCard показывает warning на vpn_conflict при стороннем singbox_tun/v2rayN и не ломает собственный FullVPN / «Через ваш VPN»", () => {
    const baseReport: PreflightReport = {
      target: "claude", checked_at: 1, duration_ms: 90, green_light: true, auto_fix_applied: false, can_rollback: false,
      steps: [
        { step: 1, id: "connection_exit", title: "Подключение", status: "ok", summary: "Ок", auto_fixed: false },
        { step: 2, id: "dns_webrtc", title: "DNS", status: "ok", summary: "Ок", auto_fixed: false },
        { step: 3, id: "os_tz_locale", title: "Время", status: "ok", summary: "Ок", auto_fixed: false },
        {
          step: 4,
          id: "vpn_conflict",
          title: "Конфликт других VPN / прокси",
          status: "ok",
          summary: "Конфликтующих сторонних VPN и прокси-хвостов не обнаружено.",
          auto_fixed: false,
        },
        { step: 5, id: "client_privacy", title: "Приватность", status: "ok", summary: "Ок", auto_fixed: false },
      ],
    };

    const conflictHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: baseReport,
        liveVpnConflict: "singbox_tun",
        ownFullVpnActive: false,
      }),
    );
    expect(conflictHtml).not.toContain("Конфликтующих сторонних VPN и прокси-хвостов не обнаружено.");
    expect(conflictHtml).toContain("singbox_tun");
    expect(conflictHtml).toContain("zs-row__icon--warn");
    expect(conflictHtml).toContain("Внимание");
    expect(conflictHtml).not.toContain("Готово к работе");

    const ownFullHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: baseReport,
        liveVpnConflict: "singbox_tun",
        ownFullVpnActive: true,
      }),
    );
    expect(ownFullHtml).toContain("Готово к работе");
    expect(ownFullHtml).not.toContain("zs-row__icon--warn");

    const directVpnReport: PreflightReport = {
      ...baseReport,
      steps: baseReport.steps.map((s) =>
        s.id === "vpn_conflict" ? { ...s, summary: "Работает через ваш VPN — конфликтов нет." } : s,
      ),
    };
    const directVpnHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {
        initialReport: directVpnReport,
        liveVpnConflict: "singbox_tun",
        ownFullVpnActive: false,
      }),
    );
    expect(directVpnHtml).toContain("Готово к работе");
    expect(directVpnHtml).toContain("Работает через ваш VPN — конфликтов нет.");
  });
});
