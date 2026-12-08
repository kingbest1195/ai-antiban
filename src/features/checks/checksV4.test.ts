import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { CheckResult, RiskReport } from "../../types";
import { PreFlightHeroCard } from "./PreFlightHeroCard";
import { ChecksV4Screen } from "./ChecksV4Screen";

describe("PreFlightHeroCard & ChecksV4Screen", () => {
  it("renders PreFlightHeroCard with calm explanation, shimmer while auto-checking, and staggered steps", () => {
    const html = renderToStaticMarkup(createElement(PreFlightHeroCard, {}));

    expect(html).toContain('data-testid="preflight-hero-card"');
    expect(html).toContain("Зелёный свет перед запуском Claude");
    expect(html).toContain(
      "Сеть проверяется автоматически в фоне. Здесь можно за 1 клик сразу исправить найденные проблемы перед важной сессией — и откатить обратно.",
    );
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
    const na = (): CheckResult => ({
      status: "unknown",
      code: "CHECK_NA",
      message: "Не применимо",
      reason: "not_applicable",
    });
    const checks = Array.from({ length: 14 }, (_, i) => (i === 8 || i === 12 ? na() : ok(`C${i}`)));
    const report: RiskReport = {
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
      applicable_count: 12,
    };

    const html = renderToStaticMarkup(
      createElement(ChecksV4Screen, {
        report,
        partial: null,
        auditError: null,
        startupPending: false,
        provider: "anthropic",
        state: null,
        rechecking: false,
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

    expect(html).toContain("12 из 12");
    expect(html).toContain("12 пройдены");
    expect(html).not.toContain("13 пройдены");
    expect(html).not.toContain("14 пройдены");
    // Green badge inside passedGroup shows 12, not 13 or 14
    const passedIdx = html.indexOf("zs-checks-v4__passed");
    expect(passedIdx).toBeGreaterThan(-1);
    const passedBlock = html.slice(passedIdx, passedIdx + 1600);
    expect(passedBlock).toContain(">12<");
    expect(passedBlock).not.toContain(">13<");
    expect(passedBlock).not.toContain(">14<");
  });
});
