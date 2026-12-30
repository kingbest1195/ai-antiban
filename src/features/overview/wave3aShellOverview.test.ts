import { describe, expect, it } from "vitest";
import { browserListSummary, cmdOrCtrlShortcut, isWindowsPlatform } from "../../shared/lib/platform";
import type { RiskReport } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import { countryInPrepositionalRu, stripLeadingCountryFlag } from "./countryGrammar";
import { buildOverviewHeroModel } from "./overviewHeroModel";
import { resolveUnifiedVerdict } from "./overviewVerdict";
import type { OverviewModel } from "./useOverviewModel";

function makeGreenReport(overrides: Partial<RiskReport> = {}): RiskReport {
  return {
    provider: "anthropic",
    overall_status: "green",
    trust_score: 96,
    telemetry: {
      ip: "185.20.30.40",
      country_code: "NL",
      timezone: "Europe/Amsterdam",
      isp: "HomeISP",
      resolved_at: 1,
    },
    checks: [
      { code: "ip_check", status: "ok", message: "OK" },
      { code: "dns_leak", status: "ok", message: "OK" },
    ],
    incomplete: false,
    ...overrides,
  } as RiskReport;
}

const baseModel: OverviewModel = {
  tone: "ok",
  hasRealIssues: false,
  dnsProbeExempt: false,
  isPaused: false,
} as OverviewModel;

describe("Wave 3A: countryGrammar", () => {
  it("strips leading Unicode regional-indicator flag emoji pairs", () => {
    expect(stripLeadingCountryFlag("🇺🇸 Застава | США")).toBe("Застава | США");
    expect(stripLeadingCountryFlag("🇳🇱  Amsterdam 01")).toBe("Amsterdam 01");
    expect(stripLeadingCountryFlag("Застава | Германия")).toBe("Застава | Германия");
    expect(stripLeadingCountryFlag("")).toBe("");
    expect(stripLeadingCountryFlag(null)).toBe("");
  });

  it("formats Russian prepositional country names correctly", () => {
    expect(countryInPrepositionalRu("RU", "Россия")).toBe("в России");
    expect(countryInPrepositionalRu("US", "Соединенные Штаты")).toBe("в США");
    expect(countryInPrepositionalRu("US", "Соединённые Штаты")).toBe("в США");
    expect(countryInPrepositionalRu("GB", "Великобритания")).toBe("в Великобритании");
    expect(countryInPrepositionalRu("DE", "Германия")).toBe("в Германии");
    expect(countryInPrepositionalRu("NL", "Нидерланды")).toBe("в Нидерландах");
    expect(countryInPrepositionalRu("FR", "Франция")).toBe("во Франции");
    expect(countryInPrepositionalRu("FI", "Финляндия")).toBe("в Финляндии");
    expect(countryInPrepositionalRu("IR", "Иран")).toBe("в Иране");
    expect(countryInPrepositionalRu("BY", "Беларусь")).toBe("в Беларуси");
    expect(countryInPrepositionalRu("UA", "Украина")).toBe("в Украине");
    expect(countryInPrepositionalRu("KZ", "Казахстан")).toBe("в Казахстане");
    expect(countryInPrepositionalRu("TR", "Турция")).toBe("в Турции");
    expect(countryInPrepositionalRu("PL", "Польша")).toBe("в Польше");
    expect(countryInPrepositionalRu("JP", "Япония")).toBe("в Японии");
    expect(countryInPrepositionalRu("SG", "Сингапур")).toBe("в Сингапуре");
    expect(countryInPrepositionalRu("CA", "Канада")).toBe("в Канаде");
    expect(countryInPrepositionalRu("SE", "Швеция")).toBe("в Швеции");
    expect(countryInPrepositionalRu("CH", "Швейцария")).toBe("в Швейцарии");
    expect(countryInPrepositionalRu("AT", "Австрия")).toBe("в Австрии");
    expect(countryInPrepositionalRu("ES", "Испания")).toBe("в Испании");
    expect(countryInPrepositionalRu("IT", "Италия")).toBe("в Италии");
    expect(countryInPrepositionalRu("CZ", "Чехия")).toBe("в Чехии");
    expect(countryInPrepositionalRu("EE", "Эстония")).toBe("в Эстонии");
    expect(countryInPrepositionalRu("LV", "Латвия")).toBe("в Латвии");
    expect(countryInPrepositionalRu("LT", "Литва")).toBe("в Литве");
    expect(countryInPrepositionalRu("NO", "Норвегия")).toBe("в Норвегии");
    expect(countryInPrepositionalRu("IE", "Ирландия")).toBe("в Ирландии");
    expect(countryInPrepositionalRu(null, "Атлантида")).toBe("в регионе «Атлантида»");
  });
});

describe("Wave 3A: Overview flag/IP truthfulness", () => {
  it("never pairs US tunnel node country with leaked RU IP", () => {
    const ruReport = makeGreenReport({
      overall_status: "red",
      trust_score: 0,
      telemetry: {
        ip: "178.141.244.213",
        country_code: "RU",
        timezone: "Europe/Moscow",
        isp: "RU ISP",
        resolved_at: 1,
      },
    });
    const tunnelStatus = {
      state: "running",
      tunnel_mode: "ai_only",
      active_node: "🇺🇸 Застава | США",
      nodes: [
        {
          id: "us-1",
          display_name: "🇺🇸 Застава | США",
          country_code: "US",
          exit_ip: "203.0.113.10",
        },
      ],
    } as unknown as TunnelStatusDto;

    const hero = buildOverviewHeroModel({
      model: { ...baseModel, tone: "danger", hasRealIssues: true },
      isPausedHero: false,
      sysproxyActive: true,
      state: null,
      activeReport: ruReport,
      currentIp: "178.141.244.213",
      countryName: "Россия (RU)",
      hideIpMode: false,
      tunnelStatus,
    });

    expect(hero.selectiveRoute?.ip).toBe("178.141.244.213");
    expect(hero.selectiveRoute?.countryLabel).toMatch(/Россия|RU/);
    expect(hero.selectiveRoute?.countryLabel).not.toMatch(/США|Соедин|US/);
    expect(hero.selectiveRoute?.routeLabel).toBe("Застава | США");
    expect(hero.selectiveRoute?.routeLabel).not.toContain("🇺🇸");
  });
});

describe("Wave 3A: platform helpers (Windows Ctrl+K / no Safari)", () => {
  it("returns Ctrl+K and omits Safari on Windows", () => {
    const winNav = { platform: "Win32", userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" };
    expect(isWindowsPlatform(winNav)).toBe(true);
    expect(cmdOrCtrlShortcut("K", winNav)).toBe("Ctrl+K");
    expect(browserListSummary(winNav)).not.toContain("Safari");
    expect(browserListSummary(winNav)).toContain("Chrome");
    expect(browserListSummary(winNav)).toContain("Edge");
  });

  it("returns ⌘K and includes Safari on macOS", () => {
    const macNav = { platform: "MacIntel", userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)" };
    expect(isWindowsPlatform(macNav)).toBe(false);
    expect(cmdOrCtrlShortcut("K", macNav)).toBe("⌘K");
    expect(browserListSummary(macNav)).toContain("Safari");
  });
});

describe("Wave 3A: overviewVerdict non-blocking incomplete", () => {
  it("allows healthy pinned-IP green Overview with only not_applicable checks to bypass yellow cooldown", () => {
    const report = makeGreenReport({
      incomplete: true,
      checks: [
        { code: "ip_check", status: "ok", message: "OK" },
        { code: "OS_LOCATION_NOT_APPLICABLE", status: "unknown", reason: "not_applicable", message: "N/A" },
        { code: "ipv6_check", status: "unknown", reason: "not_applicable", message: "N/A" },
      ],
    });

    const verdict = resolveUnifiedVerdict({
      sysproxyActive: true,
      killswitchFrozen: false,
      activeReport: report,
      countryCode: "NL",
      trustScore: 96,
      cooldownActive: true,
      isPinnedIpMatch: true,
      incomplete: true,
      modelTone: "ok",
      modelHasRealIssues: false,
    });

    expect(verdict.kind).toBe("on");
    expect(verdict.tone).toBe("ok");
  });

  it("treats OS_LOCATION_UNREADABLE (internal_error) as BLOCKING while OS_LOCATION_NOT_APPLICABLE (not_applicable) is non-blocking", () => {
    const blockingReport = makeGreenReport({
      incomplete: true,
      checks: [
        { code: "ip_check", status: "ok", message: "OK" },
        { code: "OS_LOCATION_UNREADABLE", status: "unknown", reason: "internal_error", message: "InternalError" },
      ],
    });
    const blockingVerdict = resolveUnifiedVerdict({
      sysproxyActive: true,
      killswitchFrozen: false,
      activeReport: blockingReport,
      countryCode: "NL",
      trustScore: 96,
      cooldownActive: true,
      isPinnedIpMatch: true,
      incomplete: true,
      modelTone: "ok",
      modelHasRealIssues: false,
    });
    expect(blockingVerdict.kind).toBe("cool");
    expect(blockingVerdict.tone).toBe("warn");

    const legacyNonBlockingReport = makeGreenReport({
      incomplete: true,
      checks: [
        { code: "ip_check", status: "ok", message: "OK" },
        { code: "os_location_not_applicable", status: "unknown", message: "N/A" },
      ],
    });
    const legacyNonBlockingVerdict = resolveUnifiedVerdict({
      sysproxyActive: true,
      killswitchFrozen: false,
      activeReport: legacyNonBlockingReport,
      countryCode: "NL",
      trustScore: 96,
      cooldownActive: true,
      isPinnedIpMatch: true,
      incomplete: true,
      modelTone: "ok",
      modelHasRealIssues: false,
    });
    expect(legacyNonBlockingVerdict.kind).toBe("on");
    expect(legacyNonBlockingVerdict.tone).toBe("ok");
  });

  it("keeps real incomplete / blocking unknown check strictly yellow", () => {
    const report = makeGreenReport({
      incomplete: true,
      checks: [
        { code: "ip_check", status: "ok", message: "OK" },
        { code: "dns_leak", status: "unknown", message: "timeout" },
      ],
    });

    const verdict = resolveUnifiedVerdict({
      sysproxyActive: true,
      killswitchFrozen: false,
      activeReport: report,
      countryCode: "NL",
      trustScore: 96,
      cooldownActive: true,
      isPinnedIpMatch: true,
      incomplete: true,
      modelTone: "ok",
      modelHasRealIssues: false,
    });

    expect(verdict.kind).toBe("cool");
    expect(verdict.tone).toBe("warn");
  });

  it("keeps sanctioned RU country strictly red even when everything else looks clean", () => {
    const report = makeGreenReport({
      overall_status: "green",
      trust_score: 96,
      telemetry: {
        ip: "178.141.244.213",
        country_code: "RU",
        timezone: "Europe/Moscow",
        isp: "RU ISP",
        resolved_at: 1,
      },
    });

    const verdict = resolveUnifiedVerdict({
      sysproxyActive: true,
      killswitchFrozen: false,
      activeReport: report,
      countryCode: "RU",
      trustScore: 96,
      isPinnedIpMatch: true,
      modelTone: "ok",
      modelHasRealIssues: false,
    });

    expect(verdict.kind).toBe("sanctioned");
    expect(verdict.tone).toBe("danger");
  });
});
