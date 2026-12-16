import { describe, expect, it, vi } from "vitest";
import type { RiskReport } from "../../types";
import { buildOverviewAdviceItems } from "./overviewAdvice";

function baseInput(
  over: Partial<Parameters<typeof buildOverviewAdviceItems>[0]> = {},
): Parameters<typeof buildOverviewAdviceItems>[0] {
  return {
    osTzStatus: null,
    state: {
      pinned_ip: null,
      strict_pinning_enabled: false,
      ip_history: {},
      session_allowed_providers: [],
      blocked_providers: [],
      onboarding_v3_done: true,
    },
    activeReport: null,
    tone: "ok",
    sysproxyActive: true,
    startupPending: false,
    onSyncOsTimezone: vi.fn(),
    onOpenChecks: vi.fn(),
    ...over,
  };
}

describe("buildOverviewAdviceItems: защита от ложного конфликта часового пояса при старте", () => {
  it("не показывает совет о часовом поясе на холодном старте при неизвестном target_tz", () => {
    for (const target_tz of [null, undefined, "", "   "]) {
      const items = buildOverviewAdviceItems(
        baseInput({
          osTzStatus: {
            synced: false,
            already_matches_target: false,
            target_tz,
          },
        }),
      );
      expect(items.find((i) => i.id === "tz")).toBeUndefined();
    }
  });

  it("не показывает совет при startupPending=true, пока телеметрия выхода ещё не определена", () => {
    const items = buildOverviewAdviceItems(
      baseInput({
        startupPending: true,
        activeReport: null,
        osTzStatus: {
          synced: false,
          already_matches_target: false,
          target_tz: "America/New_York",
        },
      }),
    );
    expect(items.find((i) => i.id === "tz")).toBeUndefined();
  });

  it("показывает совет при известной другой целевой зоне после завершения старта", () => {
    const items = buildOverviewAdviceItems(
      baseInput({
        startupPending: false,
        activeReport: {
          telemetry: { ip: "198.51.100.1", country_code: "US", timezone: "America/New_York", resolved_at: 1 },
        } as unknown as RiskReport,
        osTzStatus: {
          synced: false,
          already_matches_target: false,
          target_tz: "America/New_York",
        },
      }),
    );
    const tzItem = items.find((i) => i.id === "tz");
    expect(tzItem).toBeDefined();
    expect(tzItem?.title).toBe("Часовой пояс не совпадает со страной");
  });

  it("не показывает совет при совпадении часового пояса ОС с целевой зоной или после синхронизации", () => {
    const alreadyMatched = buildOverviewAdviceItems(
      baseInput({
        osTzStatus: {
          synced: false,
          already_matches_target: true,
          target_tz: "Europe/Amsterdam",
        },
      }),
    );
    expect(alreadyMatched.find((i) => i.id === "tz")).toBeUndefined();

    const synced = buildOverviewAdviceItems(
      baseInput({
        osTzStatus: {
          synced: true,
          already_matches_target: false,
          target_tz: "Europe/Amsterdam",
        },
      }),
    );
    expect(synced.find((i) => i.id === "tz")).toBeUndefined();
  });
});
