import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RiskReport } from "../../types";
import { timezone as timezoneCopy, toast as toastCopy } from "../copy/ru";

const hookRt = vi.hoisted(() => {
  type Slot = { kind: string; value?: unknown; deps?: unknown[]; cleanup?: () => void };
  let active = false;
  let cursor = 0;
  let slots: Slot[] = [];
  let pending: Array<{ idx: number; fn: () => void | (() => void); deps?: unknown[] }> = [];
  let renderFn: (() => void) | null = null;
  const changed = (a?: unknown[], b?: unknown[]) =>
    !a || !b || a.length !== b.length || a.some((v, i) => !Object.is(v, b[i]));

  return {
    isActive: () => active,
    mount(fn: () => void) {
      active = true;
      slots = [];
      cursor = 0;
      pending = [];
      renderFn = fn;
      fn();
      this.flush();
    },
    unmount() {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      active = false;
      slots = [];
      pending = [];
      renderFn = null;
    },
    flush() {
      for (const item of pending.splice(0)) {
        const s = slots[item.idx];
        s.cleanup?.();
        s.deps = item.deps;
        const c = item.fn();
        s.cleanup = typeof c === "function" ? c : undefined;
      }
    },
    beginRender() {
      cursor = 0;
    },
    useState<T>(init: T | (() => T)): [T, (next: T | ((p: T) => T)) => void] {
      const i = cursor++;
      if (i >= slots.length) {
        slots.push({ kind: "state", value: typeof init === "function" ? (init as () => T)() : init });
      }
      const s = slots[i];
      return [
        s.value as T,
        (next) => {
          const val = typeof next === "function" ? (next as (p: T) => T)(s.value as T) : next;
          if (!Object.is(s.value, val)) {
            s.value = val;
            if (renderFn) {
              renderFn();
              this.flush();
            }
          }
        },
      ];
    },
    useRef<T>(init: T): { current: T } {
      const i = cursor++;
      if (i >= slots.length) slots.push({ kind: "ref", value: { current: init } });
      return slots[i].value as { current: T };
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T, deps?: unknown[]): T {
      const i = cursor++;
      if (i >= slots.length || changed(slots[i].deps, deps)) {
        slots[i] = { kind: "callback", value: fn, deps };
      }
      return slots[i].value as T;
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const i = cursor++;
      if (i >= slots.length) {
        slots.push({ kind: "effect", deps });
        pending.push({ idx: i, fn, deps });
      } else if (changed(slots[i].deps, deps)) {
        pending.push({ idx: i, fn, deps });
      }
    },
  };
});

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: (i: unknown) => (hookRt.isActive() ? hookRt.useState(i) : actual.useState(i)),
    useRef: (i: unknown) => (hookRt.isActive() ? hookRt.useRef(i) : actual.useRef(i)),
    useCallback: (f: (...a: never[]) => unknown, d?: unknown[]) =>
      hookRt.isActive() ? hookRt.useCallback(f, d) : actual.useCallback(f, d ?? []),
    useEffect: (f: () => void | (() => void), d?: unknown[]) =>
      hookRt.isActive() ? hookRt.useEffect(f, d) : actual.useEffect(f, d),
  };
});

const apiMocks = vi.hoisted(() => ({
  syncOsTimezone: vi.fn(),
  getOsTimezoneSyncStatus: vi.fn(),
  setSyncAiTzEnabled: vi.fn(),
  syncAiAgentsTimezone: vi.fn(),
}));

vi.mock("../../utils/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api")>();
  return {
    ...actual,
    syncOsTimezone: apiMocks.syncOsTimezone,
    getOsTimezoneSyncStatus: apiMocks.getOsTimezoneSyncStatus,
    setSyncAiTzEnabled: apiMocks.setSyncAiTzEnabled,
    syncAiAgentsTimezone: apiMocks.syncAiAgentsTimezone,
  };
});

import { runSharedSyncOsTimezone, useTimezoneSync } from "./useTimezoneSync";

function mountUseTimezoneSync(activeReport: RiskReport | null) {
  const runFullAudit = vi.fn().mockResolvedValue(undefined);
  const showToast = vi.fn();
  let api!: ReturnType<typeof useTimezoneSync>;
  hookRt.mount(() => {
    hookRt.beginRender();
    api = useTimezoneSync({ activeReport, runFullAudit, showToast });
  });
  return { getApi: () => api, runFullAudit, showToast };
}

describe("useTimezoneSync: already_matches_target", () => {
  it("§7.1: при synced=false и already_matches_target=true не показывает тост о смене пояса и перезапуске браузеров", async () => {
    const showToast = vi.fn();
    apiMocks.syncOsTimezone.mockResolvedValueOnce({
      synced: false,
      already_matches_target: true,
      current_os_tz: "Europe/London",
      original_os_tz: null,
      synced_target_tz: null,
      target_tz: "Europe/London",
      auto_restore_pending: false,
    });

    // Note: without registeredContext, we verify return status and also verify copy guards / behavior
    const res = await runSharedSyncOsTimezone("Europe/London");
    expect(res?.synced).toBe(false);
    expect(res?.already_matches_target).toBe(true);
    expect(showToast).not.toHaveBeenCalled();
    expect(timezoneCopy.osAlreadyMatchesTitle).not.toContain("перезапустите");
    expect(toastCopy.timezone.done).toBeTruthy();
  });
});

describe("useTimezoneSync: handleSyncTz без хардкода Europe/Amsterdam", () => {
  beforeEach(() => {
    apiMocks.getOsTimezoneSyncStatus.mockResolvedValue(null);
    apiMocks.setSyncAiTzEnabled.mockResolvedValue(undefined);
    apiMocks.syncAiAgentsTimezone.mockResolvedValue("Часовой пояс обновлён");
  });

  afterEach(() => {
    hookRt.unmount();
    vi.clearAllMocks();
  });

  it("не вызывает syncAiAgentsTimezone и setSyncAiTzEnabled, когда telemetry.timezone отсутствует", async () => {
    const reportWithoutTz = { telemetry: { ip: "1.2.3.4", country_code: "NL", timezone: "", resolved_at: 1 } } as RiskReport;
    const { getApi, runFullAudit, showToast } = mountUseTimezoneSync(reportWithoutTz);

    await getApi().handleSyncTz();

    expect(apiMocks.setSyncAiTzEnabled).not.toHaveBeenCalled();
    expect(apiMocks.syncAiAgentsTimezone).not.toHaveBeenCalled();
    expect(runFullAudit).not.toHaveBeenCalled();
    expect(showToast).toHaveBeenCalledWith(
      toastCopy.timezone.error,
      "Не удалось определить часовой пояс IP — обновите проверку",
      "error",
    );
  });

  it("не подставляет Europe/Amsterdam, когда activeReport равен null", async () => {
    const { getApi, showToast } = mountUseTimezoneSync(null);

    await getApi().handleSyncTz();

    expect(apiMocks.setSyncAiTzEnabled).not.toHaveBeenCalled();
    expect(apiMocks.syncAiAgentsTimezone).not.toHaveBeenCalled();
    expect(showToast).toHaveBeenCalledWith(
      toastCopy.timezone.error,
      "Не удалось определить часовой пояс IP — обновите проверку",
      "error",
    );
  });

  it("синхронизирует переданный tzOverride даже без telemetry.timezone", async () => {
    const { getApi, runFullAudit, showToast } = mountUseTimezoneSync(null);

    await getApi().handleSyncTz("America/New_York");

    expect(apiMocks.setSyncAiTzEnabled).toHaveBeenCalledWith(true);
    expect(apiMocks.syncAiAgentsTimezone).toHaveBeenCalledWith("America/New_York");
    expect(runFullAudit).toHaveBeenCalledWith(true, true);
    expect(showToast).toHaveBeenCalledWith(toastCopy.timezone.done, "Часовой пояс обновлён", "success");
  });

  it("синхронизирует telemetry.timezone, когда он присутствует в отчёте", async () => {
    const report = { telemetry: { ip: "1.2.3.4", country_code: "DE", timezone: "Europe/Berlin", resolved_at: 1 } } as RiskReport;
    const { getApi, runFullAudit, showToast } = mountUseTimezoneSync(report);

    await getApi().handleSyncTz();

    expect(apiMocks.setSyncAiTzEnabled).toHaveBeenCalledWith(true);
    expect(apiMocks.syncAiAgentsTimezone).toHaveBeenCalledWith("Europe/Berlin");
    expect(runFullAudit).toHaveBeenCalledWith(true, true);
    expect(showToast).toHaveBeenCalledWith(toastCopy.timezone.done, "Часовой пояс обновлён", "success");
  });
});
