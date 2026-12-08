import { describe, expect, it, vi } from "vitest";
import type { ProviderId, RiskReport } from "../../types";

const hookRt = vi.hoisted(() => {
  type Slot = { kind: string; value?: unknown; deps?: unknown[]; cleanup?: () => void };
  let active = false;
  let cursor = 0;
  let slots: Slot[] = [];
  let pending: Array<{ idx: number; fn: () => void | (() => void); deps?: unknown[] }> = [];
  let onRender: (() => void) | null = null;
  const changed = (a?: unknown[], b?: unknown[]) =>
    !a || !b || a.length !== b.length || a.some((v, i) => !Object.is(v, b[i]));
  const flush = () => {
    for (const item of pending.splice(0)) {
      const s = slots[item.idx];
      s.cleanup?.();
      s.deps = item.deps;
      const c = item.fn();
      s.cleanup = typeof c === "function" ? c : undefined;
    }
  };
  return {
    mount(fn: () => void) {
      active = true;
      slots = [];
      cursor = 0;
      pending = [];
      onRender = fn;
      fn();
      flush();
    },
    unmount() {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      active = false;
      slots = [];
      pending = [];
      onRender = null;
    },
    beginRender() {
      cursor = 0;
    },
    useState<T>(init: T | (() => T)): [T, (next: T | ((p: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "state", value: typeof init === "function" ? (init as () => T)() : init });
      }
      const s = slots[idx];
      return [
        s.value as T,
        (next) => {
          const val = typeof next === "function" ? (next as (p: T) => T)(s.value as T) : next;
          if (!Object.is(s.value, val)) {
            s.value = val;
            if (active && onRender) {
              onRender();
              flush();
            }
          }
        },
      ];
    },
    useRef<T>(init: T): { current: T } {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: init } });
      return slots[idx].value as { current: T };
    },
    useMemo<T>(fn: () => T, deps?: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        const value = fn();
        slots.push({ kind: "memo", value, deps });
        return value;
      }
      const s = slots[idx];
      if (changed(s.deps, deps)) {
        s.value = fn();
        s.deps = deps;
      }
      return s.value as T;
    },
    useCallback<T extends (...a: never[]) => unknown>(fn: T): T {
      return fn;
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "effect", deps });
        pending.push({ idx, fn, deps });
      } else if (changed(slots[idx].deps, deps)) {
        pending.push({ idx, fn, deps });
      }
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: hookRt.useState,
    useRef: hookRt.useRef,
    useMemo: hookRt.useMemo,
    useCallback: hookRt.useCallback,
    useEffect: hookRt.useEffect,
  };
});

const apiMocks = vi.hoisted(() => ({
  auditImpl: null as ((provider: ProviderId, forceRefresh: boolean, runId?: string) => Promise<RiskReport>) | null,
  getGuardPauseStatus: vi.fn(async () => ({
    paused: false,
    mode: "none",
    gate: "open",
    manual_killswitch: false,
  })),
}));

vi.mock("../../utils/api", () => ({
  auditConnection: vi.fn((provider: ProviderId, forceRefresh: boolean, runId?: string) =>
    apiMocks.auditImpl ? apiMocks.auditImpl(provider, forceRefresh, runId) : Promise.reject(new Error("no mock")),
  ),
  fetchAppState: vi.fn(async () => ({
    auto_update_enabled: true,
    disabled_providers: [],
    blocked_providers: [],
    trusted_exceptions: {},
    session_allowed_providers: [],
    ip_history: {},
    strict_pinning_enabled: false,
  })),
  getCoverageSnapshot: vi.fn(async () => null),
  getGuardPauseStatus: apiMocks.getGuardPauseStatus,
  getRoutesSnapshot: vi.fn(async () => null),
  getStartupState: vi.fn(async () => ({ phase: "ready" })),
  getSysproxyStatus: vi.fn(async () => true),
  onAuditProgress: vi.fn(async () => () => {}),
  onAuditRefreshed: vi.fn(async () => () => {}),
  onGuardPauseStatusChanged: vi.fn(async () => () => {}),
  onStartupChanged: vi.fn(async () => () => {}),
  onSystemWake: vi.fn(async () => () => {}),
}));

import { useGatewayState } from "./useGatewayState";

function makeReport(provider: ProviderId, status: "green" | "yellow" | "red", ip: string): RiskReport {
  const ok = { code: "OK", status: "ok" as const, message: "ok" };
  return {
    provider,
    overall_status: status,
    trust_score: 100,
    telemetry: { ip, country_code: "NL", resolved_at: 1 },
    geo_result: ok,
    pinning_result: ok,
    travel_result: ok,
    dnsbl_result: ok,
    asn_result: ok,
    ipv6_result: ok,
    timezone_result: ok,
    dnsbl_clean_count: "3/3",
    checks: [ok],
    gateway_latency_ms: 15,
  };
}

describe("useGatewayState reactivity (B1B-6b)", () => {
  it("читает getGuardPauseStatus в sideReads, выставляет staleOnError при сбое и очищает при восстановлении", async () => {
    const prevWindow = globalThis.window;
    const prevDocument = globalThis.document;
    Object.defineProperty(globalThis, "window", { configurable: true, value: { addEventListener: vi.fn(), removeEventListener: vi.fn() } });
    Object.defineProperty(globalThis, "document", { configurable: true, value: { hidden: false, addEventListener: vi.fn(), removeEventListener: vi.fn() } });

    let shouldFailOpenai = true;
    apiMocks.auditImpl = async (p) => {
      if (shouldFailOpenai && p === "openai") throw new Error("vpn down");
      return makeReport(p, "green", "1.1.1.1");
    };

    const dismissByPrefix = vi.fn();
    try {
      let gw!: ReturnType<typeof useGatewayState>;
      hookRt.mount(() => {
        hookRt.beginRender();
        gw = useGatewayState({
          showToast: vi.fn(),
          dismissByPrefix,
          refreshGatewayStats: vi.fn(async () => {}),
        });
      });

      apiMocks.getGuardPauseStatus.mockClear();
      await gw.runFullAudit(true, true);
      expect(apiMocks.getGuardPauseStatus).toHaveBeenCalled();
      expect(gw.staleOnError.openai).toBe("audit_failed");
      expect(gw.staleOnError.anthropic).toBeUndefined();
      expect(dismissByPrefix).toHaveBeenCalledWith("audit-error");

      shouldFailOpenai = false;
      await gw.runProviderAudit("openai", true);
      expect(gw.staleOnError.openai).toBeUndefined();
    } finally {
      hookRt.unmount();
      apiMocks.auditImpl = null;
      Object.defineProperty(globalThis, "window", { configurable: true, value: prevWindow });
      Object.defineProperty(globalThis, "document", { configurable: true, value: prevDocument });
    }
  });
});
