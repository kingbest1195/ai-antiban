import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const tauriMocks = vi.hoisted(() => ({
  isTauri: true,
  call: vi.fn(),
}));

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };

  let active = false;
  let slots: Slot[] = [];
  let cursor = 0;

  function depsChanged(prev: unknown[] | undefined, next: unknown[] | undefined): boolean {
    if (!prev || !next) return true;
    if (prev.length !== next.length) return true;
    return prev.some((v, i) => !Object.is(v, next[i]));
  }

  return {
    isActive: () => active,
    reset() {
      active = true;
      slots = [];
      cursor = 0;
    },
    beginRender() {
      cursor = 0;
    },
    deactivate() {
      active = false;
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = typeof initial === "function" ? (initial as () => T)() : initial;
        slots.push({ kind: "state", value: val });
      }
      const slot = slots[idx] as Extract<Slot, { kind: "state" }>;
      return [
        slot.value as T,
        (next) => {
          slot.value = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
        },
      ];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: initial } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        const slot: Extract<Slot, { kind: "effect" }> = { kind: "effect", deps };
        slots.push(slot);
        const c = fn();
        slot.cleanup = typeof c === "function" ? c : undefined;
        return;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
      if (depsChanged(slot.deps, deps)) {
        slot.cleanup?.();
        slot.deps = deps;
        const c = fn();
        slot.cleanup = typeof c === "function" ? c : undefined;
      }
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T): T {
      return fn;
    },
  };
});

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)) as typeof actual.useState,
    useRef: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useRef(init) : actual.useRef(init)) as typeof actual.useRef,
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
    useCallback: ((fn: (...args: never[]) => unknown) =>
      hookRuntime.isActive() ? hookRuntime.useCallback(fn) : actual.useCallback(fn, [])) as typeof actual.useCallback,
  };
});

vi.mock("react-dom", async () => {
  const actual = await vi.importActual<typeof import("react-dom")>("react-dom");
  return {
    ...actual,
    createPortal: ((node: unknown) => node) as typeof actual.createPortal,
  };
});

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: () => tauriMocks.isTauri,
  invoke: (cmd: string, args?: Record<string, unknown>) =>
    args === undefined ? tauriMocks.call(cmd) : tauriMocks.call(cmd, args),
}));

import { pinCurrentIp, unblockProvider } from "../../utils/api/gateway";
import { resolveInterception } from "../../utils/api/interception";
import { CooldownOverrideModal } from "../components/CooldownOverrideModal";
import { useInterception } from "../hooks/useInterception";
import { usePinning } from "../hooks/usePinning";
import {
  COOLDOWN_OVERRIDE_COPY,
  formatRemainingCooldownRu,
  parseCooldownOverrideError,
} from "./cooldownOverride";

describe("4-hour ip_change_cooldown override helpers, API & modal", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    hookRuntime.deactivate();
    tauriMocks.isTauri = true;
    vi.stubGlobal("window", { setTimeout: vi.fn(() => 1), clearTimeout: vi.fn() });
    vi.stubGlobal("document", { body: {} });
  });

  it("parseCooldownOverrideError и formatRemainingCooldownRu корректно разбирают и форматируют ошибку", () => {
    expect(formatRemainingCooldownRu(13320)).toBe("3 ч 42 мин");
    expect(formatRemainingCooldownRu(14400)).toBe("4 ч");
    expect(formatRemainingCooldownRu(1800)).toBe("30 мин");
    expect(formatRemainingCooldownRu(45)).toBe("1 мин");
    expect(formatRemainingCooldownRu(0)).toBe("0 мин");

    expect(
      parseCooldownOverrideError(
        'COOLDOWN_OVERRIDE_REQUIRED:{"remaining_secs":13320,"reason":"unexpected_ip_change"}',
      ),
    ).toEqual({ remainingSecs: 13320, reason: "unexpected_ip_change" });

    expect(
      parseCooldownOverrideError(
        new Error('COOLDOWN_OVERRIDE_REQUIRED:{"remaining_secs":600,"reason":"safe_logout"}'),
      ),
    ).toEqual({ remainingSecs: 600, reason: "safe_logout" });

    expect(parseCooldownOverrideError("ordinary error")).toBeNull();
    expect(parseCooldownOverrideError("COOLDOWN_OVERRIDE_REQUIRED:{bad json")).toBeNull();
  });

  it("pinCurrentIp, unblockProvider и resolveInterception сохраняют обратную совместимость и передают confirmCooldownOverride=true", async () => {
    tauriMocks.call.mockResolvedValue(true);

    await pinCurrentIp("45.142.212.61", "anthropic");
    expect(tauriMocks.call).toHaveBeenLastCalledWith("pin_current_ip", {
      ip: "45.142.212.61",
      provider: "anthropic",
    });

    await pinCurrentIp("45.142.212.61", "anthropic", true);
    expect(tauriMocks.call).toHaveBeenLastCalledWith("pin_current_ip", {
      ip: "45.142.212.61",
      provider: "anthropic",
      confirmCooldownOverride: true,
    });

    await unblockProvider("anthropic");
    expect(tauriMocks.call).toHaveBeenLastCalledWith("unblock_provider_cmd", {
      provider: "anthropic",
    });

    await unblockProvider("anthropic", true);
    expect(tauriMocks.call).toHaveBeenLastCalledWith("unblock_provider_cmd", {
      provider: "anthropic",
      confirmCooldownOverride: true,
    });

    await resolveInterception("id-1", "AllowSession", "anthropic", "network", false);
    expect(tauriMocks.call).toHaveBeenLastCalledWith("resolve_interception", {
      id: "id-1",
      action: "AllowSession",
      provider: "anthropic",
      scope: "network",
      persistException: false,
    });

    await resolveInterception("id-1", "AllowSession", "anthropic", "network", false, true);
    expect(tauriMocks.call).toHaveBeenLastCalledWith("resolve_interception", {
      id: "id-1",
      action: "AllowSession",
      provider: "anthropic",
      scope: "network",
      persistException: false,
      confirmCooldownOverride: true,
    });
  });

  it("CooldownOverrideModal рендерит заголовок, тело и кнопки DS v4", () => {
    const html = renderToStaticMarkup(
      createElement(CooldownOverrideModal, {
        prompt: { remainingSecs: 13320, reason: "unexpected_ip_change" },
        onWait: vi.fn(),
        onConfirmOverride: vi.fn(),
      }),
    );

    expect(html).toContain(COOLDOWN_OVERRIDE_COPY.title);
    expect(html).toContain("IP сменился недавно — высокий риск бана Claude");
    expect(html).toContain(
      "Осталось подождать ~3 ч 42 мин из обязательной 4-часовой паузы. Мгновенный вход с нового IP часто приводит к блокировке аккаунта Anthropic.",
    );
    expect(html).toContain("Подождать (безопасно)");
    expect(html).toContain("Всё равно разрешить на свой риск");
    expect(html).toContain("zs-btn--primary");
    expect(html).toContain("zs-btn--danger");
  });

  it("usePinning и useInterception открывают cooldownPrompt при COOLDOWN_OVERRIDE_REQUIRED и повторяют вызов с confirmCooldownOverride=true", async () => {
    hookRuntime.reset();
    const showToast = vi.fn();
    const refreshState = vi.fn(async () => ({}) as never);
    const runFullAudit = vi.fn(async () => {});

    let pinning!: ReturnType<typeof usePinning>;
    const renderPinning = () => {
      hookRuntime.beginRender();
      pinning = usePinning({
        state: null,
        refreshState,
        runFullAudit,
        showToast,
        currentIp: "45.142.212.61",
      });
    };
    renderPinning();

    tauriMocks.call.mockRejectedValueOnce(
      'COOLDOWN_OVERRIDE_REQUIRED:{"remaining_secs":13320,"reason":"unexpected_ip_change"}',
    );
    await pinning.handlePinIp("45.142.212.61", "anthropic");
    renderPinning();
    expect(pinning.cooldownPrompt).toEqual({
      remainingSecs: 13320,
      reason: "unexpected_ip_change",
    });

    tauriMocks.call.mockResolvedValueOnce(undefined);
    await pinning.confirmCooldownOverride();
    renderPinning();
    expect(tauriMocks.call).toHaveBeenLastCalledWith("pin_current_ip", {
      ip: "45.142.212.61",
      provider: "anthropic",
      confirmCooldownOverride: true,
    });
    expect(pinning.cooldownPrompt).toBeNull();

    tauriMocks.call.mockRejectedValueOnce(
      'COOLDOWN_OVERRIDE_REQUIRED:{"remaining_secs":900,"reason":"unexpected_ip_change"}',
    );
    await pinning.handleUnblockProvider("anthropic");
    renderPinning();
    expect(pinning.cooldownPrompt?.remainingSecs).toBe(900);
    pinning.dismissCooldownOverride();
    renderPinning();
    expect(pinning.cooldownPrompt).toBeNull();

    hookRuntime.reset();
    let intercept!: ReturnType<typeof useInterception>;
    const renderIntercept = () => {
      hookRuntime.beginRender();
      intercept = useInterception({ showToast });
    };
    renderIntercept();
    intercept.setInterceptPayload({
      id: "alert-cd-1",
      provider: "anthropic",
      host: "claude.ai",
      report: null,
      ttl_seconds: 60,
      scope: "network",
      detected_at_ms: 1,
      phase: "ready",
    });
    renderIntercept();

    tauriMocks.call.mockRejectedValueOnce(
      'COOLDOWN_OVERRIDE_REQUIRED:{"remaining_secs":3600,"reason":"unexpected_ip_change"}',
    );
    await intercept.handleAllowInterception(false);
    renderIntercept();
    expect(intercept.cooldownPrompt).toEqual({
      remainingSecs: 3600,
      reason: "unexpected_ip_change",
    });

    tauriMocks.call.mockResolvedValueOnce(true);
    await intercept.confirmCooldownOverride();
    renderIntercept();
    expect(tauriMocks.call).toHaveBeenLastCalledWith("resolve_interception", {
      id: "alert-cd-1",
      action: "AllowSession",
      provider: "anthropic",
      scope: "network",
      persistException: false,
      confirmCooldownOverride: true,
    });
    expect(intercept.cooldownPrompt).toBeNull();
    expect(intercept.interceptPayload).toBeNull();
  });
});
