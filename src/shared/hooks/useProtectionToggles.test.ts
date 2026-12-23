import { afterEach, describe, expect, it, vi } from "vitest";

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
    useMemo<T>(f: () => T, deps: unknown[]) {
      const i = cursor++;
      if (i >= slots.length) {
        const value = f();
        slots.push({ kind: "memo", deps, value });
        return value;
      }
      const s = slots[i];
      if (changed(s.deps, deps)) {
        s.deps = deps;
        s.value = f();
      }
      return s.value as T;
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const i = cursor++;
      if (i >= slots.length) {
        slots.push({ kind: "effect" });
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
    useState: ((i: unknown) => (hookRt.isActive() ? hookRt.useState(i) : actual.useState(i))) as typeof actual.useState,
    useMemo: ((f: () => unknown, d: unknown[]) =>
      hookRt.isActive() ? hookRt.useMemo(f, d) : actual.useMemo(f, d)) as typeof actual.useMemo,
    useCallback: ((f: unknown, d: unknown[]) =>
      hookRt.isActive() ? hookRt.useMemo(() => f, d) : actual.useCallback(f as never, d)) as typeof actual.useCallback,
    useEffect: ((f: () => void | (() => void), d?: unknown[]) =>
      hookRt.isActive() ? hookRt.useEffect(f, d) : actual.useEffect(f, d)) as typeof actual.useEffect,
  };
});

const apiMocks = vi.hoisted(() => ({
  toggleSysproxy: vi.fn(async (_enable: boolean): Promise<boolean> => {
    throw new Error("ADMIN_AUTH_REQUIRED:Для включения системного прокси требуется пароль администратора macOS.");
  }),
  toggleSysproxyPrivileged: vi.fn(async () => true),
  getSysproxyStatus: vi.fn(async () => false),
  checkCliProtectionStatus: vi.fn(async () => true),
  getNetworkKillswitchStatus: vi.fn(async () => false),
}));

vi.mock("../../utils/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api")>();
  return {
    ...actual,
    toggleSysproxy: apiMocks.toggleSysproxy,
    toggleSysproxyPrivileged: apiMocks.toggleSysproxyPrivileged,
    getSysproxyStatus: apiMocks.getSysproxyStatus,
    checkCliProtectionStatus: apiMocks.checkCliProtectionStatus,
    getNetworkKillswitchStatus: apiMocks.getNetworkKillswitchStatus,
  };
});



import {
  BROWSER_RUNNING_WARNING_TITLE,
  TEMP_DNS_DEFERRED_TOAST_TITLE,
  getOsPacDeferredState,
  handleBrowserRunningWarning,
  setOsPacDeferredState,
  useProtectionToggles,
} from "./useProtectionToggles";

describe("useProtectionToggles ADMIN_AUTH_REQUIRED", () => {
  afterEach(() => {
    hookRt.unmount();
    setOsPacDeferredState(false);
    vi.clearAllMocks();
  });

  it("передаёт в тост кнопку «Разрешить с паролем», которая вызывает toggleSysproxyPrivileged и снимает adminAuthMessage", async () => {
    const showToast = vi.fn();
    const setSysproxyActive = vi.fn();
    let api!: ReturnType<typeof useProtectionToggles>;

    hookRt.mount(() => {
      hookRt.beginRender();
      api = useProtectionToggles({
        sysproxyActive: false,
        setSysproxyActive,
        showToast,
        startupPending: false,
      });
    });

    await api.handleToggleSysproxy();

    expect(api.protection.adminAuthMessage).toContain("требуется пароль администратора");
    expect(showToast).toHaveBeenCalledTimes(1);
    const [, desc, tone, action] = showToast.mock.calls[0];
    expect(desc).toContain("требуется пароль администратора");
    expect(tone).toBe("error");
    expect(action?.label).toBe("Разрешить с паролем");

    action.onClick();
    for (let i = 0; i < 6; i++) await Promise.resolve();
    expect(apiMocks.toggleSysproxyPrivileged).toHaveBeenCalledTimes(1);
    expect(setSysproxyActive).toHaveBeenCalledWith(true);
    expect(api.protection.adminAuthMessage).toBeNull();
  });

  it("при TEMP_DNS_DEFERRED не показывает «Защита выключена», выставляет osPacDeferred и сбрасывает при повторном включении", async () => {
    apiMocks.toggleSysproxy.mockRejectedValueOnce(
      new Error("TEMP_DNS_DEFERRED:Системный прокси (OS PAC) остаётся активным, пока VPN удерживает временный DNS."),
    );
    const showToast = vi.fn();
    const setSysproxyActive = vi.fn();
    let api!: ReturnType<typeof useProtectionToggles>;

    hookRt.mount(() => {
      hookRt.beginRender();
      api = useProtectionToggles({
        sysproxyActive: true,
        setSysproxyActive,
        showToast,
        startupPending: false,
      });
    });

    await api.handleToggleSysproxy();

    expect(api.osPacDeferred).toBe(true);
    expect(api.protection.osPacDeferred).toBe(true);
    expect(getOsPacDeferredState()).toBe(true);
    expect(showToast).toHaveBeenCalledTimes(1);
    const [title, desc, tone] = showToast.mock.calls[0];
    expect(title).toBe(TEMP_DNS_DEFERRED_TOAST_TITLE);
    expect(title).not.toContain("Защита выключена");
    expect(desc).toContain("остаётся активным");
    expect(tone).toBe("warning");

    // Повторное включение защиты сбрасывает osPacDeferred
    apiMocks.toggleSysproxy.mockResolvedValueOnce(true);
    await api.handleToggleSysproxy();
    expect(getOsPacDeferredState()).toBe(false);
  });

  it("handleBrowserRunningWarning выводит честное предупреждение при Outcome::Skipped(\"browser_running\")", () => {
    const showToast = vi.fn();
    handleBrowserRunningWarning(showToast, "Chrome открыт — PAC снимется после перезапуска.");
    expect(showToast).toHaveBeenCalledWith(
      BROWSER_RUNNING_WARNING_TITLE,
      "Chrome открыт — PAC снимется после перезапуска.",
      "warning",
    );
  });

  it("F0.1: при DISABLE_ADMIN_AUTH в disableSysproxy и handleToggleSysproxy не вызывает toggleSysproxyPrivileged", async () => {
    apiMocks.toggleSysproxy.mockRejectedValue(
      new Error("DISABLE_ADMIN_AUTH:Система просит пароль для снятия прокси на защищённом интерфейсе."),
    );
    const showToast = vi.fn();
    const setSysproxyActive = vi.fn();
    let api!: ReturnType<typeof useProtectionToggles>;

    hookRt.mount(() => {
      hookRt.beginRender();
      api = useProtectionToggles({
        sysproxyActive: true,
        setSysproxyActive,
        showToast,
        startupPending: false,
      });
    });

    const ok = await api.protection.disableSysproxy();
    expect(ok).toBe(false);
    expect(apiMocks.toggleSysproxyPrivileged).not.toHaveBeenCalled();
    expect(api.protection.adminAuthMessage).toBeNull();
    expect(showToast).toHaveBeenCalledTimes(1);
    const [, desc1, tone1, action1] = showToast.mock.calls[0];
    expect(desc1).toContain("Нужны права для снятия прокси");
    expect(tone1).toBe("warning");
    expect(action1).toBeUndefined();

    showToast.mockClear();
    await api.handleToggleSysproxy();
    expect(apiMocks.toggleSysproxyPrivileged).not.toHaveBeenCalled();
    expect(api.protection.adminAuthMessage).toBeNull();
    expect(showToast).toHaveBeenCalledTimes(1);
    const [, desc2, tone2, action2] = showToast.mock.calls[0];
    expect(desc2).toContain("Нужны права для снятия прокси");
    expect(tone2).toBe("warning");
    expect(action2).toBeUndefined();
  });
});
