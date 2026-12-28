import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { EnrichedPayload, GuardPauseStatus, GuardRecoveredPayload, RiskInterceptPayload } from "../../types";

const listeners = vi.hoisted(() => new Map<string, Array<(event: { payload: unknown }) => void>>());

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "reducer"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };

  let slots: Slot[] = [];
  let cursor = 0;
  let pending: Array<{ idx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];
  let renderFn: (() => void) | null = null;
  let rerenderQueued = false;

  function depsChanged(prev: unknown[] | undefined, next: unknown[] | undefined): boolean {
    if (!prev || !next) return true;
    if (prev.length !== next.length) return true;
    for (let i = 0; i < prev.length; i++) {
      if (!Object.is(prev[i], next[i])) return true;
    }
    return false;
  }

  function scheduleRender() {
    if (!renderFn || rerenderQueued) return;
    rerenderQueued = true;
    try {
      while (rerenderQueued) {
        rerenderQueued = false;
        renderFn();
        flush();
      }
    } finally {
      rerenderQueued = false;
    }
  }

  function flush() {
    while (pending.length > 0) {
      const q = pending;
      pending = [];
      for (const item of q) {
        const slot = slots[item.idx] as Extract<Slot, { kind: "effect" }>;
        slot.cleanup?.();
        slot.deps = item.deps;
        const c = item.fn();
        slot.cleanup = typeof c === "function" ? c : undefined;
      }
    }
  }

  return {
    reset(fn: () => void) {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      slots = [];
      cursor = 0;
      pending = [];
      rerenderQueued = false;
      renderFn = fn;
    },
    beginRender() {
      cursor = 0;
    },
    flush,
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = typeof initial === "function" ? (initial as () => T)() : initial;
        slots.push({ kind: "state", value: val });
      }
      const slot = slots[idx] as Extract<Slot, { kind: "state" }>;
      const setState = (next: T | ((prev: T) => T)) => {
        const resolved = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
        if (!Object.is(slot.value, resolved)) {
          slot.value = resolved;
          scheduleRender();
        }
      };
      return [slot.value as T, setState];
    },
    useReducer<S, A>(reducer: (s: S, a: A) => S, initialArg: unknown, init?: (arg: unknown) => S): [S, (a: A) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = init ? init(initialArg) : (initialArg as S);
        slots.push({ kind: "reducer", value: val });
      }
      const slot = slots[idx] as Extract<Slot, { kind: "reducer" }>;
      const dispatch = (action: A) => {
        const next = reducer(slot.value as S, action);
        if (!Object.is(slot.value, next)) {
          slot.value = next;
          scheduleRender();
        }
      };
      return [slot.value as S, dispatch];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: initial } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "effect", deps: undefined });
        pending.push({ idx, fn, deps });
      } else {
        const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
        if (depsChanged(slot.deps, deps)) pending.push({ idx, fn, deps });
      }
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T, deps?: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "memo", deps, value: fn });
        return fn;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "memo" }>;
      if (depsChanged(slot.deps, deps)) {
        slot.deps = deps;
        slot.value = fn;
      }
      return slot.value as T;
    },
  };
});

const apiMocks = vi.hoisted(() => ({
  getGuardPauseStatus: vi.fn(async (): Promise<GuardPauseStatus> => ({
    paused: false,
    mode: "none",
    gate: "open",
    manual_killswitch: false,
  })),
  getHideIpMode: vi.fn(async () => true),
  hideAlertPopup: vi.fn(async () => {}),
  resolveInterception: vi.fn(async () => true),
  takePendingAlert: vi.fn(async (): Promise<RiskInterceptPayload | null> => null),
}));

vi.mock("react", () => ({
  useState: hookRuntime.useState.bind(hookRuntime),
  useReducer: hookRuntime.useReducer.bind(hookRuntime),
  useRef: hookRuntime.useRef.bind(hookRuntime),
  useEffect: hookRuntime.useEffect.bind(hookRuntime),
  useCallback: hookRuntime.useCallback.bind(hookRuntime),
}));

const dialogCapture = vi.hoisted(() => ({
  props: null as Record<string, unknown> | null,
  key: undefined as unknown,
  mounted: false,
  recoveryProps: null as Record<string, unknown> | null,
}));

const DialogStub = vi.hoisted(() => function DialogStub() { return null; });
const RecoveryStub = vi.hoisted(() => function RecoveryStub() { return null; });

const renderJsx = vi.hoisted(() => (type: unknown, props: Record<string, unknown>, key?: unknown) => {
  if (type === DialogStub) {
    dialogCapture.mounted = true;
    dialogCapture.props = props;
    dialogCapture.key = key;
    return null;
  }
  if (type === RecoveryStub) {
    dialogCapture.recoveryProps = props;
    return null;
  }
  if (typeof type === "function") type(props);
  return null;
});

vi.mock("react/jsx-runtime", () => ({
  jsx: renderJsx,
  jsxs: renderJsx,
  Fragment: "Fragment",
}));

vi.mock("react/jsx-dev-runtime", () => ({
  jsxDEV: renderJsx,
  Fragment: "Fragment",
}));

vi.mock("@tauri-apps/api/core", () => ({
  isTauri: () => true,
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async (event: string, cb: (e: { payload: unknown }) => void) => {
    const arr = listeners.get(event) ?? [];
    arr.push(cb);
    listeners.set(event, arr);
    return () => {
      listeners.set(event, (listeners.get(event) ?? []).filter((f) => f !== cb));
    };
  }),
}));

vi.mock("../../utils/api", () => ({
  MOCK_ALERT_DETECTED_EVENT: "mock-alert-detected",
  MOCK_ALERT_ENRICHED_EVENT: "mock-alert-enriched",
  getGuardPauseStatus: apiMocks.getGuardPauseStatus,
  getHideIpMode: apiMocks.getHideIpMode,
  hideAlertPopup: apiMocks.hideAlertPopup,
  resolveInterception: apiMocks.resolveInterception,
  takePendingAlert: apiMocks.takePendingAlert,
}));

vi.mock("../../ui", () => ({
  Banner: () => null,
  Button: () => null,
  Flag: () => null,
  Dialog: DialogStub,
  Skeleton: () => null,
}));

vi.mock("./RecoveryToastView", () => ({
  RecoveryToastView: RecoveryStub,
}));

vi.mock("./CheckoutAlertView", () => ({
  CheckoutAlertView: () => null,
}));

vi.mock("./alert.css", () => ({}));

// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { AlertWindow } from "./AlertWindow";
import { DETECTING_PRELOADER_TIMEOUT_MS, PRELOADER_EXIT_SAFETY_MS } from "./alertState";

const appCssRaw = readFileSync(new URL("../../App.css", import.meta.url), "utf8");
const alertCssRaw = readFileSync(new URL("./alert.css", import.meta.url), "utf8");

function emitEvent(name: string, payload: unknown) {
  for (const cb of listeners.get(name) ?? []) {
    cb({ payload });
  }
}

function makeDetecting(id = "a1"): RiskInterceptPayload {
  return {
    id,
    provider: "anthropic",
    host: "claude.ai",
    report: null,
    ttl_seconds: 60,
    scope: "network",
    detected_at_ms: 1,
    phase: "detecting",
  };
}

function mountAlertWindow() {
  const render = () => {
    dialogCapture.mounted = false;
    dialogCapture.props = null;
    dialogCapture.key = undefined;
    dialogCapture.recoveryProps = null;
    hookRuntime.beginRender();
    AlertWindow({ hideIpMode: true });
  };
  hookRuntime.reset(render);
  render();
  hookRuntime.flush();
  return render;
}

describe("AlertWindow F1/F3/F4 lifecycle", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    listeners.clear();
    dialogCapture.mounted = false;
    dialogCapture.props = null;
    dialogCapture.key = undefined;
    dialogCapture.recoveryProps = null;
    vi.clearAllMocks();
    (globalThis as unknown as { window: Record<string, unknown> }).window = {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    };
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("F3: detecting -> ready <= 5с не меняет dialogMountKey (даже при popup://shown) и не запускает уход", async () => {
    mountAlertWindow();
    await Promise.resolve();
    await Promise.resolve();

    emitEvent("interceptor://risk-detected", makeDetecting("a1"));
    expect(dialogCapture.mounted).toBe(true);
    const initialKey = dialogCapture.key;
    expect(dialogCapture.props?.className).toBe("za-pop");

    emitEvent("popup://shown", {});
    expect(dialogCapture.key).toBe(initialKey);

    vi.advanceTimersByTime(2000);
    const enriched: EnrichedPayload = {
      id: "a1",
      epoch: 1,
      phase: "ready",
      network_change: { old_ip: "1.1.1.1", new_ip: "5.5.5.5", new_country: "DE" },
    };
    emitEvent("interceptor://enriched", enriched);

    expect(dialogCapture.key).toBe(initialKey);
    expect(dialogCapture.props?.className).toBe("za-pop");

    // Событие detecting с другим id после ready не ломает и при detecting->ready со сменой id ключ стабилен.
    vi.advanceTimersByTime(6000);
    expect(apiMocks.hideAlertPopup).not.toHaveBeenCalled();
    expect(apiMocks.resolveInterception).not.toHaveBeenCalled();
  });

  it("F3: detecting > 5000ms включает zs-dialog--exiting и скрывает окно без решения по гейту; поздний ready открывает снова", async () => {
    mountAlertWindow();
    await Promise.resolve();
    await Promise.resolve();
    apiMocks.hideAlertPopup.mockClear();

    emitEvent("interceptor://risk-detected", makeDetecting("a1"));
    const firstKey = dialogCapture.key;

    vi.advanceTimersByTime(DETECTING_PRELOADER_TIMEOUT_MS - 1);
    expect(dialogCapture.props?.className).toBe("za-pop");
    expect(apiMocks.hideAlertPopup).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1);
    expect(dialogCapture.mounted).toBe(true);
    expect(dialogCapture.props?.className).toBe("za-pop zs-dialog--exiting");
    expect(apiMocks.hideAlertPopup).not.toHaveBeenCalled();

    // Завершение CSS-анимации zp-out скрывает окно визуально, не отправляя BlockUntilNetworkChange.
    const onAnimEnd = dialogCapture.props?.onAnimationEnd as (e: { target: unknown; currentTarget: unknown; animationName: string }) => void;
    const node = {};
    onAnimEnd({ target: node, currentTarget: node, animationName: "zp-out" });

    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(1);
    expect(apiMocks.resolveInterception).not.toHaveBeenCalled();
    expect(dialogCapture.mounted).toBe(false);

    // Поздний ready после скрытия по таймауту монтирует <Dialog> с новым key (свежий zp-in).
    emitEvent("interceptor://enriched", {
      id: "a1",
      epoch: 2,
      phase: "ready",
      network_change: { new_ip: "8.8.8.8", new_country: "NL" },
    } satisfies EnrichedPayload);

    expect(dialogCapture.mounted).toBe(true);
    expect(dialogCapture.key).not.toBe(firstKey);
    expect(dialogCapture.props?.className).toBe("za-pop");

    // Последующий popup://shown не вызывает повторный перемонтаж.
    const reopenedKey = dialogCapture.key;
    emitEvent("popup://shown", {});
    expect(dialogCapture.key).toBe(reopenedKey);
  });

  it("F3: safety-таймер ~280ms скрывает прелоадер после 5с, даже если onAnimationEnd не сработал", async () => {
    mountAlertWindow();
    await Promise.resolve();
    await Promise.resolve();
    apiMocks.hideAlertPopup.mockClear();

    emitEvent("interceptor://risk-detected", makeDetecting("a-safety"));
    vi.advanceTimersByTime(DETECTING_PRELOADER_TIMEOUT_MS);
    expect(dialogCapture.props?.className).toBe("za-pop zs-dialog--exiting");

    vi.advanceTimersByTime(PRELOADER_EXIT_SAFETY_MS);
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(1);
    expect(apiMocks.resolveInterception).not.toHaveBeenCalled();
    expect(dialogCapture.mounted).toBe(false);
  });

  it("F3 гонка: ready во время 240ms exit-анимации отменяет уход и не вызывает hideAlertPopup", async () => {
    mountAlertWindow();
    await Promise.resolve();
    await Promise.resolve();
    apiMocks.hideAlertPopup.mockClear();

    emitEvent("interceptor://risk-detected", makeDetecting("a-race"));
    const keyBefore = dialogCapture.key;

    vi.advanceTimersByTime(DETECTING_PRELOADER_TIMEOUT_MS);
    expect(dialogCapture.props?.className).toBe("za-pop zs-dialog--exiting");

    const staleAnimEnd = dialogCapture.props?.onAnimationEnd as (e: { target: unknown; currentTarget: unknown; animationName: string }) => void;

    vi.advanceTimersByTime(100);
    emitEvent("interceptor://enriched", {
      id: "a-race",
      epoch: 1,
      phase: "ready",
      network_change: { new_ip: "5.5.5.5", new_country: "FI" },
    } satisfies EnrichedPayload);

    expect(dialogCapture.mounted).toBe(true);
    expect(dialogCapture.key).toBe(keyBefore);
    expect(dialogCapture.props?.className).toBe("za-pop");

    // Даже если прилетит запоздалый animationend или пройдёт safety-таймер, окно не скрывается.
    const node = {};
    staleAnimEnd({ target: node, currentTarget: node, animationName: "zp-out" });
    vi.advanceTimersByTime(PRELOADER_EXIT_SAFETY_MS + 100);
    expect(apiMocks.hideAlertPopup).not.toHaveBeenCalled();
  });

  it("F1 & гонка #2: холодный старт с takePendingAlert() === null не вызывает hideAlertPopup; закрытие RecoveryToast и сброс алерта вызывают ровно по 1 разу", async () => {
    mountAlertWindow();
    // Ждём завершения начального takePendingAlert() -> null.
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    expect(apiMocks.hideAlertPopup).not.toHaveBeenCalled();

    // Показываем RecoveryToastView и закрываем его.
    emitEvent("guard://recovered-to-trusted", {
      ip: "185.212.102.40",
      country: "NL",
      pinned: true,
      restored_count: 1,
    } satisfies GuardRecoveredPayload);
    expect(dialogCapture.recoveryProps).not.toBeNull();

    const onDismiss = dialogCapture.recoveryProps?.onDismiss as () => void;
    onDismiss();
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(1);
    expect(dialogCapture.recoveryProps).toBeNull();

    // Показываем алерт и сбрасываем его через паузу — переход non-null -> null вызывает hideAlertPopup ровно 1 раз.
    emitEvent("interceptor://risk-detected", { ...makeDetecting("a-hide"), phase: "ready" });
    expect(dialogCapture.mounted).toBe(true);

    emitEvent("guard://pause-status-changed", {
      paused: true,
      mode: "until_network_change",
      gate: "blocked",
      manual_killswitch: false,
    } satisfies GuardPauseStatus);
    expect(dialogCapture.mounted).toBe(false);
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(2);
  });

  it("Гонка #1: guard://recovered-to-trusted + popup://shown при активном и скрытом по таймауту detecting очищают payload и не воскрешают прелоадер", async () => {
    mountAlertWindow();
    await Promise.resolve();
    await Promise.resolve();

    // 1) Активный detecting: recovery должен полностью убрать <Dialog> и не дать popup://shown разбудить его.
    emitEvent("interceptor://risk-detected", makeDetecting("a-rec-active"));
    expect(dialogCapture.mounted).toBe(true);

    emitEvent("guard://recovered-to-trusted", {
      ip: "185.212.102.40",
      country: "NL",
      pinned: true,
      restored_count: 1,
    } satisfies GuardRecoveredPayload);
    expect(dialogCapture.mounted).toBe(false);
    expect(dialogCapture.recoveryProps).not.toBeNull();

    emitEvent("popup://shown", {});
    expect(dialogCapture.mounted).toBe(false);
    expect(dialogCapture.recoveryProps).not.toBeNull();

    vi.advanceTimersByTime(DETECTING_PRELOADER_TIMEOUT_MS + PRELOADER_EXIT_SAFETY_MS);
    expect(apiMocks.hideAlertPopup).not.toHaveBeenCalled();

    (dialogCapture.recoveryProps?.onDismiss as () => void)();
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(1);
    apiMocks.hideAlertPopup.mockClear();

    // 2) Скрытый по 5с таймауту detecting (preloaderTimedOutHidden === true): recovery + popup://shown не воскрешают прелоадер.
    emitEvent("interceptor://risk-detected", makeDetecting("a-rec-hidden"));
    vi.advanceTimersByTime(DETECTING_PRELOADER_TIMEOUT_MS + PRELOADER_EXIT_SAFETY_MS);
    expect(dialogCapture.mounted).toBe(false);
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(1);

    emitEvent("guard://recovered-to-trusted", {
      ip: "185.212.102.41",
      country: "DE",
      pinned: false,
      restored_count: 2,
    } satisfies GuardRecoveredPayload);
    expect(dialogCapture.mounted).toBe(false);
    expect(dialogCapture.recoveryProps).not.toBeNull();

    emitEvent("popup://shown", {});
    expect(dialogCapture.mounted).toBe(false);
    expect(dialogCapture.recoveryProps).not.toBeNull();
  });

  it("Гонка #1: interceptor://resolved очищает активный payload (по id или с пустым payload) и вызывает hideAlertPopup", async () => {
    mountAlertWindow();
    await Promise.resolve();
    await Promise.resolve();

    emitEvent("interceptor://risk-detected", { ...makeDetecting("a-res-1"), phase: "ready" });
    expect(dialogCapture.mounted).toBe(true);

    // Чужой id не трогает активный алерт.
    emitEvent("interceptor://resolved", { id: "other-id", provider: "anthropic" });
    expect(dialogCapture.mounted).toBe(true);
    expect(apiMocks.hideAlertPopup).not.toHaveBeenCalled();

    // Совпадающий id очищает payload и скрывает окно.
    emitEvent("interceptor://resolved", { id: "a-res-1", provider: "anthropic" });
    expect(dialogCapture.mounted).toBe(false);
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(1);

    // Событие без id ("" от Rust waiter/hold_queue) также очищает активный алерт.
    emitEvent("interceptor://risk-detected", { ...makeDetecting("a-res-2"), phase: "ready" });
    expect(dialogCapture.mounted).toBe(true);
    emitEvent("interceptor://resolved", "");
    expect(dialogCapture.mounted).toBe(false);
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(2);
  });

  it("Гонка #2: после 5с скрытия прелоадера последующий cleared не сбрасывает popupHiddenRef и не вызывает повторный hideAlertPopup", async () => {
    mountAlertWindow();
    await Promise.resolve();
    await Promise.resolve();

    emitEvent("interceptor://risk-detected", makeDetecting("a-timeout-clear"));
    vi.advanceTimersByTime(DETECTING_PRELOADER_TIMEOUT_MS + PRELOADER_EXIT_SAFETY_MS);
    expect(dialogCapture.mounted).toBe(false);
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(1);

    // Последующая очистка через interceptor://resolved и guard://pause-status-changed не должна повторно звать hideAlertPopup.
    emitEvent("interceptor://resolved", { id: "a-timeout-clear" });
    emitEvent("guard://pause-status-changed", {
      paused: true,
      mode: "until_network_change",
      gate: "blocked",
      manual_killswitch: false,
    } satisfies GuardPauseStatus);
    expect(dialogCapture.mounted).toBe(false);
    expect(apiMocks.hideAlertPopup).toHaveBeenCalledTimes(1);
  });

  it("F4 & F3 CSS: App.css снимает overflow:hidden с #root/.zs-root для is-alert-popup, а alert.css задаёт мягкую тень и zp-out", () => {
    expect(appCssRaw).toContain("html.za-transparent-win:not(.is-alert-popup)");
    expect(appCssRaw).toContain("overflow: visible !important;");
    expect(alertCssRaw).toContain("padding:20px 24px 36px");
    expect(alertCssRaw).toContain("max-width:452px");
    expect(alertCssRaw).toContain("box-shadow:var(--shadow-tray)");
    expect(alertCssRaw).toContain("@keyframes zp-out");
    expect(alertCssRaw).toContain("zs-dialog--exiting");
    expect(alertCssRaw).toContain("prefers-reduced-motion: reduce");
  });
});
