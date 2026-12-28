import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PairLanSessionDto, PairQrPayloadDto } from "../../utils/api/pair";

const apiMocks = vi.hoisted(() => ({
  preparePairQr: vi.fn(async (): Promise<PairQrPayloadDto> => ({
    mode: "animated",
    payload_bytes: 2048,
    fits_static_qr: false,
    uri: "ZSTV2:1/3:ABC:ONE",
    qr_svg: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>',
    frames: ["ZSTV2:1/3:ABC:ONE", "ZSTV2:2/3:ABC:TWO", "ZSTV2:3/3:ABC:THREE"],
    frame_svgs: [
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle r="4"/></svg>',
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M0 0L10 10"/></svg>',
    ],
  })),
  startPairLanSession: vi.fn(async (): Promise<PairLanSessionDto> => ({
    uri: "zastava://pair?v=2&ip=192.168.1.42&port=48120&pk=MOCK&nonce=N1&exp=9999999999",
    qr_svg: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"></svg>',
    pin: "482910",
    lan_ip: "192.168.1.42",
    port: 48120,
    expires_at_utc: Math.floor(Date.now() / 1000) + 120,
    ttl_seconds: 120,
  })),
  getPairLanStatus: vi.fn(async () => ({
    active: true,
    status: "waiting" as const,
    expires_at_utc: Math.floor(Date.now() / 1000) + 120,
    attempts_left: 3,
  })),
  stopPairLanSession: vi.fn(async () => ({
    active: false,
    status: "cancelled" as const,
    expires_at_utc: null,
    attempts_left: 0,
  })),
  exportPairBackupFile: vi.fn(async (path: string) => ({
    path,
    bytes_written: 1024,
    routes_count: 1,
    clean_room_count: 1,
    includes_api_keys: false,
  })),
}));

vi.mock("../../utils/api/pair", () => apiMocks);

import {
  PairIphoneModal,
  encodeSvgDataUri,
  formatLanPin,
  validatePairPassphrase,
} from "./PairIphoneModal";

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };

  let slots: Slot[] = [];
  let cursor = 0;
  let pending: Array<{ idx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];
  let renderFn: (() => unknown) | null = null;
  let lastTree: unknown = null;

  const depsChanged = (prev: unknown[] | undefined, next: unknown[] | undefined) => {
    if (!prev || !next || prev.length !== next.length) return true;
    return prev.some((v, i) => !Object.is(v, next[i]));
  };

  return {
    reset(fn: () => unknown) {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      slots = [];
      cursor = 0;
      pending = [];
      renderFn = fn;
      lastTree = null;
    },
    unmount() {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
    },
    render() {
      cursor = 0;
      lastTree = renderFn?.() ?? null;
      const q = pending;
      pending = [];
      for (const item of q) {
        const slot = slots[item.idx] as Extract<Slot, { kind: "effect" }>;
        slot.cleanup?.();
        slot.deps = item.deps;
        const c = item.fn();
        slot.cleanup = typeof c === "function" ? c : undefined;
      }
      return lastTree;
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "state", value: typeof initial === "function" ? (initial as () => T)() : initial });
      }
      const slot = slots[idx] as Extract<Slot, { kind: "state" }>;
      const setState = (next: T | ((prev: T) => T)) => {
        const val = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
        if (!Object.is(slot.value, val)) slot.value = val;
      };
      return [slot.value as T, setState];
    },
    useRef<T>(initial: T) {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: initial } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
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
  };
});

function collectNodes(node: unknown, out: Array<{ type: unknown; props: Record<string, unknown> }> = []) {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) collectNodes(item, out);
    return out;
  }
  const el = node as { type?: unknown; props?: Record<string, unknown> };
  if (el.props) {
    out.push({ type: el.type, props: el.props });
    if (el.props.children) collectNodes(el.props.children, out);
  }
  return out;
}

describe("PairIphoneModal (v5.1)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (globalThis as unknown as { window: Record<string, unknown> }).window = {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      setInterval: vi.fn(() => 1),
      clearInterval: vi.fn(),
    };
  });

  afterEach(() => {
    hookRuntime.unmount();
  });

  it("SSR: оба чекбокса секретов выключены по умолчанию, есть подпись о cookies/паролях и App Store ссылка", () => {
    const html = renderToStaticMarkup(
      createElement(PairIphoneModal, {
        open: true,
        onClose: () => {},
        appStoreUrl: "https://apps.apple.com/app/zastava",
        minIosVersion: "17",
      }),
    );
    expect(html).toContain("Перенести на iPhone");
    expect(html).toContain("iOS 17+");
    expect(html).toContain('data-testid="pair-opt-api-keys"');
    expect(html).toContain('data-testid="pair-opt-guard-code"');
    expect(html).not.toContain('checked=""');
    expect(html).toContain("Передать API-ключи DeepSeek / OpenRouter");
    expect(html).toContain("Передать код сопряжения уведомлений");
    expect(html).toContain("Cookies браузера и пароли Чистой комнаты никогда не передаются");
    expect(html).toContain("Открыть Заставу в App Store");
    expect(html).not.toContain("dangerouslySetInnerHTML");

    expect(renderToStaticMarkup(createElement(PairIphoneModal, { open: false, onClose: () => {} }))).toBe("");
  });

  it("кодирует SVG безопасно как data:image/svg+xml URI и форматирует 6-значный PIN", () => {
    const uri = encodeSvgDataUri('<svg viewBox="0 0 10 10"></svg>');
    expect(uri.startsWith("data:image/svg+xml;charset=utf-8,")).toBe(true);
    expect(uri).toContain("%3Csvg");
    expect(formatLanPin("482910")).toBe("482 910");
  });

  it("валидирует парольную фразу на вкладке Файл (>= 8 символов и совпадение)", () => {
    expect(validatePairPassphrase("short", "short")).toContain("не менее 8 символов");
    expect(validatePairPassphrase("12345678", "87654321")).toContain("не совпадают");
    expect(validatePairPassphrase("strong-pass-123", "strong-pass-123")).toBeNull();
  });

  it("QR animated controls, Wi-Fi 6-значный PIN (не в QR) и вызов stopPairLanSession при unmount", async () => {
    vi.doMock("react", async () => {
      const actual = await vi.importActual<typeof import("react")>("react");
      return {
        ...actual,
        useState: hookRuntime.useState.bind(hookRuntime),
        useRef: hookRuntime.useRef.bind(hookRuntime),
        useCallback: hookRuntime.useCallback.bind(hookRuntime),
        useEffect: hookRuntime.useEffect.bind(hookRuntime),
      };
    });
    vi.resetModules();
    const { PairIphoneModal: InteractiveModal } = await import("./PairIphoneModal");

    hookRuntime.reset(() => InteractiveModal({ open: true, onClose: () => {} }));
    hookRuntime.render();
    await Promise.resolve();
    await Promise.resolve();

    // Animated QR загрузился с 3 кадрами
    let nodes = collectNodes(hookRuntime.render());
    expect(apiMocks.preparePairQr).toHaveBeenCalledWith({
      include_api_keys: false,
      include_guard_pairing_code: false,
    });
    const qrImg = nodes.find((n) => n.type === "img");
    expect(String(qrImg?.props.src ?? "")).toContain("data:image/svg+xml;charset=utf-8,");
    const counter = nodes.find((n) => n.props["data-testid"] === "pair-qr-frame-counter");
    expect(counter?.props.children).toEqual(["Кадр ", 1, " / ", 3]);
    expect(nodes.some((n) => n.props.children === "Пауза")).toBe(true);
    expect(nodes.some((n) => n.props.children === "Назад")).toBe(true);
    expect(nodes.some((n) => n.props.children === "Вперёд")).toBe(true);

    // Переключаемся на вкладку «По Wi-Fi»
    const seg = nodes.find((n) => n.props["aria-label"] === "Способ переноса на iPhone");
    (seg?.props.onChange as (v: string) => void)("lan");
    hookRuntime.render();
    await Promise.resolve();
    await Promise.resolve();

    nodes = collectNodes(hookRuntime.render());
    expect(apiMocks.startPairLanSession).toHaveBeenCalledTimes(1);
    const pinEl = nodes.find((n) => n.props["data-testid"] === "pair-lan-pin");
    expect(pinEl?.props.children).toBe("482 910");
    const lanImg = nodes.find((n) => n.type === "img");
    expect(String(lanImg?.props.src ?? "")).not.toContain("482910");

    // Unmount останавливает LAN-сессию
    hookRuntime.unmount();
    expect(apiMocks.stopPairLanSession).toHaveBeenCalledTimes(1);

    vi.doUnmock("react");
  });
});
