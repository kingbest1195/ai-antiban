// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import type { ReactElement } from "react";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

const hookRuntime = vi.hoisted(() => {
  const states: unknown[] = [];
  const refs: Array<{ current: unknown }> = [];
  let stateCursor = 0;
  let refCursor = 0;
  let rerender: (() => unknown) | null = null;
  let lastResult: unknown = null;
  let active = false;
  return {
    mount<T>(renderFn: () => T): T {
      states.length = 0;
      refs.length = 0;
      active = true;
      const run = () => {
        stateCursor = 0;
        refCursor = 0;
        lastResult = renderFn();
        return lastResult;
      };
      rerender = run;
      return run() as T;
    },
    latest<T>(): T {
      return lastResult as T;
    },
    unmount() {
      active = false;
      rerender = null;
    },
    current(): boolean {
      return active;
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = stateCursor++;
      if (idx >= states.length) {
        states.push(typeof initial === "function" ? (initial as () => T)() : initial);
      }
      const setState = (next: T | ((prev: T) => T)) => {
        const resolved = typeof next === "function" ? (next as (prev: T) => T)(states[idx] as T) : next;
        if (!Object.is(states[idx], resolved)) {
          states[idx] = resolved;
          rerender?.();
        }
      };
      return [states[idx] as T, setState];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = refCursor++;
      if (idx >= refs.length) refs.push({ current: initial });
      return refs[idx] as { current: T };
    },
  };
});

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: ((init: unknown) =>
      hookRuntime.current() ? hookRuntime.useState(init) : actual.useState(init)) as typeof actual.useState,
    useRef: ((init: unknown) =>
      hookRuntime.current() ? hookRuntime.useRef(init) : actual.useRef(init)) as typeof actual.useRef,
    useEffect: ((fn: () => void, deps?: unknown[]) =>
      hookRuntime.current() ? undefined : actual.useEffect(fn, deps)) as typeof actual.useEffect,
    useCallback: ((fn: unknown, deps?: unknown[]) =>
      hookRuntime.current() ? fn : actual.useCallback(fn as () => void, deps ?? [])) as typeof actual.useCallback,
  };
});

import type { AppStateData } from "../../types";
import type { OverviewScreenProps } from "../overview/OverviewScreen";
import type { OverviewView } from "./types";
import { isIpShortened, shortenIp } from "../../shared/lib/ip";
import { HomeHub } from "./HomeHub";
import { HomeHubIpLine } from "./HomeHubIp";

const extrasCss = readFileSync(new URL("./shellV3Extras.css", import.meta.url), "utf8");

function makeOverview(overrides: Partial<OverviewScreenProps> = {}): OverviewScreenProps {
  return {
    reports: {},
    activeReport: null,
    state: null,
    refreshing: false,
    auditError: null,
    startupPending: false,
    partial: null,
    currentIp: "145.241.103.250",
    trustScore: 95,
    gatewayStats: null,
    updateInfo: null,
    coverageSnapshot: null,
    routesSnapshot: null,
    hideIpMode: false,
    dataAgeMinutes: null,
    sysproxyActive: true,
    cliProtected: true,
    killswitchFrozen: false,
    onToggleSysproxy: vi.fn(),
    onToggleCli: vi.fn(),
    onToggleKillswitch: vi.fn(),
    onCopyIp: vi.fn(),
    onPinIp: vi.fn(),
    onUnpinIp: vi.fn(),
    onToggleStrict: vi.fn(),
    onAllowProvider: vi.fn(),
    onUnblockProvider: vi.fn(),
    onRetry: vi.fn(),
    onFixService: vi.fn(),
    onOpenChecks: vi.fn(),
    onOpenTimezone: vi.fn(),
    onOpenUpdate: vi.fn(),
    onOpenCrashTest: vi.fn(),
    ...overrides,
  } as OverviewScreenProps;
}

function makeView(model: Partial<OverviewView["model"]> = {}): OverviewView {
  return {
    loading: false,
    failed: false,
    progress: { done: 13, total: 13 },
    model: {
      verdict: "Вы защищены",
      tone: "ok",
      checksPassed: 13,
      checksTotal: 13,
      checksUnknown: 0,
      checksLabel: "13 из 13",
      pinState: "none",
      providerName: "Cloudflare",
      banner: null,
      services: [],
      ...model,
    },
  };
}

const cowork = (needsRepair = false) => ({
  status: null,
  needsRepair,
  repairing: false,
  error: null,
  repair: vi.fn(async () => null),
  refresh: vi.fn(async () => null),
});

function renderHub(opts: {
  overview?: Partial<OverviewScreenProps>;
  model?: Partial<OverviewView["model"]>;
  state?: AppStateData | null;
  needsRepair?: boolean;
  routeBroken?: boolean;
  hasInterceptAlert?: boolean;
}): string {
  return renderToStaticMarkup(
    createElement(HomeHub, {
      overview: makeOverview(opts.overview),
      view: makeView(opts.model),
      togglingSysproxy: false,
      coworkGuard: cowork(opts.needsRepair),
      personaRisk: null,
      gatewayStats: null,
      state: opts.state ?? null,
      routeUnavailableBanner: opts.routeBroken
        ? { route_id: "k", provider: "anthropic", reason: "unreachable", message: "Маршрут недоступен" }
        : null,
      onPushRoute: vi.fn(),
      onDismissRouteUnavailable: vi.fn(),
      onRefreshRoutes: vi.fn(async () => {}),
      onRefreshState: vi.fn(async () => {}),
      onAuditRefresh: vi.fn(),
      version: "3.3.1",
      hasInterceptAlert: opts.hasInterceptAlert,
    }),
  );
}

function findElements(
  node: unknown,
  predicate: (el: ReactElement<Record<string, unknown>>) => boolean,
  out: ReactElement<Record<string, unknown>>[] = [],
): ReactElement<Record<string, unknown>>[] {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) findElements(item, predicate, out);
    return out;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if ("type" in el && "props" in el) {
    if (predicate(el)) out.push(el);
    if (el.props?.children) findElements(el.props.children, predicate, out);
  }
  return out;
}

const hasBar = (html: string) => html.includes("zs-v3-community-bar");
const isCompact = (html: string) => html.includes("zs-v3-community-bar--compact");

describe("community-bar: видим во всех некризисных состояниях", () => {
  it("обычное состояние: бар виден, не компактный", () => {
    const html = renderHub({});
    expect(hasBar(html)).toBe(true);
    expect(isCompact(html)).toBe(false);
    expect(html).toContain("❤️ Поддержать");
    expect(html).toContain("★ GitHub");
  });

  it("с AlertStrip (требуется ремонт службы): бар виден и компактный", () => {
    const html = renderHub({ needsRepair: true });
    expect(html).toContain("zs-v3-home--with-alert");
    expect(hasBar(html)).toBe(true);
    expect(isCompact(html)).toBe(true);
  });

  it("с жёлтым баннером проверки (timezone): бар виден и компактный", () => {
    const html = renderHub({ model: { banner: "timezone", tone: "warn" } });
    expect(html).toContain("zs-v3-home--with-alert");
    expect(hasBar(html)).toBe(true);
    expect(isCompact(html)).toBe(true);
  });

  it("с кулдауном смены IP: бар виден и компактный", () => {
    const state = {
      pinned_ip: null,
      strict_pinning_enabled: false,
      ip_history: {},
      session_allowed_providers: [],
      blocked_providers: [],
      ip_change_cooldown_until: Math.floor(Date.now() / 1000) + 600,
    } as AppStateData;
    const html = renderHub({ state });
    expect(hasBar(html)).toBe(true);
    expect(isCompact(html)).toBe(true);
  });

  it("кризис: danger-тон скрывает бар", () => {
    expect(hasBar(renderHub({ model: { tone: "danger", banner: "leak" } }))).toBe(false);
  });

  it("кризис: недоступный маршрут скрывает бар", () => {
    expect(hasBar(renderHub({ routeBroken: true }))).toBe(false);
  });

  it("кризис: killswitch скрывает бар", () => {
    expect(hasBar(renderHub({ overview: { killswitchFrozen: true } }))).toBe(false);
  });

  it("кризис: сработавший перехват скрывает бар", () => {
    expect(hasBar(renderHub({ hasInterceptAlert: true }))).toBe(false);
  });
});

describe("IP на Home Hub", () => {
  const baseProps = { country: "Великобритания (GB)", countryCode: "GB", strictBadge: true, menu: [], onCopy: vi.fn() };

  it("IPv4 (15 символов) выводится целиком рядом со страной и «Строгий»", () => {
    const html = renderToStaticMarkup(createElement(HomeHubIpLine, { ...baseProps, ip: "145.241.103.250" }));
    expect(html).toContain(">145.241.103.250</button>");
    expect(html).not.toContain("…");
    expect(html).toContain("Великобритания (GB)");
    expect(html).toContain(">GB</span>");
    expect(html).toContain("Строгий");
    expect(html).toContain("zs-v3-meta--strict");
  });

  it("IP — кнопка с полным адресом в title и aria-label", () => {
    const html = renderToStaticMarkup(createElement(HomeHubIpLine, { ...baseProps, ip: "145.241.103.250" }));
    expect(html).toMatch(/<button type="button" class="zs-mono zs-v3-meta__ip"/);
    expect(html).toContain('aria-label="Скопировать IP: 145.241.103.250"');
    expect(html).toContain('title="145.241.103.250"');
    expect(html).toContain('aria-live="polite"');
  });

  it("IPv6 (39 символов) компактно сокращается (~16 симв.), полный адрес — в title, с «Строгий» код страны влезает", () => {
    const ip = "2a13:7c00:0005:0000:0000:0000:fe13:39b1";
    expect(ip).toHaveLength(39);
    expect(shortenIp(ip)).toBe("2a13:7c00:…:39b1");
    expect(shortenIp(ip).length).toBeLessThanOrEqual(18);
    const html = renderToStaticMarkup(createElement(HomeHubIpLine, { ...baseProps, strictBadge: false, ip }));
    expect(html).toContain(">2a13:7c00:…:39b1</button>");
    expect(html).toContain(`title="${ip}"`);
    expect(html).toContain(`aria-label="Скопировать IP: ${ip}"`);
    expect(html).toContain("zs-v3-meta--long");
    expect(html).not.toContain("zs-v3-meta--strict");
    expect(html).not.toContain("Строгий");
  });

  it("shortenIp: IPv4 и короткие IPv6 не трогаются, маска скрытого IP тоже", () => {
    expect(shortenIp("145.241.103.250")).toBe("145.241.103.250");
    expect(shortenIp("2001:db8::1")).toBe("2001:db8::1");
    expect(shortenIp("•••.•••.•••.250")).toBe("•••.•••.•••.250");
    expect(isIpShortened("2a13:7c00:0005:0000:0000:0000:fe13:39b1")).toBe(true);
    expect(isIpShortened("185.220.101.5")).toBe(false);
  });

  it("клик по IPv6 копирует полный адрес через onCopyIp и открывает popover с полным адресом и «Скопировано»", () => {
    const onCopy = vi.fn();
    const ipv6 = "2a13:7c00:0005:0000:0000:0000:fe13:39b1";
    try {
      const tree = hookRuntime.mount(() => HomeHubIpLine({ ...baseProps, strictBadge: false, ip: ipv6, onCopy }));
      const btn = findElements(tree, (el) => el.type === "button" && el.props.className === "zs-mono zs-v3-meta__ip")[0];
      expect(btn).toBeTruthy();
      (btn.props.onClick as () => void)();
      expect(onCopy).toHaveBeenCalledTimes(1);

      const html = renderToStaticMarkup(hookRuntime.latest<ReactElement>());
      expect(html).toContain('data-open="true"');
      expect(html).toContain(ipv6);
      expect(html).toContain("Скопировано");
    } finally {
      hookRuntime.unmount();
    }
  });

  it("CSS: IP не сжимается, страна уступает первой, «Строгий» и меню не сжимаются, есть focus-ring", () => {
    const block = (sel: string) => {
      const m = new RegExp(`${sel.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{([^}]*)\\}`).exec(extrasCss);
      return m?.[1] ?? "";
    };
    expect(block(".zs-v3-meta__ip")).toContain("flex: 0 0 auto");
    expect(block(".zs-v3-meta__country")).toContain("flex: 1 1 0");
    expect(block(".zs-v3-meta__country")).toContain("min-width: 0");
    expect(extrasCss).toMatch(/\.zs-v3-meta__strict,\s*\.zs-v3-meta__menu\s*\{\s*flex: none;/);
    expect(extrasCss).toContain(".zs-v3-meta__ip:focus-visible");
    expect(extrasCss).toContain(".zs-v3-ip-pop::before");
    expect(block(".zs-v3-ip-pop::before")).toContain("top: -6px");
    expect(block(".zs-v3-ip-pop::before")).toContain("height: 6px");
  });
});
