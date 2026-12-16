import type { ReactElement } from "react";
import { describe, expect, it, vi } from "vitest";
import type { RoutesSnapshot } from "../../types";

const hookRuntime = vi.hoisted(() => {
  type Slot = { kind: "state"; value: unknown } | { kind: "effect"; deps?: unknown[] };
  const slots: Slot[] = [];
  let cursor = 0;
  let pending: Array<() => void> = [];
  let renderFn: (() => void) | null = null;

  function flush() {
    const q = pending;
    pending = [];
    for (const fn of q) fn();
  }

  return {
    reset(fn: () => void) {
      slots.length = 0;
      cursor = 0;
      pending = [];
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
      const slot = slots[idx] as { kind: "state"; value: unknown };
      const setState = (next: T | ((prev: T) => T)) => {
        const resolved = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
        if (!Object.is(slot.value, resolved)) {
          slot.value = resolved;
          if (renderFn) {
            renderFn();
            flush();
          }
        }
      };
      return [slot.value as T, setState];
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "effect", deps });
        pending.push(() => {
          fn();
        });
      } else {
        const slot = slots[idx] as { kind: "effect"; deps?: unknown[] };
        const changed =
          !deps ||
          !slot.deps ||
          deps.length !== slot.deps.length ||
          deps.some((d, i) => !Object.is(d, slot.deps?.[i]));
        if (changed) {
          slot.deps = deps;
          pending.push(() => {
            fn();
          });
        }
      }
    },
  };
});

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: hookRuntime.useState.bind(hookRuntime),
    useEffect: hookRuntime.useEffect.bind(hookRuntime),
  };
});

const apiMocks = vi.hoisted(() => ({
  getCustomAiDomains: vi.fn(async () => []),
  getCreatorPresetEnabled: vi.fn(async () => false),
  getProxyGithubOauth: vi.fn(async () => false),
  getProxyXOauth: vi.fn(async () => false),
  getProxyPerplexity: vi.fn(async () => false),
  setCreatorPresetEnabled: vi.fn(async (next: boolean) => next),
}));

vi.mock("../../utils/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api")>();
  return {
    ...actual,
    ...apiMocks,
  };
});

import { ProgramsCustomRulesCard, type ProgramsCustomRulesCardProps } from "./ProgramsCustomRulesCard";

function findElements(node: unknown, pred: (el: ReactElement<Record<string, unknown>>) => boolean): ReactElement<Record<string, unknown>>[] {
  const out: ReactElement<Record<string, unknown>>[] = [];
  const visit = (n: unknown) => {
    if (!n || typeof n !== "object") return;
    if (Array.isArray(n)) {
      for (const item of n) visit(item);
      return;
    }
    const el = n as ReactElement<Record<string, unknown>>;
    if ("type" in el && "props" in el) {
      if (pred(el)) out.push(el);
      if (el.props && "children" in el.props) visit(el.props.children);
    }
  };
  visit(node);
  return out;
}

function mountCard(props: ProgramsCustomRulesCardProps) {
  let tree: ReactElement | null = null;
  const render = () => {
    hookRuntime.beginRender();
    tree = ProgramsCustomRulesCard(props);
  };
  hookRuntime.reset(render);
  render();
  return {
    getTree: () => tree,
    flushEffects: () => hookRuntime.flush(),
  };
}

describe("ProgramsCustomRulesCard (interactive): пресет «AI-Креатор»", () => {
  it("вызывает onRefreshState и показывает информативный onToast при включении (с ключом и при выключенной защите) и выключении", async () => {
    const onRefreshState = vi.fn(async () => {});
    const onToast = vi.fn();
    const routesSnapshot: RoutesSnapshot = {
      routes: [
        {
          id: "r-de",
          label: "Ключ Германия",
          country: "DE",
          exit_ip: "203.0.113.5",
          enabled: true,
          added_at: 1,
          entries: [{ proto: "socks5", host: "203.0.113.5", port: 1080, has_password: false }],
          status: "active",
          is_default: true,
          bound_providers: [],
          is_profile_route: false,
        },
      ],
      provider_routes: {},
      default_route_id: "r-de",
      profile_route_id: null,
      effective: { anthropic: "r-de", openai: "r-de", gemini: "r-de", antigravity: "r-de" },
      dangling: [],
    };

    const mounted = mountCard({
      initialCreatorPreset: false,
      sysproxyActive: true,
      routesSnapshot,
      onRefreshState,
      onToast,
    });
    mounted.flushEffects();
    await new Promise((r) => setTimeout(r, 0));

    const switches = findElements(
      mounted.getTree(),
      (el) => el.props?.["aria-label"] === "Пресет: AI-Креатор",
    );
    expect(switches).toHaveLength(1);
    const onChange = switches[0]!.props.onChange as (next: boolean) => Promise<void> | void;

    void onChange(true);
    await vi.waitFor(() => {
      expect(onToast).toHaveBeenCalledTimes(1);
    });
    expect(apiMocks.setCreatorPresetEnabled).toHaveBeenCalledWith(true);
    expect(onRefreshState).toHaveBeenCalledTimes(1);
    expect(onToast).toHaveBeenLastCalledWith(
      "Пресет «AI-Креатор» включён: 7 доменов (Midjourney, Higgsfield, Suno, Runway, Kling) → ключ Заставы (Ключ Германия)",
      undefined,
      "success",
    );

    const detailsAfterOn = findElements(
      mounted.getTree(),
      (el) => el.props?.["data-testid"] === "creator-preset-details",
    );
    expect(detailsAfterOn).toHaveLength(1);

    void onChange(false);
    await vi.waitFor(() => {
      expect(onToast).toHaveBeenCalledTimes(2);
    });
    expect(apiMocks.setCreatorPresetEnabled).toHaveBeenCalledWith(false);
    expect(onRefreshState).toHaveBeenCalledTimes(2);
    expect(onToast).toHaveBeenLastCalledWith(
      "Пресет «AI-Креатор» выключен (ваши ручные сайты сохранены)",
      undefined,
      "info",
    );
  });

  it("при !sysproxyActive добавляет подсказку включить защиту в toast", async () => {
    const onRefreshState = vi.fn(async () => {});
    const onToast = vi.fn();

    const mounted = mountCard({
      initialCreatorPreset: false,
      sysproxyActive: false,
      vpnConnected: true,
      routesSnapshot: null,
      onRefreshState,
      onToast,
    });
    mounted.flushEffects();
    await new Promise((r) => setTimeout(r, 0));

    const switches = findElements(
      mounted.getTree(),
      (el) => el.props?.["aria-label"] === "Пресет: AI-Креатор",
    );
    const onChange = switches[0]!.props.onChange as (next: boolean) => Promise<void> | void;
    void onChange(true);

    await vi.waitFor(() => {
      expect(onToast).toHaveBeenCalledTimes(1);
    });
    expect(onToast).toHaveBeenLastCalledWith(
      "Пресет «AI-Креатор» включён: 7 доменов (Midjourney, Higgsfield, Suno, Runway, Kling) → ваш текущий VPN",
      expect.stringContaining("включите её"),
      "warning",
    );
  });
});
