import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { GatewayStatsSnapshot } from "../../types";

const hookRuntime = vi.hoisted(() => {
  const states: unknown[] = [];
  let cursor = 0;
  let renderFn: (() => void) | null = null;

  return {
    reset(fn: () => void) {
      states.length = 0;
      cursor = 0;
      renderFn = fn;
    },
    beginRender() {
      cursor = 0;
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= states.length) {
        states.push(typeof initial === "function" ? (initial as () => T)() : initial);
      }
      const setState = (next: T | ((prev: T) => T)) => {
        const resolved = typeof next === "function" ? (next as (prev: T) => T)(states[idx] as T) : next;
        if (!Object.is(states[idx], resolved)) {
          states[idx] = resolved;
          renderFn?.();
        }
      };
      return [states[idx] as T, setState];
    },
  };
});

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: hookRuntime.useState.bind(hookRuntime),
  };
});

const clipboardMock = vi.hoisted(() => ({
  writeClipboard: vi.fn(async (_text: string) => true),
}));

vi.mock("../../shared/lib/clipboard", () => ({
  writeClipboard: clipboardMock.writeClipboard,
}));

import { sanitizeGatewayLogText } from "../../shared/lib/gatewayEvents";
import { StatsPage } from "./StatsPage";

function makeStats(): GatewayStatsSnapshot {
  return {
    protected_ai_requests: 42,
    intercepted_leaks: 4,
    direct_bypassed_requests: 19,
    active_ai_tunnels: 2,
    uptime_seconds: 600,
    last_protected_host: "claude.ai",
    recent_events: [
      { timestamp: 1700000001, host: "all", provider: "NetworkGuard", action: "HELD", country: "RU" },
      { timestamp: 1700000002, host: "claude.ai", provider: "anthropic", action: "PROTECTED", country: "NL" },
      { timestamp: 1700000003, host: "api.openai.com", provider: "openai", action: "MANUAL_ALLOW", country: "RU" },
      { timestamp: 1700000004, host: "api.anthropic.com", provider: "anthropic", action: "BLOCKED", country: "RU" },
      { timestamp: 1700000005, host: "gemini.google.com", provider: "gemini", action: "ROUTE_DOWN", country: "DE" },
      { timestamp: 1700000006, host: "chatgpt.com", provider: "openai", action: "HELD", country: "RU" },
      { timestamp: 1700000007, host: "aistudio.google.com", provider: "gemini", action: "INTERCEPTED", country: "BY" },
      { timestamp: 1700000008, host: "github.com", provider: "Non-AI", action: "DIRECT", kind: "direct", country: "DIRECT" },
    ],
  };
}

function findElement(
  node: unknown,
  predicate: (el: ReactElement<Record<string, unknown>>) => boolean,
): ReactElement<Record<string, unknown>> | null {
  if (!node || typeof node !== "object") return null;
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = findElement(item, predicate);
      if (hit) return hit;
    }
    return null;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if ("type" in el && "props" in el) {
    if (predicate(el)) return el;
    for (const val of Object.values(el.props ?? {})) {
      const hit = findElement(val, predicate);
      if (hit) return hit;
    }
  }
  return null;
}

describe("StatsPage (§2.4 Экран статистики + Лента событий шлюза)", () => {
  it("отображает 3 счётчика, фильтрует события по чипам (Все / Сбои / Защищено / Напрямую) и скрывает legacy 'all'", () => {
    let tree: ReactElement | null = null;
    const stats = makeStats();

    const render = () => {
      hookRuntime.beginRender();
      tree = StatsPage({ gatewayStats: stats, hideIpMode: false }) as ReactElement;
    };

    hookRuntime.reset(render);
    render();

    const allHtml = renderToStaticMarkup(tree!);
    expect(allHtml).toContain("Защищено");
    expect(allHtml).toContain("Отражено сбоев");
    expect(allHtml).toContain("Напрямую");
    expect(allHtml).toContain("Лента событий шлюза");
    expect(allHtml).toContain("42");
    expect(allHtml).toContain("19");
    expect(allHtml).not.toContain(">all<");
    expect(allHtml).toContain("claude.ai");
    expect(allHtml).toContain("api.anthropic.com");
    expect(allHtml).toContain("github.com");

    // Переключаем на «Сбои»
    const failBtn = findElement(tree, (el) => el.type === "button" && el.props.children === "Сбои");
    expect(failBtn).not.toBeNull();
    (failBtn!.props.onClick as () => void)();
    const failHtml = renderToStaticMarkup(tree!);
    expect(failHtml).toContain("api.anthropic.com");
    expect(failHtml).toContain("gemini.google.com");
    expect(failHtml).toContain("chatgpt.com");
    expect(failHtml).toContain("aistudio.google.com");
    expect(failHtml).not.toContain("claude.ai");
    expect(failHtml).not.toContain("github.com");

    // Переключаем на «Защищено»
    const protBtn = findElement(tree, (el) => el.type === "button" && el.props.children === "Защищено");
    expect(protBtn).not.toBeNull();
    (protBtn!.props.onClick as () => void)();
    const protHtml = renderToStaticMarkup(tree!);
    expect(protHtml).toContain("claude.ai");
    expect(protHtml).toContain("api.openai.com");
    expect(protHtml).not.toContain("api.anthropic.com");
    expect(protHtml).not.toContain("github.com");

    // Переключаем на «Напрямую»
    const directBtn = findElement(tree, (el) => el.type === "button" && el.props.children === "Напрямую");
    expect(directBtn).not.toBeNull();
    (directBtn!.props.onClick as () => void)();
    const directHtml = renderToStaticMarkup(tree!);
    expect(directHtml).toContain("github.com");
    expect(directHtml).not.toContain("claude.ai");
    expect(directHtml).not.toContain("api.anthropic.com");
  });

  it("кнопка «Скопировать лог» копирует обезличенный лог без IP, ключей и PII", async () => {
    clipboardMock.writeClipboard.mockClear();
    let tree: ReactElement | null = null;
    const stats = makeStats();
    stats.recent_events.push({
      timestamp: 1700000010,
      host: "185.212.102.40",
      provider: "anthropic token=secret123 user@example.com",
      action: "BLOCKED",
      country: "RU",
    });

    const render = () => {
      hookRuntime.beginRender();
      tree = StatsPage({ gatewayStats: stats, hideIpMode: true }) as ReactElement;
    };

    hookRuntime.reset(render);
    render();

    const copyBtn = findElement(
      tree,
      (el) => el.props.children === "Скопировать лог" && typeof el.props.onClick === "function",
    );
    expect(copyBtn).not.toBeNull();
    await (copyBtn!.props.onClick as () => Promise<void>)();

    expect(clipboardMock.writeClipboard).toHaveBeenCalledTimes(1);
    const copiedText = String(clipboardMock.writeClipboard.mock.calls[0][0]);
    expect(copiedText).toContain("Zastava — Лента событий шлюза");
    expect(copiedText).not.toContain("185.212.102.40");
    expect(copiedText).not.toContain("secret123");
    expect(copiedText).not.toContain("user@example.com");
    expect(copiedText).toContain("•••.•••.•••.40");
    expect(copiedText).toContain("[REDACTED]");
    expect(copiedText).toContain("[EMAIL]");

    const sanitized = sanitizeGatewayLogText(
      "zastava://abc123 socks5://u:p@1.2.3.4:1080 Bearer tok_999 /Users/alice/work",
    );
    expect(sanitized).not.toContain("abc123");
    expect(sanitized).not.toContain("u:p");
    expect(sanitized).not.toContain("1.2.3.4");
    expect(sanitized).not.toContain("tok_999");
    expect(sanitized).not.toContain("/Users/alice");
  });
});
