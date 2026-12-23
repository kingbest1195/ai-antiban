import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  QUOTA_MODE_EVENT,
  QUOTA_MODE_STORAGE_KEY,
  type QuotaCockpitSnapshot,
} from "../../utils/api/quotaCockpit";

const quotaApiMocks = vi.hoisted(() => ({
  getQuotaCockpitSnapshot: vi.fn(),
  getGuardBridgeStatus: vi.fn(),
}));

const hookRuntime = vi.hoisted(() => {
  type Slot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };
  let active = false;
  let slots: Slot[] = [];
  let cursor = 0;
  let pendingEffects: Array<{ slotIdx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];
  let currentRender: (() => void) | null = null;
  let scheduled = false;

  const depsChanged = (prev: unknown[] | undefined, next: unknown[] | undefined) =>
    !prev || !next || prev.length !== next.length || prev.some((v, i) => !Object.is(v, next[i]));

  function flushEffects() {
    const queue = pendingEffects;
    pendingEffects = [];
    for (const item of queue) {
      const slot = slots[item.slotIdx] as Extract<Slot, { kind: "effect" }>;
      slot.cleanup?.();
      slot.deps = item.deps;
      const cleanup = item.fn();
      slot.cleanup = typeof cleanup === "function" ? cleanup : undefined;
    }
  }

  function trigger() {
    if (scheduled || !currentRender) return;
    scheduled = true;
    queueMicrotask(() => {
      scheduled = false;
      if (currentRender) {
        currentRender();
        flushEffects();
      }
    });
  }

  return {
    isActive: () => active,
    reset(fn: () => void) {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      active = true;
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = fn;
    },
    beginRender() {
      cursor = 0;
    },
    flushEffects,
    unmount() {
      active = false;
      currentRender = null;
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      slots = [];
      pendingEffects = [];
    },
    useState<T>(init: T | (() => T)): [T, (next: T | ((p: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "state", value: typeof init === "function" ? (init as () => T)() : init });
      }
      const slot = slots[idx] as Extract<Slot, { kind: "state" }>;
      return [
        slot.value as T,
        (next) => {
          const val = typeof next === "function" ? (next as (p: T) => T)(slot.value as T) : next;
          if (!Object.is(slot.value, val)) {
            slot.value = val;
            trigger();
          }
        },
      ];
    },
    useRef<T>(init: T) {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: init } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useMemo<T>(fn: () => T, deps: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        const value = fn();
        slots.push({ kind: "memo", deps, value });
        return value;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "memo" }>;
      if (depsChanged(slot.deps, deps)) {
        slot.deps = deps;
        slot.value = fn();
      }
      return slot.value as T;
    },
    useCallback<T extends (...args: never[]) => unknown>(fn: T, deps: unknown[]): T {
      return this.useMemo(() => fn, deps);
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = cursor++;
      if (idx >= slots.length) {
        slots.push({ kind: "effect", deps });
        pendingEffects.push({ slotIdx: idx, fn, deps });
        return;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
      if (!deps || depsChanged(slot.deps, deps)) {
        pendingEffects.push({ slotIdx: idx, fn, deps });
      }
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
    useMemo: ((fn: () => unknown, deps: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useMemo(fn, deps) : actual.useMemo(fn, deps)) as typeof actual.useMemo,
    useCallback: ((fn: (...args: never[]) => unknown, deps: unknown[]) =>
      hookRuntime.isActive()
        ? hookRuntime.useCallback(fn, deps)
        : actual.useCallback(fn, deps)) as typeof actual.useCallback,
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
  };
});

vi.mock("../../utils/api/quotaCockpit", async () => {
  const actual = await vi.importActual<typeof import("../../utils/api/quotaCockpit")>(
    "../../utils/api/quotaCockpit",
  );
  return {
    ...actual,
    getQuotaCockpitSnapshot: (...args: unknown[]) => quotaApiMocks.getQuotaCockpitSnapshot(...args),
  };
});

vi.mock("../../utils/api/guardBridge", async () => {
  const actual = await vi.importActual<typeof import("../../utils/api/guardBridge")>(
    "../../utils/api/guardBridge",
  );
  return {
    ...actual,
    getGuardBridgeStatus: (...args: unknown[]) => quotaApiMocks.getGuardBridgeStatus(...args),
  };
});

import { buildQuotaCockpitViewModel } from "./quotaCockpitModel";
import { QuotaCockpitV4Card } from "./QuotaCockpitV4Card";
import { balanceOverviewColumns } from "./overviewColumnBalance";
import { OverviewV4Screen } from "./OverviewV4Screen";

function makeSnapshot(over: Partial<QuotaCockpitSnapshot> = {}): QuotaCockpitSnapshot {
  const now = Math.floor(Date.now() / 1000);
  return {
    collectedAt: now,
    proAllowed: false,
    includeNetwork: false,
    networkPaused: false,
    codex: {
      installedOrSeen: true,
      sessionFile: "~/.codex/sessions/mock.jsonl",
      updatedAt: now - 60,
      planType: "plus",
      primaryUsedPercent: 16,
      primaryRemainingPct: 84,
      primaryResetsAt: now + 5400,
      primaryResetInSecs: 5400,
      primaryWindowMinutes: 300,
      secondaryUsedPercent: 25,
      secondaryRemainingPct: 75,
      secondaryResetsAt: now + 86400,
      secondaryResetInSecs: 86400,
      secondaryWindowMinutes: 10080,
      windowExpired: false,
      creditsBalance: 14.5,
      creditsHasCredits: true,
      creditsUnlimited: false,
    },
    claude: {
      installedOrSeen: true,
      activeModel: "claude-sonnet-4-6",
      window5hActive: true,
      window5hStart: now - 3600,
      window5hResetsAt: now + 4 * 3600,
      window5hResetInSecs: 4 * 3600,
      tokens5h: {
        inputTokens: 18400,
        outputTokens: 6200,
        cacheCreationInputTokens: 42000,
        cacheReadInputTokens: 195000,
      },
      tokens7d: {
        inputTokens: 142000,
        outputTokens: 48500,
        cacheCreationInputTokens: 310000,
        cacheReadInputTokens: 1480000,
      },
      activeTokens5h: 24600,
      activeTokens7d: 190500,
      orca5hUsedPct: null,
      orca5hResetsAt: null,
      orca7dUsedPct: null,
      orca7dResetsAt: null,
      orcaSource: null,
      usd5h: 1.42,
      usd7d: 11.8,
      sessionsCount: 7,
      filesScanned: 12,
      filesCached: 12,
      filesParsed: 0,
    },
    antigravity: {
      installedOrSeen: true,
      oauthTokenPresent: true,
      oauthTokenMtime: now - 600,
      cliLogPath: "~/.gemini/antigravity-cli/cli.log",
      activeModel: "gemini-2.5-pro",
      authMethod: "oauth",
      rateLimited: false,
      failedPrecondition: false,
      last429At: null,
      lastFailedPreconditionAt: null,
      recoveryResetsAt: null,
      recoveryRemainingSecs: null,
      sourceLabel: "cli.log + token",
      healthProbes: [],
      orcaGemini5h: null,
      orcaGemini7d: null,
      orcaThirdParty5h: null,
      orcaThirdParty7d: null,
    },
    deepseek: {
      provider: "deepseek",
      proRequired: true,
      configured: false,
      keyHint: null,
      balanceUsd: null,
      currency: null,
      limitRemainingUsd: null,
      usageDailyUsd: null,
      usageWeeklyUsd: null,
      fetchedAt: null,
      stale: false,
      offline: true,
      status: "pro_required",
      error: null,
    },
    openrouter: {
      provider: "openrouter",
      proRequired: true,
      configured: false,
      keyHint: null,
      balanceUsd: null,
      currency: null,
      limitRemainingUsd: null,
      usageDailyUsd: null,
      usageWeeklyUsd: null,
      fetchedAt: null,
      stale: false,
      offline: true,
      status: "pro_required",
      error: null,
    },
    traySummary: "Codex 84% · Claude 5ч · AG OK",
    ...over,
  };
}

describe("F2: QuotaCockpitV4Card и quotaCockpitModel", () => {
  it("отображает Orca-стиль строк, fallback для Claude без Orca-кэша и чип «Сеть на паузе · только локально»", () => {
    const snap = makeSnapshot({ networkPaused: true });
    const vm = buildQuotaCockpitViewModel(snap, snap.collectedAt, "remaining");
    const claudeItem = vm.items.find((i) => i.id === "claude");
    expect(claudeItem).toBeDefined();
    expect(claudeItem?.windows).toHaveLength(0);
    expect(claudeItem?.fallbackLine).toBe("5ч: активен · 24.6k   Нед: 190.5k");
    expect(claudeItem?.expandedDetail).toContain("$1.42");
    expect(claudeItem?.expandedDetail).toContain("$11.80");

    const html = renderToStaticMarkup(
      createElement(QuotaCockpitV4Card, { initialSnapshot: snap, initialMode: "remaining" }),
    );
    expect(html).toContain("Пульт квот и комнат");
    expect(html).toContain("Сеть на паузе · только локально");
    expect(html).toContain("Codex");
    expect(html).toContain("· Plus");
    expect(html).toContain("84%");
    expect(html).toContain("75%");
    expect(html).toContain("Сброс через 1ч 30м");
    expect(html).toContain("5ч: активен · 24.6k   Нед: 190.5k");
    expect(html).not.toContain("$766");
    expect(html).not.toContain("842.41M");
    expect(html).not.toContain("$1.42");
    expect(html).toContain("Antigravity");
    expect(html).toContain("Готов");
    expect(html).toContain("Модель: gemini-2.5-pro · готов к работе");
    expect(html).toContain("Авто-смена комнаты и ТГ-алерты о сбросе — в Pro");
  });

  it("рендерит Orca-бары для Claude и Antigravity и синхронно пересчитывает режим Использовано / Осталось + раскрытие деталей", () => {
    const now = Math.floor(Date.now() / 1000);
    const snap = makeSnapshot({
      claude: {
        ...makeSnapshot().claude,
        orca5hUsedPct: 12,
        orca5hResetsAt: now + 3600,
        orca7dUsedPct: 35,
        orca7dResetsAt: now + 86_400,
        orcaSource: "orca-usage-readings.json",
      },
      antigravity: {
        ...makeSnapshot().antigravity,
        orcaGemini5h: { usedPct: 32, resetsAt: now + 7200 },
        orcaGemini7d: { usedPct: 70, resetsAt: now + 5 * 86_400 },
        orcaThirdParty5h: { usedPct: 0, resetsAt: null },
        orcaThirdParty7d: { usedPct: 5, resetsAt: now + 3 * 86_400 },
      },
    });

    const usedVm = buildQuotaCockpitViewModel(snap, snap.collectedAt, "used");
    expect(usedVm.items.find((i) => i.id === "codex")?.windows.map((w) => w.displayPct)).toEqual([16, 25]);
    expect(usedVm.items.find((i) => i.id === "claude")?.windows.map((w) => w.displayPct)).toEqual([12, 35]);
    expect(usedVm.items.find((i) => i.id === "antigravity")?.windows.map((w) => w.displayPct)).toEqual([32, 70, 0, 5]);
    expect(usedVm.items.find((i) => i.id === "antigravity")?.windows.map((w) => w.shortLabel)).toEqual([
      "Gemini 5ч",
      "Gemini · Нед",
      "Claude/GPT 5ч",
      "Claude/GPT · Нед",
    ]);

    const remVm = buildQuotaCockpitViewModel(snap, snap.collectedAt, "remaining");
    expect(remVm.items.find((i) => i.id === "codex")?.windows.map((w) => w.displayPct)).toEqual([84, 75]);
    expect(remVm.items.find((i) => i.id === "claude")?.windows.map((w) => w.displayPct)).toEqual([88, 65]);
    expect(remVm.items.find((i) => i.id === "antigravity")?.windows.map((w) => w.displayPct)).toEqual([68, 30, 100, 95]);

    // Интерактивный клик: переключение режима и раскрытие строки в hookRuntime
    const storageMap = new Map<string, string>();
    const dispatched: Array<{ type: string; detail?: unknown }> = [];
    vi.stubGlobal("localStorage", {
      getItem: (k: string) => storageMap.get(k) ?? null,
      setItem: (k: string, v: string) => storageMap.set(k, v),
    });
    vi.stubGlobal("window", {
      setInterval: globalThis.setInterval,
      clearInterval: globalThis.clearInterval,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: (ev: { type: string; detail?: unknown }) => {
        dispatched.push(ev);
        return true;
      },
    });
    let tree: ReturnType<typeof QuotaCockpitV4Card> | null = null;
    const renderTree = () => {
      hookRuntime.beginRender();
      tree = QuotaCockpitV4Card({ initialSnapshot: snap });
    };
    hookRuntime.reset(renderTree);
    renderTree();
    const htmlBefore = renderToStaticMarkup(tree!);
    expect(htmlBefore).toContain("Использовано");
    expect(htmlBefore).not.toContain('data-testid="quota-drawer-antigravity"');

    // Находим кнопки по data-testid в React-дереве
    const findByTestId = (node: unknown, id: string): { props?: Record<string, unknown> } | null => {
      if (!node || typeof node !== "object") return null;
      const el = node as { props?: Record<string, unknown> };
      if (el.props?.["data-testid"] === id) return el;
      const children = el.props?.children;
      if (Array.isArray(children)) {
        for (const c of children) {
          const hit = findByTestId(c, id);
          if (hit) return hit;
        }
      } else if (children) {
        return findByTestId(children, id);
      }
      return null;
    };

    const modeBtn = findByTestId(tree, "quota-mode-toggle");
    expect(modeBtn).not.toBeNull();
    (modeBtn!.props!.onClick as () => void)();
    expect(storageMap.get(QUOTA_MODE_STORAGE_KEY)).toBe("remaining");
    expect(dispatched.some((e) => e.type === QUOTA_MODE_EVENT)).toBe(true);

    const agRowBtn = findByTestId(tree, "quota-row-toggle-antigravity");
    (agRowBtn!.props!.onClick as () => void)();
    renderTree();
    const htmlAfter = renderToStaticMarkup(tree!);
    expect(htmlAfter).toContain("Осталось");
    expect(htmlAfter).toContain('data-testid="quota-drawer-antigravity"');
    expect(htmlAfter).toContain("Gemini · 5ч");
    expect(htmlAfter).toContain("Claude/GPT · 5ч");
    expect(htmlAfter).toContain("Проверить шлюз");
  });

  it("выбирает ближайший будущий resetsAt среди всех окон (5ч/7д/3p) для resetSummary и по умолчанию использует режим used", () => {
    const now = Math.floor(Date.now() / 1000);
    const snap = makeSnapshot({
      codex: {
        ...makeSnapshot().codex,
        primaryUsedPercent: 0,
        primaryRemainingPct: 100,
        primaryResetsAt: null,
        primaryResetInSecs: null,
        windowExpired: true,
        secondaryUsedPercent: 30,
        secondaryRemainingPct: 70,
        secondaryResetsAt: now + 5 * 3600 + 10 * 60,
        secondaryResetInSecs: 5 * 3600 + 10 * 60,
      },
      claude: {
        ...makeSnapshot().claude,
        window5hActive: false,
        window5hResetsAt: null,
        window5hResetInSecs: null,
        orca5hUsedPct: 0,
        orca5hResetsAt: null,
        orca7dUsedPct: 42,
        orca7dResetsAt: now + 4 * 3600 + 14 * 60,
      },
      antigravity: {
        ...makeSnapshot().antigravity,
        orcaGemini5h: { usedPct: 0, resetsAt: null },
        orcaGemini7d: { usedPct: 75, resetsAt: now + 4 * 86_400 },
        orcaThirdParty5h: { usedPct: 18, resetsAt: now + 4 * 3600 + 58 * 60 },
        orcaThirdParty7d: { usedPct: 12, resetsAt: now + 3 * 86_400 },
      },
    });
    const vm = buildQuotaCockpitViewModel(snap, now);
    expect(vm.mode).toBe("used");
    expect(vm.items.find((i) => i.id === "codex")?.resetSummary).toBe("Сброс через 5ч 10м");
    expect(vm.items.find((i) => i.id === "claude")?.resetSummary).toBe("Сброс через 4ч 14м");
    expect(vm.items.find((i) => i.id === "antigravity")?.resetSummary).toBe("Сброс через 4ч 58м");
  });

  it("сворачивает отсутствующие локальные инструменты в одну строку и показывает 429-таймер / API-балансы Pro (включая кэш/офлайн)", () => {
    const now = Math.floor(Date.now() / 1000);
    const snap = makeSnapshot({
      proAllowed: true,
      codex: {
        ...makeSnapshot().codex,
        installedOrSeen: false,
      },
      claude: {
        ...makeSnapshot().claude,
        installedOrSeen: false,
      },
      antigravity: {
        ...makeSnapshot().antigravity,
        rateLimited: true,
        recoveryResetsAt: now + 1800,
        recoveryRemainingSecs: 1800,
      },
      deepseek: {
        provider: "deepseek",
        proRequired: false,
        configured: true,
        keyHint: "sk-dee...7890",
        balanceUsd: 12.4,
        currency: "USD",
        limitRemainingUsd: 12.4,
        usageDailyUsd: 0.65,
        usageWeeklyUsd: 3.2,
        fetchedAt: 1_765_000_000,
        stale: true,
        offline: true,
        status: "ok",
        error: null,
      },
      openrouter: {
        provider: "openrouter",
        proRequired: false,
        configured: true,
        keyHint: "sk-or-...1234",
        balanceUsd: 18.75,
        currency: "USD",
        limitRemainingUsd: 18.75,
        usageDailyUsd: 0.2,
        usageWeeklyUsd: 1.5,
        fetchedAt: 1_765_000_000,
        stale: false,
        offline: false,
        status: "ok",
        error: null,
      },
    });

    const html = renderToStaticMarkup(
      createElement(QuotaCockpitV4Card, {
        initialSnapshot: snap,
        initialGuardStatus: {
          enabled: true,
          connected: true,
          device_label: "MacBook Pro",
          endpoint_url: "https://zastava.site",
          last_ack_at: 1,
        },
      }),
    );

    expect(html).toContain("Не найдено на этом ПК: Codex, Claude");
    expect(html).toContain("Лимит 429");
    expect(html).toContain("Сброс через 30м");
    expect(html).toContain("DeepSeek");
    expect(html).toContain("$12.40");
    expect(html).toContain("кэш/офлайн");
    expect(html).toContain("OpenRouter");
    expect(html).toContain("$18.75");
    expect(html).toContain("Запасная комната");
    expect(html).toContain("Откроет другой чистый профиль браузера, если лимит текущего аккаунта закончился");
    expect(html).toContain("Перенести правила и контекст");
    expect(html).toContain("подключены (MacBook Pro)");
    expect(html).toContain('data-explain="quotaDisplayMode"');
    expect(html).toContain('data-explain="quotaRefresh"');
    expect(html).toContain('data-explain="quotaProviderRow"');
    expect(html).toContain('data-explain="quotaReserveRunway"');
    expect(html).toContain('data-explain="quotaAutoTeleport"');

    const unlinkedHtml = renderToStaticMarkup(
      createElement(QuotaCockpitV4Card, {
        initialSnapshot: snap,
        initialGuardStatus: { enabled: false, connected: false, device_label: "", endpoint_url: "", last_ack_at: null },
        onOpenSettings: vi.fn(),
      }),
    );
    expect(unlinkedHtml).toContain('data-explain="telegramGuard"');
  });

  it("balanceOverviewColumns размещает QuotaCockpit в более короткой колонке в wide и в стек в compact", () => {
    const wideShortRight = balanceOverviewColumns({
      compact: false,
      attnCount: 0,
      showWeek: true,
      showStar: true,
      showQuota: true,
      leftBaseHeight: 400,
      rightBaseHeight: 120,
    });
    expect(wideShortRight.quotaRight).toBe(true);
    expect(wideShortRight.quotaLeft).toBe(false);

    const wideShortLeft = balanceOverviewColumns({
      compact: false,
      attnCount: 3,
      showWeek: true,
      showStar: true,
      showQuota: true,
      leftBaseHeight: 280,
      rightBaseHeight: 550,
    });
    expect(wideShortLeft.quotaLeft).toBe(true);
    expect(wideShortLeft.quotaRight).toBe(false);

    const compactRes = balanceOverviewColumns({
      compact: true,
      attnCount: 3,
      showWeek: true,
      showStar: true,
      showQuota: true,
      leftBaseHeight: 280,
      rightBaseHeight: 550,
    });
    expect(compactRes.quotaLeft).toBe(false);
    expect(compactRes.quotaRight).toBe(true);
    expect(compactRes.feedRows).toBe(6);
  });

  it("OverviewV4Screen встраивает карточку Пульта квот через useOverviewColumnBalance", () => {
    const html = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        reports: {},
        activeReport: null,
        state: null,
        refreshing: false,
        auditError: null,
        startupPending: false,
        partial: null,
        currentIp: "185.1.1.1",
        trustScore: 95,
        gatewayStats: null,
        updateInfo: null,
        sysproxyActive: true,
        cliProtected: true,
        killswitchFrozen: false,
        initialQuotaSnapshot: makeSnapshot(),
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
        onOpenChecks: vi.fn(),
        onFixService: vi.fn(),
        onOpenTimezone: vi.fn(),
        onOpenUpdate: vi.fn(),
        onOpenCrashTest: vi.fn(),
        onOpenConnect: vi.fn(),
      }),
    );
    expect(html).toContain('data-testid="quota-cockpit-card"');
    expect(html).toContain("Пульт квот и комнат");
  });

  afterEach(() => {
    hookRuntime.unmount();
    quotaApiMocks.getQuotaCockpitSnapshot.mockReset();
    quotaApiMocks.getGuardBridgeStatus.mockReset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("не зацикливает IPC при монтировании, а локально обновляется каждые 60с и при focus/visibilitychange (includeNetwork=false)", async () => {
    vi.useFakeTimers();
    const winListeners = new Map<string, Array<() => void>>();
    const docListeners = new Map<string, Array<() => void>>();
    vi.stubGlobal("window", {
      setInterval: globalThis.setInterval,
      clearInterval: globalThis.clearInterval,
      addEventListener: (ev: string, cb: () => void) => {
        winListeners.set(ev, [...(winListeners.get(ev) ?? []), cb]);
      },
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal("document", {
      visibilityState: "visible",
      addEventListener: (ev: string, cb: () => void) => {
        docListeners.set(ev, [...(docListeners.get(ev) ?? []), cb]);
      },
      removeEventListener: vi.fn(),
    });
    const snap = makeSnapshot();
    quotaApiMocks.getQuotaCockpitSnapshot.mockResolvedValue(snap);
    quotaApiMocks.getGuardBridgeStatus.mockResolvedValue(null);

    const render = () => {
      hookRuntime.beginRender();
      QuotaCockpitV4Card({ onToast: () => {} });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();

    await vi.advanceTimersByTimeAsync(200);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledTimes(1);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledWith(false);

    // 5с не триггерит лишних запросов; 60с делает локальный рефетч (false)
    await vi.advanceTimersByTimeAsync(5_000);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(55_000);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledTimes(2);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenLastCalledWith(false);

    winListeners.get("focus")?.forEach((cb) => cb());
    await vi.advanceTimersByTimeAsync(10);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledTimes(3);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenLastCalledWith(false);

    docListeners.get("visibilitychange")?.forEach((cb) => cb());
    await vi.advanceTimersByTimeAsync(10);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenCalledTimes(4);
    expect(quotaApiMocks.getQuotaCockpitSnapshot).toHaveBeenLastCalledWith(false);
  });
});
