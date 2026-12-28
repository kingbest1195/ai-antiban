import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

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
    beginRender() { cursor = 0; },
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
        slots.push({ kind: "effect", deps: undefined });
        pendingEffects.push({ slotIdx: idx, fn, deps });
        return;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
      if (depsChanged(slot.deps, deps)) pendingEffects.push({ slotIdx: idx, fn, deps });
    },
  };
});

const supporterApiMocks = vi.hoisted(() => ({
  applyPresetDeepLink: vi.fn(),
  activateProToken: vi.fn(),
}));

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)) as typeof actual.useState,
    useRef: ((init: unknown) =>
      hookRuntime.isActive() ? hookRuntime.useRef(init) : actual.useRef(init)) as typeof actual.useRef,
    useCallback: ((fn: (...args: never[]) => unknown, deps: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useCallback(fn, deps) : actual.useCallback(fn, deps)) as typeof actual.useCallback,
    useMemo: ((fn: () => unknown, deps: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useMemo(fn, deps) : actual.useMemo(fn, deps)) as typeof actual.useMemo,
    useEffect: ((fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps)) as typeof actual.useEffect,
  };
});

vi.mock("../../utils/api/supporter", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api/supporter")>();
  return {
    ...actual,
    applyPresetDeepLink: supporterApiMocks.applyPresetDeepLink,
  };
});

vi.mock("../../utils/api/pro", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api/pro")>();
  return {
    ...actual,
    activateProToken: supporterApiMocks.activateProToken,
  };
});
import alertWindowRaw from "../../features/alert/AlertWindow.tsx?raw";
import checkoutAlertRaw from "../../features/alert/CheckoutAlertView.tsx?raw";
import type { AppStateData, RiskInterceptPayload } from "../../types";
import type { OverviewScreenProps } from "../../features/overview/OverviewScreen";
import { OverviewV4Screen } from "../../features/overview/OverviewV4Screen";
import { AlertWindow } from "../../features/alert/AlertWindow";
import { AiRhythmModal } from "../../features/ai-dna/AiRhythmModal";
import { ConnectSalesCards } from "../../features/connect/ConnectSalesCards";
import { ConnectScreen } from "../../features/connect/ConnectScreen";
import { GuidesScreen } from "../../features/guides/GuidesScreen";
import { WatchdogMascot } from "../../features/mascot/WatchdogMascot";
import { SettingsV4Screen } from "../../features/settings/SettingsV4Screen";
import {
  GIFT_72H_BOT_URL,
  StarNudgeBanner,
  ZASTAVA_BOT_URL,
  ZASTAVA_GIFT_72H_URL,
  ZASTAVA_SITE_UTILITIES,
  dispatchDeepLinkRoute,
  isCrisisNetworkState,
  useV33ShellController,
} from "../../features/supporter";
import { AboutModal } from "../AboutModal";

vi.mock("../../ui/Modal", () => ({
  Modal: ({ open, title, children, footer }: { open: boolean; title: string; children?: unknown; footer?: unknown }) =>
    open ? createElement("div", { "data-modal": title }, children as never, footer as never) : null,
}));

function makeOverview(over: Partial<OverviewScreenProps> = {}): OverviewScreenProps {
  const state: AppStateData = {
    pinned_ip: null,
    strict_pinning_enabled: true,
    ip_history: {},
    session_allowed_providers: [],
    blocked_providers: [],
    dismissed_hints: [],
  };
  return {
    reports: {},
    activeReport: null,
    state,
    refreshing: false,
    auditError: null,
    startupPending: false,
    partial: null,
    currentIp: "185.212.102.40",
    trustScore: 98,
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
    ...over,
  };
}

describe("v3.3.0 Desktop Wiring: deep-link pre-routing, modals, anti-crisis & human copy", () => {
  it("предроутит zastava://supporter и zastava://preset до DeepLinkModal, пропуская KeyV2 без изменений", () => {
    const onSupporterLink = vi.fn();
    const onPresetLink = vi.fn();
    const onRouteKey = vi.fn();
    const onInvalidDeepLink = vi.fn();
    const handlers = { onSupporterLink, onPresetLink, onRouteKey, onInvalidDeepLink };

    const supporterUrl = "zastava://supporter/eyJ2IjoxfQ.dGVzdHNpZw";
    const presetUrl = "zastava://preset/eyJ2IjoxLCJuYW1lIjoiTkwifQ";
    const keyV2Url = "zastava://eyJ2IjoyLCJob3N0IjoiMS4xLjEuMSJ9";

    expect(dispatchDeepLinkRoute(supporterUrl, handlers).kind).toBe("supporter");
    expect(onSupporterLink).toHaveBeenCalledWith(supporterUrl);
    expect(onRouteKey).not.toHaveBeenCalled();

    expect(dispatchDeepLinkRoute(presetUrl, handlers).kind).toBe("preset");
    expect(onPresetLink).toHaveBeenCalledWith(presetUrl);
    expect(onRouteKey).not.toHaveBeenCalled();

    const onProTokenLink = vi.fn();
    const proUrl = "zastava://pro/abc.def";
    expect(dispatchDeepLinkRoute(proUrl, { ...handlers, onProTokenLink }).kind).toBe("pro_token");
    expect(onProTokenLink).toHaveBeenCalledWith(proUrl);
    expect(onRouteKey).not.toHaveBeenCalled();

    expect(dispatchDeepLinkRoute(keyV2Url, handlers).kind).toBe("route_key");
    expect(onRouteKey).toHaveBeenCalledWith(keyV2Url);

    onRouteKey.mockClear();
    dispatchDeepLinkRoute("zastava://supporter/broken-no-sig", handlers);
    dispatchDeepLinkRoute("zastava://preset/not.base64url", handlers);
    expect(onInvalidDeepLink).toHaveBeenCalledTimes(2);
    expect(onRouteKey).not.toHaveBeenCalled();
  });

  it("антикризисный инвариант: StarNudgeBanner скрыт в кризисе и никогда не попадает в alert-popup", () => {
    expect(isCrisisNetworkState({ sysproxyActive: true, verdictTone: "ok" })).toBe(false);
    expect(isCrisisNetworkState({ killswitchFrozen: true })).toBe(true);
    expect(isCrisisNetworkState({ sysproxyActive: false })).toBe(true);
    expect(isCrisisNetworkState({ overallStatus: "red" })).toBe(true);
    expect(isCrisisNetworkState({ verdictTone: "danger" })).toBe(true);
    expect(isCrisisNetworkState({ routeUnavailable: true })).toBe(true);
    expect(isCrisisNetworkState({ hasInterceptAlert: true })).toBe(true);

    const activeState = { star_prompt_dismissed: false, ai_dna_hide_vpn: false, supporter: null };
    const dismissedState = { star_prompt_dismissed: true, ai_dna_hide_vpn: false, supporter: null };

    const calmHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...makeOverview(),
        v33State: activeState,
      }),
    );
    expect(calmHtml).toContain("Поставить звезду ★");

    const dismissedHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...makeOverview(),
        v33State: dismissedState,
      }),
    );
    expect(dismissedHtml).not.toContain("Поставить звезду ★");

    for (const crisisProps of [
      makeOverview({ killswitchFrozen: true }),
      makeOverview({ sysproxyActive: false }),
      { ...makeOverview(), hasActiveAlertWindow: true },
    ]) {
      const crisisHtml = renderToStaticMarkup(
        createElement(OverviewV4Screen, { ...crisisProps, v33State: activeState }),
      );
      expect(crisisHtml).not.toContain("Поставить звезду ★");
      expect(crisisHtml).not.toContain("Поддержать проект");
    }

    expect(renderToStaticMarkup(createElement(StarNudgeBanner, { visible: true, isCrisis: true }))).toBe("");

    const alertPayload: RiskInterceptPayload = {
      id: "crisis-1",
      provider: "anthropic",
      host: "claude.ai",
      report: null,
      ttl_seconds: 60,
      scope: "network",
      detected_at_ms: 1,
      phase: "ready",
    };
    const alertHtml = renderToStaticMarkup(createElement(AlertWindow, { initialPayload: alertPayload }));
    for (const banned of ["Поддержать проект", "Поставить звезду", "gift_create", "support_goal1", "StarNudgeBanner"]) {
      expect(alertHtml).not.toContain(banned);
      expect(alertWindowRaw).not.toContain(banned);
      expect(checkoutAlertRaw).not.toContain(banned);
    }
  });

  it("рендерит ночной скин в AiRhythmModal и золотой щит Стража в AboutModal / SettingsV4Screen", () => {
    const aiHtml = renderToStaticMarkup(
      createElement(AiRhythmModal, {
        open: true,
        onClose: vi.fn(),
        initialSummary: {
          window_days: 7,
          product_totals: [{ product: "claude", hits: 40, share_pct: 100 }],
          top_product: "claude",
          top_stack: ["claude"],
          peak_local_hour: 23,
          hours_local: Array(24).fill(0),
          total_ai_hits: 40,
          active_days: 3,
          estimated_ai_hours: 4,
          total_intercepted_leaks: 0,
          window_intercepted_leaks: 0,
          leak_free_streak_days: 3,
          payments_without_kyc: 0,
          is_first_session: true,
        },
      }),
    );
    expect(aiHtml).toContain('data-mascot-state="night"');

    const nightGuardianHtml = renderToStaticMarkup(
      createElement(WatchdogMascot, { state: "night", guardian: true }),
    );
    expect(nightGuardianHtml).toContain('data-mascot-state="night"');
    expect(nightGuardianHtml).toContain('data-mascot-guardian="true"');

    const overviewCrisisHtml = renderToStaticMarkup(
      createElement(OverviewV4Screen, {
        ...makeOverview({ killswitchFrozen: true }),
        v33State: { star_prompt_dismissed: false, ai_dna_hide_vpn: false, supporter: null },
      }),
    );
    expect(overviewCrisisHtml).not.toContain("Поставить звезду ★");

    const aboutHtml = renderToStaticMarkup(
      createElement(AboutModal, {
        open: true,
        onClose: vi.fn(),
        version: "3.3.0",
        onSupport: vi.fn(),
        isGuardian: true,
        onOpenAiRhythm: vi.fn(),
        onOpenSupporter: vi.fn(),
      }),
    );
    expect(aboutHtml).toContain("Ваша неделя в ИИ / AI-ритм");
    expect(aboutHtml).toContain("Поддержать проект");
    expect(aboutHtml).not.toContain("Поддержать проект ❤️");
    expect(aboutHtml).toContain("Застава не связана с Anthropic, OpenAI и Google.");
    expect(aboutHtml).toContain("Страж Заставы");
    expect(aboutHtml).toContain("@zastava_app_bot");
    expect(aboutHtml).toContain(ZASTAVA_BOT_URL);
    for (const u of ZASTAVA_SITE_UTILITIES) {
      expect(aboutHtml).toContain(u.url);
    }

    const settingsHtml = renderToStaticMarkup(
      createElement(SettingsV4Screen, {
        autoUpdateEnabled: true,
        onToggleAutoUpdate: vi.fn(async () => {}),
        isGuardian: true,
        onOpenAiRhythm: vi.fn(),
        onOpenSupporter: vi.fn(),
      }),
    );
    expect(settingsHtml).toContain("Ваша неделя в ИИ / AI-ритм");
    expect(settingsHtml).toContain("Поддержать проект");
    expect(settingsHtml).toContain("Застава не связана с Anthropic, OpenAI и Google.");
    expect(settingsHtml).toContain("Страж Заставы");
    expect(settingsHtml).toContain("@zastava_app_bot");
    for (const u of ZASTAVA_SITE_UTILITIES) {
      expect(settingsHtml).toContain(u.url);
    }
  });

  it("GuidesScreen и Connect flow содержат подарок 5 дней Прокси для ИИ, ссылки zastava.site, каталог v2 и «Для продвинутых» для VPS", () => {
    const guidesHtml = renderToStaticMarkup(createElement(GuidesScreen));
    expect(guidesHtml).toContain("Подарить другу 5 дней");
    expect(guidesHtml).toContain("5 дней и 2 ГБ чистого прокси без карты");
    expect(guidesHtml).toContain("Подарить 5 дней в Telegram");
    expect(guidesHtml).not.toMatch(
      /zs-row__trail[^>]*>[^<]*<button[^>]*>(?:Подарить|Получить 5 дней|Выбрать пакет|Открыть сценарий|Оставить заявку|Перейти в Kupikod)/,
    );
    expect(GIFT_72H_BOT_URL).toBe(ZASTAVA_GIFT_72H_URL);
    expect(ZASTAVA_GIFT_72H_URL).toBe("https://t.me/zastava_app_bot?start=gift_create");
    expect(guidesHtml).toContain("Прокси для ИИ — 5 дней бесплатно");
    expect(guidesHtml).toContain("IPRoyal");
    expect(guidesHtml).toContain("Gemini / Antigravity");
    expect(guidesHtml).toContain("Настройка под ключ");
    expect(guidesHtml).toContain("Kupikod");
    for (const u of ZASTAVA_SITE_UTILITIES) {
      expect(guidesHtml).toContain(u.url);
    }

    const salesHtml = renderToStaticMarkup(
      createElement(ConnectSalesCards, {
        routes: [],
        hasRoutes: false,
        isLegacyConfigured: false,
        inputKey: "",
        addScope: "all",
        error: null,
        connecting: false,
        onInputKeyChange: vi.fn(),
        onAddScopeChange: vi.fn(),
        onAddKey: vi.fn(),
        onOpenGuide: vi.fn(),
      }),
    );
    expect(salesHtml).toContain("Для продвинутых: свой сервер (VPS)");
    expect(salesHtml).toContain("<details");
    expect(salesHtml).toContain("Timeweb Cloud");
    expect(salesHtml).toContain("HostVDS");

    const connectHtml = renderToStaticMarkup(
      createElement(ConnectScreen, {
        state: null,
        routesSnapshot: { routes: [], default_route_id: null, provider_routes: {}, effective: {}, dangling: [] },
        currentIp: "95.165.10.22",
        currentCountry: "RU",
        onRefreshState: vi.fn(async () => {}),
        onOpenGuide: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    expect(connectHtml).toContain("Подарить другу 5 дней");
    expect(connectHtml).toContain("5 дней и 2 ГБ чистого прокси без карты");
    expect((connectHtml.match(/zs-btn--primary/g) ?? []).length).toBeLessThanOrEqual(1);
  });

  afterEach(() => {
    hookRuntime.unmount();
    supporterApiMocks.applyPresetDeepLink.mockReset();
    supporterApiMocks.activateProToken.mockReset();
  });

  it("useV33ShellController применяет пресет через applyPresetDeepLink, обновляет состояние и показывает тост только после успеха", async () => {
    const showToast = vi.fn();
    const onRouteKey = vi.fn();
    const onPresetApplied = vi.fn(async () => {});
    let ctrl!: ReturnType<typeof useV33ShellController>;
    const render = () => {
      hookRuntime.beginRender();
      ctrl = useV33ShellController({ showToast, onRouteKey, onPresetApplied });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await new Promise((r) => setTimeout(r, 0));

    const presetUrl = "zastava://preset/eyJ2IjoxLCJuYW1lIjoiTkwifQ";
    const preview = { v: 1, name: "Чистый NL", preferred_country: "NL", ai_domains_only: true };
    ctrl.handleIncomingDeepLink(presetUrl);
    await new Promise((r) => setTimeout(r, 0));
    expect(ctrl.pendingPresetUrl).toBe(presetUrl);

    // При ошибке бэкенда тост успеха не показывается и onPresetApplied не вызывается
    supporterApiMocks.applyPresetDeepLink.mockRejectedValueOnce(new Error("permission denied"));
    await expect(ctrl.handleApplyPreset(preview)).rejects.toThrow("permission denied");
    expect(showToast).not.toHaveBeenCalled();
    expect(onPresetApplied).not.toHaveBeenCalled();

    // После успешного applyPresetDeepLink обновляется состояние и показывается тост
    supporterApiMocks.applyPresetDeepLink.mockResolvedValueOnce({
      name: "Чистый NL",
      preferred_country: "NL",
      ai_domains_only: true,
      applied_fields: ["preferred_country", "ai_domains_only"],
    });
    const applied = await ctrl.handleApplyPreset(preview);
    expect(applied?.applied_fields).toEqual(["preferred_country", "ai_domains_only"]);
    expect(supporterApiMocks.applyPresetDeepLink).toHaveBeenCalledWith(presetUrl);
    expect(onPresetApplied).toHaveBeenCalledTimes(1);
    expect(showToast).toHaveBeenCalledWith(
      "Пресет «Чистый NL» применён",
      expect.stringContaining("Рекомендуемая страна: NL"),
      "success",
    );

    ctrl.clearPresetDeepLink();
    await new Promise((r) => setTimeout(r, 0));
    expect(ctrl.pendingPresetUrl).toBeNull();
    expect(ctrl.pendingPreset).toBeNull();
  });

  it("useV33ShellController обрабатывает zastava://pro/... через activateProToken с тостом и обновлением состояния", async () => {
    const showToast = vi.fn();
    const onRouteKey = vi.fn();
    const onSetupBundleChanged = vi.fn(async () => {});
    let ctrl!: ReturnType<typeof useV33ShellController>;
    const render = () => {
      hookRuntime.beginRender();
      ctrl = useV33ShellController({ showToast, onRouteKey, onSetupBundleChanged });
    };
    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await new Promise((r) => setTimeout(r, 0));

    const proUrl = "zastava://pro/abc.def";
    supporterApiMocks.activateProToken.mockResolvedValueOnce({
      access: { kind: "pro_active", plan: "pro", expires_at: 1_800_000_000 },
      is_pro_allowed: true,
      plan: "pro",
      expires_at: 1_800_000_000,
      grace_hours: 72,
      activated_via: "deep_link",
    });

    const route = ctrl.handleIncomingDeepLink(proUrl);
    expect(route.kind).toBe("pro_token");
    await new Promise((r) => setTimeout(r, 0));

    expect(onRouteKey).not.toHaveBeenCalled();
    expect(supporterApiMocks.activateProToken).toHaveBeenCalledWith(proUrl);
    expect(onSetupBundleChanged).toHaveBeenCalledTimes(1);
    expect(showToast).toHaveBeenCalledWith(
      "Zastava Pro активирован",
      expect.stringContaining("Тариф pro"),
      "success",
    );

    showToast.mockClear();
    supporterApiMocks.activateProToken.mockRejectedValueOnce(new Error("invalid signature"));
    ctrl.handleIncomingDeepLink("zastava://pro/bad.sig");
    await new Promise((r) => setTimeout(r, 0));
    expect(showToast).toHaveBeenCalledWith(
      "Не удалось активировать Pro",
      expect.any(String),
      "error",
    );
  });
});
