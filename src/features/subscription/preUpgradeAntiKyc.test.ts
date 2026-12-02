import type { ReactElement } from "react";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  PassportVerificationResult,
  PaymentPassport,
  PersonaRiskReport,
  PostPaymentQuarantineStatus,
  RiskInterceptPayload,
} from "../../types";
import type { StartupProof } from "../../utils/api/startupProof";

const hookRuntime = vi.hoisted(() => {
  type HookSlot =
    | { kind: "state"; value: unknown }
    | { kind: "ref"; value: { current: unknown } }
    | { kind: "memo"; deps: unknown[] | undefined; value: unknown }
    | { kind: "effect"; deps: unknown[] | undefined; cleanup?: () => void };

  let slots: HookSlot[] = [];
  let cursor = 0;
  let pendingEffects: Array<{ slotIdx: number; fn: () => void | (() => void); deps: unknown[] | undefined }> = [];
  let currentRender: (() => void) | null = null;

  function depsChanged(prev: unknown[] | undefined, next: unknown[] | undefined): boolean {
    if (!prev || !next || prev.length !== next.length) return true;
    for (let i = 0; i < prev.length; i++) if (!Object.is(prev[i], next[i])) return true;
    return false;
  }

  return {
    reset(renderFn: () => void) {
      for (const s of slots) if (s.kind === "effect") s.cleanup?.();
      slots = [];
      cursor = 0;
      pendingEffects = [];
      currentRender = renderFn;
    },
    beginRender() {
      cursor = 0;
    },
    flushEffects() {
      const queue = pendingEffects;
      pendingEffects = [];
      for (const item of queue) {
        const slot = slots[item.slotIdx] as Extract<HookSlot, { kind: "effect" }>;
        slot.cleanup?.();
        slot.deps = item.deps;
        const cleanup = item.fn();
        slot.cleanup = typeof cleanup === "function" ? cleanup : undefined;
      }
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = typeof initial === "function" ? (initial as () => T)() : initial;
        slots.push({ kind: "state", value: val });
      }
      const slot = slots[idx] as Extract<HookSlot, { kind: "state" }>;
      const setState = (next: T | ((prev: T) => T)) => {
        const resolved = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
        if (!Object.is(slot.value, resolved)) {
          slot.value = resolved;
          if (currentRender) {
            currentRender();
            this.flushEffects();
          }
        }
      };
      return [slot.value as T, setState];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: initial } });
      return (slots[idx] as Extract<HookSlot, { kind: "ref" }>).value as { current: T };
    },
    useMemo<T>(factory: () => T, deps: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        const value = factory();
        slots.push({ kind: "memo", deps, value });
        return value;
      }
      const slot = slots[idx] as Extract<HookSlot, { kind: "memo" }>;
      if (depsChanged(slot.deps, deps)) {
        slot.deps = deps;
        slot.value = factory();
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
      } else {
        const slot = slots[idx] as Extract<HookSlot, { kind: "effect" }>;
        if (depsChanged(slot.deps, deps)) pendingEffects.push({ slotIdx: idx, fn, deps });
      }
    },
  };
});

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: hookRuntime.useState.bind(hookRuntime),
    useRef: hookRuntime.useRef.bind(hookRuntime),
    useMemo: hookRuntime.useMemo.bind(hookRuntime),
    useCallback: hookRuntime.useCallback.bind(hookRuntime),
    useEffect: hookRuntime.useEffect.bind(hookRuntime),
  };
});

const basePassport: PaymentPassport = {
  profileId: "cr-upgrade",
  binPrefix: "44661412",
  cardCountry: "US",
  channel: "directCard",
  billingCountry: "US",
  exitIp: "23.45.67.89",
  exitAsn: 7922,
  paidAt: 1_760_000_000,
};

const apiMocks = vi.hoisted(() => ({
  verifyPaymentPassport: vi.fn(
    async (): Promise<PassportVerificationResult> => ({
      matched: true,
      mismatches: [],
      warnings: [],
      passport: basePassport,
    }),
  ),
  getPaymentPassport: vi.fn(async (): Promise<PaymentPassport | null> => basePassport),
  getPostPaymentQuarantineStatus: vi.fn(
    async (): Promise<PostPaymentQuarantineStatus> => ({
      active: true,
      remainingHours: 48,
      remainingSecs: 48 * 3600,
      quarantine: {
        startedAt: 1_760_000_000,
        expiresAt: 1_760_259_200,
        pinnedRouteId: "r-us",
        pinnedExitIp: "23.45.67.89",
        pinnedAsn: 7922,
        pinnedCountry: "US",
        overriddenAt: null,
      },
      warning: null,
    }),
  ),
  getStartupProof: vi.fn(
    async (): Promise<StartupProof> => ({
      process_started_ms: 1_700_000_000_000,
      proxy_bound_ms: 1_700_000_000_900,
      protection_on_ms: 1_700_000_001_400,
      protection_delay_ms: 1400,
      apps: [{ name: "Claude", started_at_ms: 1_700_000_005_000, verdict: "after_protection" }],
      log_path: null,
    }),
  ),
  evaluatePaymentReadiness: vi.fn(async (params: Record<string, unknown>) => ({
    score: 95,
    tier: "green" as const,
    axes: {
      networkBase: { id: "network_base", label: "Подключение", score: 25, maxScore: 25, status: "ok" as const, notes: [] },
      cardBin: { id: "card_bin", label: "Карта", score: 30, maxScore: 30, status: "ok" as const, notes: [] },
      geoBillingParity: { id: "geo_billing_parity", label: "Совпадение стран", score: 25, maxScore: 25, status: "ok" as const, notes: [] },
      channelEnvWarmup: { id: "channel_env_warmup", label: "Среда и прогрев", score: 15, maxScore: 20, status: "ok" as const, notes: [] },
    },
    warnings: [],
    blockers: [],
    recommendedAction: null,
    requiresMatchingBilling: true,
    failClosedBin: false,
    channel: (params.channel as "directCard") ?? "directCard",
    evaluatedAt: 1,
  })),
  getPersonaRiskReport: vi.fn(
    async (): Promise<PersonaRiskReport> => ({
      score: 20,
      level: "low",
      factors: [],
      self_check: {
        bought_or_grey_account: false,
        virtual_sms_used: false,
        reseller_payment_used: false,
        multi_account_same_browser: false,
      },
      recommended_actions: [],
      evaluated_at: 1,
    }),
  ),
}));

vi.mock("../../utils/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api")>();
  return { ...actual, ...apiMocks };
});

vi.mock("../../utils/api/sos", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api/sos")>();
  return { ...actual, getPersonaRiskReport: apiMocks.getPersonaRiskReport };
});

import { subscription as copy } from "../../shared/copy/ru";
import { Button, Select } from "../../ui";
import { CheckoutAlertView } from "../alert/CheckoutAlertView";
import { PersonaRiskCard } from "../bunker/PersonaRiskCard";
import { AntiKycWarningCard } from "./AntiKycWarningCard";
import { PaymentFlowPanel } from "./PaymentFlowPanel";
import { PaymentReadinessCard } from "./PaymentReadinessCard";
import { PreUpgradeShieldCard } from "./PreUpgradeShieldCard";
import { evaluatePreUpgradeShield } from "./preUpgradeShield";

function collectElements(
  node: unknown,
  predicate: (el: ReactElement<Record<string, unknown>>) => boolean,
  out: ReactElement<Record<string, unknown>>[] = [],
): ReactElement<Record<string, unknown>>[] {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) collectElements(item, predicate, out);
    return out;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if ("type" in el && "props" in el) {
    if (predicate(el)) out.push(el);
    if (el.props?.children) collectElements(el.props.children, predicate, out);
    if (el.props?.action) collectElements(el.props.action, predicate, out);
    if (el.props?.aside) collectElements(el.props.aside, predicate, out);
    if (el.props?.trail) collectElements(el.props.trail, predicate, out);
  }
  return out;
}

function mountNode(renderFn: () => unknown) {
  let tree: unknown = null;
  const render = () => {
    hookRuntime.beginRender();
    tree = renderFn();
  };
  hookRuntime.reset(render);
  render();
  hookRuntime.flushEffects();
  return {
    get tree() {
      return tree;
    },
    async settle() {
      for (let i = 0; i < 8; i++) {
        await Promise.resolve();
      }
      hookRuntime.flushEffects();
    },
  };
}

function renderEl(node: unknown): string {
  return renderToStaticMarkup(node as ReactElement);
}

describe("Pre-Upgrade Shield ($20 -> $100) & Anti-KYC Crisis Card", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMocks.verifyPaymentPassport.mockResolvedValue({
      matched: true,
      mismatches: [],
      warnings: [],
      passport: basePassport,
    });
    apiMocks.getPostPaymentQuarantineStatus.mockResolvedValue({
      active: true,
      remainingHours: 48,
      remainingSecs: 48 * 3600,
      quarantine: {
        startedAt: 1_760_000_000,
        expiresAt: 1_760_259_200,
        pinnedRouteId: "r-us",
        pinnedExitIp: "23.45.67.89",
        pinnedAsn: 7922,
        pinnedCountry: "US",
        overriddenAt: null,
      },
      warning: null,
    });
    apiMocks.getStartupProof.mockResolvedValue({
      process_started_ms: 1_700_000_000_000,
      proxy_bound_ms: 1_700_000_000_900,
      protection_on_ms: 1_700_000_001_400,
      protection_delay_ms: 1400,
      apps: [{ name: "Claude", started_at_ms: 1_700_000_005_000, verdict: "after_protection" }],
      log_path: null,
    });
  });

  it("выбор тарифа апгрейда $20 → $100 (claude_max) автоматически запускает verify_payment_passport", async () => {
    const mounted = mountNode(() =>
      PaymentReadinessCard({
        profileId: "cr-upgrade",
        channel: "directCard",
        exitCountry: "US",
        exitIp: "23.45.67.89",
        exitAsn: 7922,
        billingCountry: "US",
        inCleanRoom: true,
      }),
    );
    await mounted.settle();

    expect(apiMocks.verifyPaymentPassport).not.toHaveBeenCalled();

    const serviceSelect = collectElements(
      mounted.tree,
      (el) => el.type === Select && el.props.label === copy.readiness.serviceLabel,
    )[0];
    expect(serviceSelect).toBeDefined();
    (serviceSelect.props.onChange as (e: { target: { value: string } }) => void)({
      target: { value: "claude_max" },
    });
    await mounted.settle();

    const shieldEl = collectElements(mounted.tree, (el) => el.type === PreUpgradeShieldCard)[0];
    expect(shieldEl).toBeDefined();
    expect(shieldEl.props.plan).toBe("max");
    expect(shieldEl.props.targetService).toBe("claude_max");

    const shieldMount = mountNode(() =>
      PreUpgradeShieldCard(shieldEl.props as unknown as Parameters<typeof PreUpgradeShieldCard>[0]),
    );
    await shieldMount.settle();

    expect(apiMocks.verifyPaymentPassport).toHaveBeenCalledWith(
      "cr-upgrade",
      expect.objectContaining({
        billingCountry: "US",
        channel: "directCard",
        exitIp: "23.45.67.89",
        exitAsn: 7922,
      }),
    );
    expect(renderEl(shieldMount.tree)).toContain(copy.preUpgrade.okTitle);
  });

  it("повторная оплата в PaymentFlowPanel (App Store) запускает verifyPaymentPassport по кнопке проверки", async () => {
    const flowMount = mountNode(() =>
      PaymentFlowPanel({
        initialFlow: "app_store",
        profileId: "cr-upgrade",
        exitIp: "23.45.67.89",
        exitAsn: 7922,
        exitCountry: "US",
        inCleanRoom: true,
      }),
    );
    await flowMount.settle();

    const shieldEl = collectElements(flowMount.tree, (el) => el.type === PreUpgradeShieldCard)[0];
    const shieldMount = mountNode(() =>
      PreUpgradeShieldCard(shieldEl.props as unknown as Parameters<typeof PreUpgradeShieldCard>[0]),
    );
    await shieldMount.settle();

    expect(apiMocks.verifyPaymentPassport).not.toHaveBeenCalled();
    const checkBtn = collectElements(
      shieldMount.tree,
      (el) => el.type === Button && String(el.props.children).includes(copy.preUpgrade.checkBtn),
    )[0];
    expect(checkBtn).toBeDefined();
    (checkBtn.props.onClick as () => void)();
    await shieldMount.settle();

    expect(apiMocks.verifyPaymentPassport).toHaveBeenCalledTimes(1);
  });

  it("красный стоп-сигнал для всех 4 условий: смена страны карты/адреса, смена страны IP, датацентр/VPS ASN и Startup Proof before_protection", async () => {
    // 1. Смена страны карты / адреса оплаты относительно паспорта
    apiMocks.verifyPaymentPassport.mockResolvedValueOnce({
      matched: false,
      mismatches: [
        "Страна карты (Германия) не совпадает с памяткой (Соединенные Штаты).",
        "Страна адреса оплаты (Германия) не совпадает с памяткой (Соединенные Штаты).",
      ],
      warnings: [],
      passport: basePassport,
    });
    const m1 = mountNode(() =>
      PreUpgradeShieldCard({
        profileId: "cr-upgrade",
        plan: "max",
        targetService: "claude_max",
        currentCardCountry: "DE",
        currentBillingCountry: "DE",
        currentExitCountry: "US",
        currentExitIp: "23.45.67.89",
        currentExitAsn: 7922,
      }),
    );
    await m1.settle();
    const html1 = renderEl(m1.tree);
    expect(html1).toContain("zs-banner--danger");
    expect(html1).toContain(copy.preUpgrade.stopTitle);
    expect(html1).toContain("апгрейда $20 → $100 почти гарантированно вызовет бан");
    expect(html1).toContain("Страна карты (Германия) не совпадает");

    // 2. Смена страны выходного IP
    const m2 = mountNode(() =>
      PreUpgradeShieldCard({
        profileId: "cr-upgrade",
        plan: "max",
        targetService: "claude_max",
        currentCardCountry: "US",
        currentBillingCountry: "US",
        currentExitCountry: "NL",
        currentExitIp: "185.212.102.40",
        currentExitAsn: 7922,
      }),
    );
    await m2.settle();
    const html2 = renderEl(m2.tree);
    expect(html2).toContain("zs-banner--danger");
    expect(html2).toContain("Страна выходного IP изменилась");

    // 3. Текущий exit_asn относится к датацентровому / VPS-пулу (Hetzner AS24940)
    apiMocks.verifyPaymentPassport.mockResolvedValueOnce({
      matched: true,
      mismatches: [],
      warnings: [
        "Текущий выходной узел AS24940 (Hetzner Online GmbH) относится к датацентровому / VPS-пулу — при апгрейде или повторной оплате это повышает риск проверки.",
      ],
      passport: { ...basePassport, exitAsn: 24940 },
    });
    const m3 = mountNode(() =>
      PreUpgradeShieldCard({
        profileId: "cr-upgrade",
        plan: "max",
        targetService: "claude_max",
        currentCardCountry: "US",
        currentBillingCountry: "US",
        currentExitCountry: "US",
        currentExitIp: "23.45.67.89",
        currentExitAsn: 24940,
      }),
    );
    await m3.settle();
    const html3 = renderEl(m3.tree);
    expect(html3).toContain("zs-banner--danger");
    expect(html3).toContain("датацентровому / VPS-пулу");

    // Проверка pure-хелпера без внешнего warning (fallback по списку датацентровых ASN)
    const dcDirect = evaluatePreUpgradeShield({
      verification: { matched: true, mismatches: [], warnings: [], passport: basePassport },
      passportMissing: false,
      quarantine: null,
      startupProof: null,
      currentCardCountry: "US",
      currentBillingCountry: "US",
      currentExitCountry: "US",
      currentExitIp: "23.45.67.89",
      currentExitAsn: 14061,
    });
    expect(dcDirect.stopSignal).toBe(true);
    expect(dcDirect.stopReasons.some((r) => r.includes("AS14061"))).toBe(true);

    // 4. Startup Proof показывает приложение в состоянии before_protection
    apiMocks.getStartupProof.mockResolvedValueOnce({
      process_started_ms: 1_700_000_000_000,
      proxy_bound_ms: 1_700_000_000_900,
      protection_on_ms: 1_700_000_001_400,
      protection_delay_ms: 1400,
      apps: [{ name: "Claude", started_at_ms: 1_699_999_980_000, verdict: "before_protection" }],
      log_path: null,
    });
    const m4 = mountNode(() =>
      PreUpgradeShieldCard({
        profileId: "cr-upgrade",
        plan: "max",
        targetService: "claude_max",
        currentCardCountry: "US",
        currentBillingCountry: "US",
        currentExitCountry: "US",
        currentExitIp: "23.45.67.89",
        currentExitAsn: 7922,
      }),
    );
    await m4.settle();
    const html4 = renderEl(m4.tree);
    expect(html4).toContain("zs-banner--danger");
    expect(html4).toContain("запущено до включения защиты (Claude)");
  });

  it("Anti-KYC карточка рендерит точный текст (~98% + НЕ загружайте документы РФ) и прямую кнопку перехода в Бункер в PayShield и PersonaRiskCard", async () => {
    const onBunkerPay = vi.fn();
    const flowMount = mountNode(() =>
      PaymentFlowPanel({
        initialFlow: "app_store",
        exitCountry: "US",
        inCleanRoom: true,
        onNavigateToBunker: onBunkerPay,
      }),
    );
    await flowMount.settle();

    const flowHtml = renderEl(flowMount.tree);
    expect(flowHtml).toContain("НЕ загружайте документы РФ");
    expect(flowHtml).toContain("~98%");
    expect(flowHtml).toContain("Бункер 2.0");

    const antiCardFlow = collectElements(flowMount.tree, (el) => el.type === AntiKycWarningCard)[0];
    expect(antiCardFlow).toBeDefined();
    const flowBtn = collectElements(
      AntiKycWarningCard(antiCardFlow.props as Parameters<typeof AntiKycWarningCard>[0]),
      (el) => el.type === Button,
    )[0];
    (flowBtn.props.onClick as () => void)();
    expect(onBunkerPay).toHaveBeenCalledTimes(1);

    // В PaymentReadinessCard тоже рендерится AntiKycWarningCard с CTA
    const onBunkerReadiness = vi.fn();
    const readinessHtml = renderEl(
      createElement(PaymentReadinessCard, {
        exitCountry: "US",
        onNavigateToBunker: onBunkerReadiness,
      }),
    );
    expect(readinessHtml).toContain("НЕ загружайте документы РФ");
    expect(readinessHtml).toContain("~98%");

    // В PersonaRiskCard: и прямой onNavigateToBunker, и fallback на onFixTarget("open_bunker")
    const onBunkerPersona = vi.fn();
    const personaToast = vi.fn();
    const personaMount = mountNode(() =>
      PersonaRiskCard({
        onNavigateToBunker: onBunkerPersona,
        onToast: personaToast,
      }),
    );
    await personaMount.settle();
    const personaHtml = renderEl(personaMount.tree);
    expect(personaHtml).toContain("НЕ загружайте документы РФ");
    expect(personaHtml).toContain("~98%");

    const antiCardPersona = collectElements(
      personaMount.tree,
      (el) => el.type === AntiKycWarningCard,
    )[0];
    expect(antiCardPersona).toBeDefined();
    const personaBtn = collectElements(
      AntiKycWarningCard(antiCardPersona.props as Parameters<typeof AntiKycWarningCard>[0]),
      (el) => el.type === Button && String(el.props.children).includes("Бункер 2.0"),
    )[0];
    expect(personaBtn).toBeDefined();
    (personaBtn.props.onClick as () => void)();
    expect(onBunkerPersona).toHaveBeenCalledTimes(1);

    const onFixTarget = vi.fn();
    const fallbackToast = vi.fn();
    const personaFallbackMount = mountNode(() =>
      PersonaRiskCard({
        onFixTarget,
        onToast: fallbackToast,
      }),
    );
    await personaFallbackMount.settle();
    const antiCardFallback = collectElements(
      personaFallbackMount.tree,
      (el) => el.type === AntiKycWarningCard,
    )[0];
    const fallbackBtn = collectElements(
      AntiKycWarningCard(antiCardFallback.props as Parameters<typeof AntiKycWarningCard>[0]),
      (el) => el.type === Button && String(el.props.children).includes("Бункер 2.0"),
    )[0];
    (fallbackBtn.props.onClick as () => void)();
    expect(onFixTarget).toHaveBeenCalledWith("open_bunker");
  });

  it("alert-popup (CheckoutAlertView) остаётся полностью свободным от донатов, звёзд и апселлов", () => {
    const payload: RiskInterceptPayload = {
      id: "chk-clean",
      provider: "anthropic",
      host: "checkout.stripe.com",
      report: null,
      ttl_seconds: 60,
      scope: "checkout",
      network_change: null,
      gate_reason: "Проверьте страну карты и подключения.",
      checkout_risk: {
        domain: "checkout.stripe.com",
        score: 40,
        tier: "red",
        reason: "Конфликт стран.",
        blockers: ["Конфликт стран"],
        warnings: [],
        recommendedAction: "Отмените и проверьте параметры.",
      },
      detected_at_ms: 1_760_000_000_000,
      phase: "ready",
    };
    const html = renderEl(
      createElement(CheckoutAlertView, { payload, hideIpMode: false, onResolved: vi.fn() }),
    );
    for (const forbidden of ["донат", "звёзд", "поддержать проект", "реферал", "Бункер 2.0", "$100", "апгрейд"]) {
      expect(html.toLowerCase()).not.toContain(forbidden.toLowerCase());
    }
  });
});
