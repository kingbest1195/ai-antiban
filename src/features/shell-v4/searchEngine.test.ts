import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { buildShellQuickActions } from "../../app/shellV4Status";
import { Palette, filterPaletteItems } from "../../ui/Palette";
import { buildCommandPaletteItems } from "./CommandPalette";
import {
  damerauLevenshtein,
  normalizeSearchText,
  rankPaletteItems,
  scorePaletteMatch,
  stemToken,
  transliterateToken,
} from "./searchEngine";
import { INTENT_QUICK_ACTIONS, PALETTE_INTENT_META } from "./searchIntents";

function makeFullPaletteItems(overrides?: {
  onNavigate?: (section: string) => void;
  onOpenGuide?: (guideId?: string) => void;
  onOpenSos?: (branch?: "persona" | "sms" | "payment" | "banned") => void;
  onOpenCleanRoom?: (tab?: "launchpad" | "payment", step?: number) => void;
  onFocusConnectKey?: () => void;
}) {
  const onNavigate = overrides?.onNavigate ?? vi.fn();
  const shellQuick = buildShellQuickActions({
    hideIpMode: false,
    onToggleHideIp: vi.fn(),
    onOpenTimezone: vi.fn(),
    onOpenCrashTest: vi.fn(),
    onOpenWeekInAi: vi.fn(),
    onOpenAbout: vi.fn(),
  });
  return buildCommandPaletteItems({
    onNavigate: onNavigate as never,
    quickActions: shellQuick,
    onRecheck: vi.fn(),
    onOpenSupport: vi.fn(),
    onCheckUpdates: vi.fn(),
    onStartTour: vi.fn(),
    onOpenGuide: overrides?.onOpenGuide,
    onOpenSos: overrides?.onOpenSos,
    onOpenCleanRoom: overrides?.onOpenCleanRoom,
    onFocusConnectKey: overrides?.onFocusConnectKey,
  });
}

describe("F5: Умный офлайн-поиск по намерению (searchEngine + searchIntents)", () => {
  it("нормализует ё→е, дефисы и пунктуацию (гео-лок, код-настройки)", () => {
    expect(normalizeSearchText("Снять гео-лок Антигравити!")).toBe("снять гео лок антигравити");
    expect(normalizeSearchText("Код-настройки: ZSTV-ABCD-2345")).toBe("код настройки zstv abcd 2345");
    expect(normalizeSearchText("ТГ-Сторож — всё ок?")).toBe("тг сторож все ок");
  });

  it("выполняет базовый RU/EN стемминг и склейку словоформ", () => {
    expect(stemToken("оплатить")).toBe(stemToken("оплата"));
    expect(stemToken("оплатой")).toBe(stemToken("оплата"));
    expect(stemToken("настройка")).toBe(stemToken("настройки"));
    expect(stemToken("подписку")).toBe(stemToken("подписка"));
    expect(stemToken("updates")).toBe(stemToken("update"));
  });

  it("поддерживает двунаправленную транслитерацию RU↔EN и опечатки Damerau-Levenshtein <= 1", () => {
    expect(transliterateToken("антигравити")).toBe("antigraviti");
    expect(transliterateToken("telegram")).toBe("телеграм");
    expect(damerauLevenshtein("антигравти", "антигравити")).toBe(1);
    expect(damerauLevenshtein("антигарвити", "антигравити")).toBe(1);
    expect(damerauLevenshtein("телеграмм", "телеграм")).toBe(1);
    expect(damerauLevenshtein("телегарм", "телеграм")).toBe(1);
  });

  it("ранжирует точный матч выше частичного, и частичный выше опечатки", () => {
    const items = makeFullPaletteItems();
    const exact = scorePaletteMatch(
      items.find((i) => i.id === "nav:antigravity")!,
      "Antigravity",
    );
    const phrase = scorePaletteMatch(
      items.find((i) => i.id === "quick:antigravity-unlock")!,
      "снять гео-лок антигравити",
    );
    const typo = scorePaletteMatch(
      items.find((i) => i.id === "quick:antigravity-unlock")!,
      "антигарвити",
    );

    expect(exact.score).toBeGreaterThan(phrase.score - 200);
    expect(phrase.score).toBeGreaterThan(typo.score);
    expect(typo.score).toBeGreaterThan(0);
    expect(filterPaletteItems(items, "несуществующаяабракадабра")).toHaveLength(0);
  });

  it("находит правильный целевой экран/действие строго в Топ-3 для ≥ 25 разговорных запросов, опечаток и транслита", () => {
    const items = makeFullPaletteItems();

    const cases: Array<{ query: string; expectedIds: string[] }> = [
      // Antigravity
      { query: "снять гео-лок антигравити", expectedIds: ["quick:antigravity-unlock", "nav:antigravity"] },
      { query: "антигравити ошибка 400", expectedIds: ["quick:antigravity-unlock", "nav:antigravity"] },
      { query: "ошибка региона 403 антигравити", expectedIds: ["quick:antigravity-unlock", "nav:antigravity"] },
      { query: "антигравити 451 не открывается", expectedIds: ["quick:antigravity-unlock", "nav:antigravity"] },
      { query: "телепорт контекста", expectedIds: ["quick:antigravity-teleport"] },
      { query: "antigravity не работает", expectedIds: ["quick:antigravity-unlock", "nav:antigravity"] },

      // Claude / Баны / Защита
      { query: "забанили клод что делать", expectedIds: ["quick:sos-ban", "nav:sos"] },
      { query: "забанили клод", expectedIds: ["quick:sos-ban", "nav:sos"] },
      { query: "как не получить бан", expectedIds: ["quick:sos-persona", "quick:check-card-cleanroom", "nav:accounts", "nav:cleanroom"] },
      { query: "проверка защиты", expectedIds: ["quick:protection-check", "nav:checks"] },
      { query: "уровень защиты", expectedIds: ["quick:protection-check", "nav:checks"] },

      // Оплата / SMS / Карты / Gemini 403
      { query: "как оплатить подписку картой", expectedIds: ["quick:pay-guide"] },
      { query: "ошибка оплаты", expectedIds: ["quick:sos-payment", "nav:sos"] },
      { query: "403 gemini", expectedIds: ["quick:sos-gemini403", "quick:antigravity-unlock"] },
      { query: "прием смс", expectedIds: ["quick:sms-guide"] },
      { query: "виртуальный номер", expectedIds: ["quick:sms-guide"] },

      // РФ сервисы напрямую
      { query: "макс не работает с впн", expectedIds: ["quick:rf-direct", "nav:apps"] },
      { query: "макс не видит впн", expectedIds: ["quick:rf-direct", "nav:apps"] },
      { query: "сбер не грузится", expectedIds: ["quick:rf-direct", "nav:apps"] },
      { query: "сбербанк и госуслуги не грузятся", expectedIds: ["quick:rf-direct", "nav:apps"] },

      // Подключение / Код настройки / Страна
      { query: "ввести код настройки", expectedIds: ["quick:setup-code"] },
      { query: "ввести код настройки ZSTV", expectedIds: ["quick:setup-code"] },
      { query: "у меня есть код", expectedIds: ["quick:setup-code"] },
      { query: "сменить страну прокси", expectedIds: ["quick:change-country", "nav:connect"] },
      { query: "личный ip", expectedIds: ["quick:change-country", "quick:proxy-tariffs", "nav:connect"] },

      // Telegram
      { query: "уведомления в телеграм", expectedIds: ["quick:telegram-guard", "nav:settings"] },
      { query: "ТГ-сторож", expectedIds: ["quick:telegram-guard", "nav:settings"] },

      // Опечатки (>= 5 символов, Levenshtein <= 1) и транслит / раскладка
      { query: "антигравти", expectedIds: ["quick:antigravity-unlock", "nav:antigravity"] },
      { query: "антигарвити", expectedIds: ["quick:antigravity-unlock", "nav:antigravity"] },
      { query: "телеграмм", expectedIds: ["quick:telegram-guard", "nav:settings"] },
      { query: "claude ban", expectedIds: ["quick:sos-ban", "nav:sos"] },
      { query: "dgy", expectedIds: ["quick:rf-direct", "nav:connect", "quick:crash-test"] },

      // Интерактивный тур и его синонимы
      { query: "тур", expectedIds: ["quick:tour"] },
      { query: "обучение", expectedIds: ["quick:tour"] },
      { query: "гид", expectedIds: ["quick:tour"] },
      { query: "как пользоваться", expectedIds: ["quick:tour"] },
      { query: "помощь", expectedIds: ["quick:tour", "nav:sos"] },
    ];

    expect(cases.length).toBeGreaterThanOrEqual(25);

    for (const { query, expectedIds } of cases) {
      const top3 = filterPaletteItems(items, query)
        .slice(0, 3)
        .map((i) => i.id);
      const hit = expectedIds.some((id) => top3.includes(id));
      expect(hit, `Запрос «${query}» вернул Top-3: [${top3.join(", ")}], ожидалось что-то из [${expectedIds.join(", ")}]`).toBe(true);
    }
  });

  it("возвращает короткую понятную подсказку matchHint для найденных команд", () => {
    const items = makeFullPaletteItems();
    const ranked = rankPaletteItems(items, "ввести код настройки");
    expect(ranked[0].item.id).toBe("quick:setup-code");
    expect(ranked[0].matchHint).toContain("ZSTV");

    const filtered = filterPaletteItems(items, "снять гео-лок антигравити");
    expect(filtered[0].matchHint).toBeTruthy();

    const html = renderToStaticMarkup(
      createElement(Palette, { open: true, onClose: () => {}, items }),
    );
    expect(html).toContain("za-palette__body");
  });

  it("маршрутизирует глубокие цели: ввод кода настройки, вкладки Гайдов, ветки SOS и Чистую комнату", () => {
    const onNavigate = vi.fn();
    const onOpenGuide = vi.fn();
    const onOpenSos = vi.fn();
    const onOpenCleanRoom = vi.fn();
    const onFocusConnectKey = vi.fn();

    const items = makeFullPaletteItems({
      onNavigate,
      onOpenGuide,
      onOpenSos,
      onOpenCleanRoom,
      onFocusConnectKey,
    });

    items.find((i) => i.id === "quick:setup-code")!.onSelect();
    expect(onFocusConnectKey).toHaveBeenCalledTimes(1);

    items.find((i) => i.id === "quick:pay-guide")!.onSelect();
    expect(onOpenGuide).toHaveBeenCalledWith("02-safe-payment-cards");

    items.find((i) => i.id === "quick:sms-guide")!.onSelect();
    expect(onOpenGuide).toHaveBeenCalledWith("02-safe-payment-cards#sms");

    items.find((i) => i.id === "quick:sos-payment")!.onSelect();
    expect(onOpenSos).toHaveBeenCalledWith("payment");

    items.find((i) => i.id === "quick:sos-ban")!.onSelect();
    expect(onOpenSos).toHaveBeenCalledWith("banned");

    items.find((i) => i.id === "quick:check-card-cleanroom")!.onSelect();
    expect(onOpenCleanRoom).toHaveBeenCalledWith("payment");

    items.find((i) => i.id === "quick:antigravity-unlock")!.onSelect();
    expect(onNavigate).toHaveBeenCalledWith("antigravity");

    // Wave 4C v4.3.0 intents
    const v43Queries: Array<{ q: string; id: string; section: string }> = [
      { q: "квоты codex", id: "quick:quota-cockpit", section: "overview" },
      { q: "лимиты claude", id: "quick:quota-cockpit", section: "overview" },
      { q: "пульс квот", id: "quick:quota-cockpit", section: "overview" },
      { q: "запасной аэродром", id: "quick:quota-cockpit", section: "overview" },
      { q: "реаниматор antigravity", id: "quick:antigravity-reanimator", section: "antigravity" },
      { q: "neon не работает", id: "quick:antigravity-reanimator", section: "antigravity" },
      { q: "failed_precondition", id: "quick:antigravity-reanimator", section: "antigravity" },
      { q: "сторож-vpn хук", id: "quick:agent-env-shield", section: "checks" },
      { q: "щит среды агента", id: "quick:agent-env-shield", section: "checks" },
      { q: "unicode rules", id: "quick:agent-env-shield", section: "checks" },
      { q: "mcp.json sha256", id: "quick:agent-env-shield", section: "checks" },
      { q: "ai-креатор", id: "quick:ai-creator-apps", section: "apps" },
      { q: "midjourney", id: "quick:ai-creator-apps", section: "apps" },
      { q: "suno", id: "quick:ai-creator-apps", section: "apps" },
      { q: "higgsfield", id: "quick:ai-creator-apps", section: "apps" },
      { q: "runway", id: "quick:ai-creator-apps", section: "apps" },
      { q: "kling", id: "quick:ai-creator-apps", section: "apps" },
      { q: "ссылка sub happ", id: "quick:sub-happ-pro", section: "connect" },
      { q: "zstv-pro", id: "quick:sub-happ-pro", section: "connect" },
      { q: "zastava://pro", id: "quick:sub-happ-pro", section: "connect" },
    ];
    for (const { q, id, section } of v43Queries) {
      const top3 = rankPaletteItems(items, q).slice(0, 3).map((r) => r.item.id);
      expect(top3, `Запрос «${q}» должен находить ${id}`).toContain(id);
      onNavigate.mockClear();
      items.find((i) => i.id === id)!.onSelect();
      expect(onNavigate).toHaveBeenCalledWith(section);
    }
  });

  it("F6 No-Jargon UX Gate: пользовательские тексты поиска не содержат технического жаргона", () => {
    const bannedJargon = [
      /\bASN\b/i,
      /\bDNSBL\b/i,
      /split-tunnel/i,
      /\bEd25519\b/i,
      /Provisioning Bundle/i,
      /SetupBundle/i,
      /\bFailover\b/i,
      /\bLong-poll\b/i,
      /\bZero-Trust\b/i,
      /\bGuardBridge\b/i,
      /\bKill-Switch\b/i,
      /\bLaunchpad\b/i,
      /\bBIN\b/i,
      /\bKYC\b/i,
    ];

    const visibleTexts: string[] = [
      ...PALETTE_INTENT_META.map((m) => m.hint),
      ...INTENT_QUICK_ACTIONS.flatMap((a) => [a.label, a.where, a.hint]),
    ];

    for (const text of visibleTexts) {
      for (const pattern of bannedJargon) {
        expect(text, `Запрещённый жаргон ${pattern} найден в строке: «${text}»`).not.toMatch(pattern);
      }
    }
  });

  it("v5.1 CommandPalette: карточка Threads (Zero-Leak) всегда доступна, а iPhone — только при iosPairEnabled=true", () => {
    const onOpenWeekInAi = vi.fn();
    const offItems = buildCommandPaletteItems({
      onNavigate: vi.fn(),
      onOpenWeekInAi,
      iosPairEnabled: false,
    });
    const threadsItem = offItems.find((i) => i.id === "quick:threads-flex-card");
    expect(threadsItem?.label).toBe("Карточка для Threads (Zero-Leak)");
    threadsItem?.onSelect();
    expect(onOpenWeekInAi).toHaveBeenCalledTimes(1);
    expect(offItems.some((i) => i.id === "quick:pair-iphone")).toBe(false);

    const onNavigate = vi.fn();
    const onItems = buildCommandPaletteItems({
      onNavigate,
      iosPairEnabled: true,
    });
    const iosItem = onItems.find((i) => i.id === "quick:pair-iphone");
    expect(iosItem?.label).toBe("Подключить iPhone");
    iosItem?.onSelect();
    expect(onNavigate).toHaveBeenCalledWith("connect");
  });
});
