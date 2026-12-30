// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ConnectV4Showcase } from "../../../features/connect/ConnectV4Showcase";
import { PreFlightHeroCard } from "../../../features/checks/PreFlightHeroCard";
import { SetupBundlePreviewView } from "../../../features/popups/SetupBundlePreviewView";
import { TrayPopoverWindow } from "../../../features/popups/TrayPopoverWindow";
import { WelcomeSheet } from "../../../features/popups/WelcomeSheet";
import { GuidesV4Screen } from "../../../features/guides/GuidesV4Screen";
import { OFFLINE_CATALOG_ITEMS } from "../../../features/guides/providers";
import { METHOD_CONTENT } from "../../../features/guides/guidesV4Data";
import { SosV4Screen } from "../../../features/sos/SosV4Screen";
import {
  OverviewAdviceCard,
  OverviewWeekTeaser,
  formatOverviewRhythmTeaser,
} from "../../../features/overview/OverviewCardsV4";
import { DEFAULT_TRAY_STATE } from "../../../features/popups/trayPopoverModel";
import { formatMascotProtectionStatus, getFeatureMascotHint } from "../../../features/mascot";
import {
  EXPLAIN_KEYS,
  EX_TEXTS,
  V4_MASCOT_COPY,
  V4_NAV_LABELS,
  V4_NAV_TIPS,
  V4_PALETTE_COPY,
  V4_SECTION_TITLES,
  V4_SHELL_COPY,
  V4_TARIFFS_COPY,
  getExplainEntry,
} from "./index";

function serializeAllStrings(val: unknown): string {
  if (typeof val === "string") return val;
  if (typeof val === "function") {
    return String(val)
      .replace(/^\([^)]*\)\s*=>\s*/, "")
      .replace(/\$\{[^}]+\}/g, "X");
  }
  if (Array.isArray(val)) return val.map(serializeAllStrings).join("\n");
  if (val && typeof val === "object") return Object.values(val).map(serializeAllStrings).join("\n");
  return "";
}

describe("v4ShellCopy и exTexts", () => {
  it("содержит 50 ключей exTexts для подсказок маскота (включая F0.6.1, фичи v4.2.0, Wave 3B, Пульт квот, #11 и #12)", () => {
    expect(EXPLAIN_KEYS).toHaveLength(50);
    expect(EXPLAIN_KEYS).toEqual([
      "protection",
      "cliProtection",
      "silence",
      "strict",
      "pin",
      "drop",
      "dropSilent",
      "term",
      "route",
      "restart",
      "clean",
      "proxy",
      "key",
      "lock",
      "restore",
      "watch",
      "stop",
      "resume",
      "refresh",
      "forceAllow",
      "bugReport",
      "unpin",
      "crash",
      "protectionCheck",
      "setupCode",
      "telegramGuard",
      "appStatusProtected",
      "appStatusNeedsReopen",
      "appStatusBypassSuspected",
      "tunnelModeSmart",
      "tunnelModeFull",
      "tunnelImport",
      "tunnelTransport",
      "tunnelReset",
      "tunnelToggle",
      "tunnelFailover",
      "tunnelNodeSelect",
      "tunnelSystem",
      "tunnelSwitchUserVpn",
      "tunnelOsSettings",
      "tunnelVpnSettings",
      "quotaDisplayMode",
      "quotaRefresh",
      "quotaProviderRow",
      "quotaReserveRunway",
      "quotaAutoTeleport",
      "paceAndResets",
      "antigravityReanimate",
      "claudeMultiAccount",
      "tour",
    ]);

    expect(EX_TEXTS.tunnelSystem.text).not.toMatch(/Windows|UAC/i);
    expect(EX_TEXTS.tour.title).toBe("Интерактивный тур");

    for (const key of EXPLAIN_KEYS) {
      expect(EX_TEXTS[key].title.length).toBeGreaterThan(0);
      expect(EX_TEXTS[key].text.length).toBeGreaterThan(0);
    }

    // F0.6.1: предупреждение при «Разрешить принудительно» явно сообщает о подавлении будущих алертов
    expect(EX_TEXTS.forceAllow.tone).toBe("danger");
    expect(EX_TEXTS.forceAllow.text).toMatch(/подавлен/i);
    expect(EX_TEXTS.forceAllow.text).toMatch(/IP/i);
    expect(EX_TEXTS.forceAllow.text).toMatch(/сесси/i);
    expect(EX_TEXTS.forceAllow.text).toMatch(/сброс/i);

    // F0.6.1: кнопка «Нашли баг?» объясняет безопасную диагностику без ключей и переписок
    expect(EX_TEXTS.bugReport.text).toMatch(/без ключей/i);
    expect(EX_TEXTS.bugReport.text).toMatch(/переписок/i);

    expect(getFeatureMascotHint("protectionCheck").title).toContain("Проверка защиты");
    expect(getFeatureMascotHint("setupCode").title).toContain("Код настройки");
    expect(getFeatureMascotHint("telegramGuard").title).toContain("Telegram");
    expect(formatMascotProtectionStatus(98, 14)).toBe("Уровень защиты: 98 из 100 · 14 дн. без утечек");
  });

  it("динамически переключает тексты protection и unpin в getExplainEntry", () => {
    expect(getExplainEntry("protection", { protectionOn: true }).text).toContain("Выключите");
    expect(getExplainEntry("protection", { protectionOn: false }).text).toContain("Включите");
    expect(getExplainEntry("protection", { protectionOn: true, offConfirm: true }).text).toContain("Нажмите ещё раз");

    expect(getExplainEntry("unpin", { pinned: false }).title).toBe("Закрепить адрес");
    expect(getExplainEntry("unpin", { pinned: true }).title).toBe("Открепить адрес");
  });

  it("содержит все 12 разделов навигации и актуальные тарифы/ссылки v4.2.0", () => {
    expect(Object.keys(V4_SECTION_TITLES)).toHaveLength(12);
    expect(Object.keys(V4_NAV_LABELS)).toHaveLength(12);
    expect(V4_NAV_LABELS.apps).toBe("Программы");
    expect(V4_SECTION_TITLES.apps).toBe("Программы");
    expect(V4_NAV_TIPS.settings).toBe("поведение и система");

    expect(V4_TARIFFS_COPY.botHandle).toBe("@zastava_app_bot");
    expect(V4_TARIFFS_COPY.botUrl).toBe("https://t.me/zastava_app_bot");
    expect(V4_TARIFFS_COPY.proxyForAi.title).toBe("Прокси для ИИ");
    expect(V4_TARIFFS_COPY.proxyForAi.subtitle).toBe("Домашние IP · IP нет в спам-базах · 10–12 стран");
    expect(V4_TARIFFS_COPY.proxyForAi.bullets).toEqual([
      "Домашние IP, соседей мало или нет",
      "10–12 стран на выбор: 🇺🇸 🇳🇱 🇩🇪 🇬🇧 🇫🇮 🇸🇪 🇵🇱 🇫🇷 🇨🇦 🇸🇬 (+ 🇯🇵 🇪🇪)",
      "Сайты .ru и банки идут напрямую — экономит трафик",
      "Включается в 1 клик на Mac и Windows",
    ]);
    expect(V4_TARIFFS_COPY.proxyForAi.afterChoiceFootnote).toContain("После выбора в боте");
    expect(V4_TARIFFS_COPY.proxyForAi.plans).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ id: "start", name: "Старт 5 ГБ", price: "590 ₽/мес" }),
        expect.objectContaining({ id: "pro", name: "Оптимум 15 ГБ", price: "890 ₽/мес" }),
        expect.objectContaining({ id: "own", name: "Личный IP 50 ГБ", price: "1 490 ₽/мес" }),
      ]),
    );
    expect(V4_TARIFFS_COPY.zastavaPro.price).toBe("199 ₽/мес");
    expect(V4_TARIFFS_COPY.zastavaPro.priceQuarter).toBe("490 ₽ / 3 мес");
    expect(V4_TARIFFS_COPY.zastavaPro.badge).toContain("3 дня бесплатно · до 3 ПК");
    expect(V4_TARIFFS_COPY.zastavaPro.summary).toContain("Полный пульт в Telegram");
    expect(V4_TARIFFS_COPY.zastavaPro.summary).toContain("трекер прогрева 72–96 ч");
    expect(V4_TARIFFS_COPY.zastavaPro.summary).toContain("В «Личном домашнем IP» включён бесплатно");
    expect(V4_TARIFFS_COPY.giftForFriend.title).toBe("Подарить другу 5 дней");
    expect(V4_TARIFFS_COPY.giftForFriend.summary).toContain("5 дней и 2 ГБ чистого прокси без карты");
    expect(V4_TARIFFS_COPY.giftForFriend.summary).not.toContain("без риска бана");
    expect(V4_TARIFFS_COPY.conciergeSetup.title).toContain("4 990 ₽");
    expect(V4_TARIFFS_COPY.conciergeSetup.title).not.toContain("1 490");
    expect(V4_TARIFFS_COPY.zastavaVpn.priceMonth).toBe("769 ₽");
    expect(V4_TARIFFS_COPY.zastavaVpn.priceQuarter).toBe("1 949 ₽");

    expect(V4_SHELL_COPY.freeClientFooterNote).toContain("бесплатна");
    expect(V4_SHELL_COPY.supportFreeNoteTitle).toContain("бесплатна");
    expect(V4_SHELL_COPY.settingsFreeNoteTitle).toContain("бесплатна");
    expect(V4_PALETTE_COPY.placeholder).toContain("добавить сайт");
    expect(V4_MASCOT_COPY.allProtected).toBe("Можно работать");
    expect(V4_MASCOT_COPY.manyAdvice(3)).toBe("Есть 3 совета");
    expect(Object.keys(V4_MASCOT_COPY)).toEqual([
      "allProtected",
      "protectionOff",
      "vpnDropped",
      "aiPaused",
      "scanning",
      "oneAdvice",
      "manyAdvice",
      "ariaLabel",
      "topBadge",
    ]);

    const teaserHtml = renderToStaticMarkup(
      createElement(OverviewWeekTeaser, {
        onOpenWeek: vi.fn(),
        initialSummary: {
          window_days: 7,
          product_totals: [
            { product: "claude", hits: 100, share_pct: 60 },
            { product: "antigravity", hits: 66, share_pct: 40 },
          ],
          top_product: "claude",
          top_stack: ["claude", "antigravity"],
          peak_local_hour: 1,
          hours_local: Array(24).fill(0),
          total_ai_hits: 166,
          active_days: 6,
          estimated_ai_hours: 12,
          longest_session_mins: 200,
          night_hours_count: 4,
          total_intercepted_leaks: 0,
          window_intercepted_leaks: 0,
          leak_free_streak_days: 6,
          payments_without_kyc: 0,
          is_first_session: false,
        },
      }),
    );
    expect(teaserHtml).toContain("Пик 01:00 · Claude + Antigravity");
    expect(teaserHtml).toContain("Ночная смена");
    expect(formatOverviewRhythmTeaser({
      window_days: 7,
      product_totals: [],
      top_product: null,
      top_stack: [],
      peak_local_hour: null,
      hours_local: Array(24).fill(0),
      total_ai_hits: 0,
      active_days: 0,
      estimated_ai_hours: 0,
      total_intercepted_leaks: 0,
      window_intercepted_leaks: 0,
      leak_free_streak_days: 0,
      payments_without_kyc: 0,
      is_first_session: true,
    })).toBeNull();
  });

  it("автоматический аудит v4.2.0: без старых цен, без «только США» для прокси и без запрещённого жаргона", () => {
    const copyModules = import.meta.glob(["./*.ts", "!./*.test.ts", "!./index.ts"], {
      eager: true,
    }) as Record<string, Record<string, unknown>>;

    const copyEntries: Array<[string, string]> = Object.entries(copyModules).map(([path, mod]) => [
      `src/shared/copy/ru/${path.replace(/^\.\//, "")}`,
      serializeAllStrings(mod),
    ]);

    const showcaseHtml = renderToStaticMarkup(
      createElement(ConnectV4Showcase, { onOpenGuide: vi.fn() }),
    );
    const welcomeHtml = renderToStaticMarkup(
      createElement(WelcomeSheet, { open: true, onClose: vi.fn() }),
    );
    const setupBundleHtml = renderToStaticMarkup(
      createElement(SetupBundlePreviewView, {
        codeOrLink: "ZSTV-AB29-XY7Z",
        initialPreview: {
          code: "ZSTV-AB29-XY7Z",
          bundle_id: "550e8400-e29b-41d4-a716-446655440011",
          routes_to_add: [
            {
              name: "Личный IP Нидерланды",
              is_default: true,
              already_exists: false,
              summary_ru: "Новый основной маршрут: «Личный IP Нидерланды»",
            },
          ],
          settings_to_change: ["Российские сайты и банки напрямую (без VPN)"],
          shields_to_enable: ["Тишина Claude"],
          clean_room_to_create: "Чистый профиль браузера",
          has_guard_pairing_code: true,
          expires_at: "2030-12-12T00:00:00Z",
        },
      }),
    );
    const preflightHtml = renderToStaticMarkup(
      createElement(PreFlightHeroCard, {}),
    );

    const guidesReadyHtml = renderToStaticMarkup(
      createElement(GuidesV4Screen, { initialGuide: "ready" }),
    );
    const sosHtml = renderToStaticMarkup(
      createElement(SosV4Screen, { initialBranch: "banned" }),
    );
    const overviewCardsHtml = renderToStaticMarkup(
      createElement(
        "div",
        null,
        createElement(OverviewAdviceCard, { items: [], riskTone: "ok" }),
        createElement(OverviewWeekTeaser, { onOpenWeek: vi.fn() }),
      ),
    );
    const trayHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, { initialState: DEFAULT_TRAY_STATE }),
    );

    const uiAndDataEntries: Array<[string, string]> = [
      ...copyEntries,
      ["src/features/guides/providers.ts (catalog)", serializeAllStrings(OFFLINE_CATALOG_ITEMS)],
      ["src/features/guides/guidesV4Data.ts", serializeAllStrings(METHOD_CONTENT)],
      ["ConnectV4Showcase.tsx (rendered)", showcaseHtml],
      ["WelcomeSheet.tsx (rendered)", welcomeHtml],
      ["SetupBundlePreviewView.tsx (rendered)", setupBundleHtml],
      ["PreFlightHeroCard.tsx (rendered)", preflightHtml],
      ["GuidesV4Screen.tsx (rendered)", guidesReadyHtml],
      ["SosV4Screen.tsx (rendered)", sosHtml],
      ["OverviewCardsV4.tsx (rendered)", overviewCardsHtml],
      ["TrayPopoverWindow.tsx (rendered)", trayHtml],
    ];

    const forbiddenOldPrices = [
      /\b390\s*₽/u,
      /\b790\s*₽/u,
      /\b1\s*190\s*₽/u,
      /\b1\s*390\s*₽/u,
      /под\s+ключ[^\n]{0,40}1\s*490/iu,
      /1\s*490[^\n]{0,40}под\s+ключ/iu,
      /\b3\s*\/\s*12\s*\/\s*50\b/u,
    ];
    const forbiddenUsOnlyForProxy = [
      /только\s+США/iu,
      /только\s+американск/iu,
      /чистом\s+адресе\s+США/iu,
      /чистый\s+IP\s+США/iu,
    ];
    const forbiddenJargon = [
      /Provisioning\s+Bundle/iu,
      /Zero-Trust/iu,
      /GuardBridge/iu,
      /Long-poll/iu,
      /\bDNSBL\b/iu,
      /(?<![\p{L}\p{N}_])ASN(?![\p{L}\p{N}_])/iu,
      /100%\s*андетект/iu,
      /0%\s*спам-рейтинг/iu,
      /без\s+риска\s+бана/iu,
    ];

    for (const [name, text] of uiAndDataEntries) {
      for (const re of forbiddenOldPrices) {
        expect(text, `${name} содержит старую цену (${re})`).not.toMatch(re);
      }
      for (const re of forbiddenUsOnlyForProxy) {
        expect(text, `${name} содержит «только США» для прокси (${re})`).not.toMatch(re);
      }
      for (const re of forbiddenJargon) {
        expect(text, `${name} содержит запрещённый жаргон (${re})`).not.toMatch(re);
      }
    }

    // Дополнительная проверка исходника ConnectV4Showcase.tsx (без комментариев) на старые цены и только США
    const showcaseSource = readFileSync(
      new URL("../../../features/connect/ConnectV4Showcase.tsx", import.meta.url),
      "utf8",
    )
      .replace(/\/\*[\s\S]*?\*\//g, " ")
      .replace(/\/\/.*$/gm, " ");
    for (const re of [...forbiddenOldPrices, ...forbiddenUsOnlyForProxy, ...forbiddenJargon]) {
      expect(showcaseSource, `ConnectV4Showcase.tsx source (${re})`).not.toMatch(re);
    }
  });
});
