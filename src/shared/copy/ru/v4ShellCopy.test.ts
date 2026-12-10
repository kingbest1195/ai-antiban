import { describe, expect, it } from "vitest";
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

describe("v4ShellCopy и exTexts", () => {
  it("содержит ровно 18 ключей exTexts для подсказок маскота", () => {
    expect(EXPLAIN_KEYS).toHaveLength(18);
    expect(EXPLAIN_KEYS).toEqual([
      "protection",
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
      "unpin",
      "crash",
    ]);

    for (const key of EXPLAIN_KEYS) {
      expect(EX_TEXTS[key].title.length).toBeGreaterThan(0);
      expect(EX_TEXTS[key].text.length).toBeGreaterThan(0);
    }
  });

  it("динамически переключает тексты protection и unpin в getExplainEntry", () => {
    expect(getExplainEntry("protection", { protectionOn: true }).text).toContain("Выключите");
    expect(getExplainEntry("protection", { protectionOn: false }).text).toContain("Включите");
    expect(getExplainEntry("protection", { protectionOn: true, offConfirm: true }).text).toContain("Нажмите ещё раз");

    expect(getExplainEntry("unpin", { pinned: false }).title).toBe("Закрепить адрес");
    expect(getExplainEntry("unpin", { pinned: true }).title).toBe("Открепить адрес");
  });

  it("содержит все 12 разделов навигации и актуальные тарифы/ссылки zastava-bot (§11.6)", () => {
    expect(Object.keys(V4_SECTION_TITLES)).toHaveLength(12);
    expect(Object.keys(V4_NAV_LABELS)).toHaveLength(12);
    expect(V4_NAV_LABELS.apps).toBe("Программы");
    expect(V4_SECTION_TITLES.apps).toBe("Программы и сервисы");
    expect(V4_NAV_TIPS.settings).toBe("поведение и система");

    expect(V4_TARIFFS_COPY.botHandle).toBe("@zastava_app_bot");
    expect(V4_TARIFFS_COPY.botUrl).toBe("https://t.me/zastava_app_bot");
    expect(V4_TARIFFS_COPY.proxyForAi.title).toBe("Прокси для ИИ");
    expect(V4_TARIFFS_COPY.proxyForAi.subtitle).toContain("3/12/50 ГБ");
    expect(V4_TARIFFS_COPY.proxyForAi.plans).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ id: "start", name: "Старт 3 ГБ", price: "790 ₽" }),
        expect.objectContaining({ id: "pro", name: "Профи 12 ГБ", price: "1 190 ₽" }),
        expect.objectContaining({ id: "own", name: "Личный IP 50 ГБ", price: "1 390 ₽" }),
      ]),
    );
    expect(V4_TARIFFS_COPY.zastavaVpn.priceMonth).toBe("769 ₽");
    expect(V4_TARIFFS_COPY.zastavaVpn.priceQuarter).toBe("1 949 ₽");

    expect(V4_SHELL_COPY.freeClientFooterNote).toContain("бесплатна");
    expect(V4_SHELL_COPY.supportFreeNoteTitle).toContain("бесплатна");
    expect(V4_SHELL_COPY.settingsFreeNoteTitle).toContain("бесплатна");
    expect(V4_PALETTE_COPY.placeholder).toContain("добавить сайт");
    expect(V4_MASCOT_COPY.allProtected).toBe("Всё под защитой");
  });
});
