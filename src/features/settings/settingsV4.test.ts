import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SettingsV4Screen } from "./SettingsV4Screen";
import {
  cornerIndexToPopupPosition,
  popupPositionToCornerIndex,
} from "./useSettingsV4State";

describe("SettingsV4Screen", () => {
  it("renders DS v4 groups, Zero-Regression #1–#10, v4 settings, and data-explain markers", () => {
    const html = renderToStaticMarkup(
      createElement(SettingsV4Screen, {
        autoUpdateEnabled: true,
        onToggleAutoUpdate: async () => {},
        hideIpMode: true,
        onToggleHideIpMode: () => {},
        trustedExceptions: { claude: ["198.51.100.42"] },
        rollbackReleases: [
          {
            version: "3.4.3",
            tag: "v3.4.3",
            name: "v3.4.3",
            published_at: "2026-11-01T00:00:00Z",
            notes_url: "https://example.com",
          },
        ],
        rollbackLoaded: true,
        onLoadRollbackVersions: async () => {},
        onInstallRollback: async () => {},
        onOpenOsClock: () => {},
        onReplayOnboarding: () => {},
        onOpenSupporter: () => {},
        onOpenAiRhythm: () => {},
        isGuardian: true,
      }),
    );

    expect(html).toContain("za-page");
    expect(html).toContain("za-settings-group");
    expect(html).toContain('data-explain="drop"');
    expect(html).toContain('data-explain="dropSilent"');
    expect(html).toContain('data-explain="pin"');
    expect(html).toContain('data-explain="term"');
    expect(html).toContain('data-explain="proxy"');

    // Bug #6: per-option data-explain on Segmented (no wrapper leak onto sibling options)
    expect(html).toMatch(/<button[^>]*role="radio"[^>]*>Спросить<\/button>/);
    expect(html).not.toMatch(/<button[^>]*data-explain="drop"[^>]*>Спросить<\/button>/);
    expect(html).toMatch(/<button[^>]*data-explain="dropSilent"[^>]*>Остановить тихо<\/button>/);
    expect(html).toMatch(/<button[^>]*data-explain="drop"[^>]*>Пропустить<\/button>/);
    expect(html).not.toMatch(/<div[^>]*data-explain="drop"[^>]*>/);
    expect(html).toMatch(/<button[^>]*data-explain="term"[^>]*>Глобальный перехват терминала<\/button>/);
    expect(html).not.toMatch(/<button[^>]*data-explain="term"[^>]*>Только ИИ-утилиты<\/button>/);
    expect(html).not.toMatch(/<div[^>]*data-explain="term"[^>]*>/);

    // v4 settings
    expect(html).toContain("Сохранять пояс после выхода");
    expect(html).toContain("Пояс и язык для редакторов и терминала");
    expect(html).toContain("Ваш VPN пропускает только выбранные программы");
    expect(html).toContain("Справа сверху");
    expect(html).toContain("Слева снизу");
    expect(html).toContain("zs-settings__corner-seg");
    expect(html).toContain("zs-settings__tz-actions");
    expect(html).not.toContain("прокси-перехвата (PAC)");

    // Zero-Regression #1, #3, #4, #7, #9, #10
    expect(html).toContain("3.4.3");
    expect(html).toContain("•••.•••.•••.42");
    expect(html).not.toContain("198.51.100.42");
    expect(html).toContain("Скрывать IP-адрес");
    expect(html).toContain("Пройти знакомство заново");
    expect(html).toContain("Открыть системные настройки времени ОС");
    expect(html).toContain("О программе");
    expect(html).toContain("Застава бесплатна");
    expect(html).not.toContain("Показать подсказки на вкладках снова");

    // Единственная кнопка сброса прокси ОС (без дубля в SystemGuardSection)
    const proxyBtnCount = html.split("Сбросить системный прокси").length - 1;
    expect(proxyBtnCount).toBe(1);

    // «Пояс и язык для редакторов и терминала» привязан к ctrl.syncTz (false по умолчанию), а не к v4.editor_tz (true)
    expect(html).toContain('aria-checked="false" aria-label="Пояс и язык для редакторов и терминала"');

    // Порядок секций: Поведение -> Автозапуск -> Компьютер и система -> Обновления
    const idxBehavior = html.indexOf("Если VPN отключился");
    const idxAutostart = html.indexOf("Автозапуск");
    const idxSystem = html.indexOf("Компьютер и система");
    const idxUpdates = html.indexOf("Обновления");
    expect(idxBehavior).toBeGreaterThan(-1);
    expect(idxAutostart).toBeGreaterThan(idxBehavior);
    expect(idxSystem).toBeGreaterThan(idxAutostart);
    expect(idxUpdates).toBeGreaterThan(idxSystem);

    // Автозапуск: единая кнопка «Проверить снова» и «Порядок запуска»
    expect(html).toContain("Запускать Заставу при входе в систему");
    expect(html).toContain("Порядок запуска");
    expect(html.split("Проверить снова").length - 1).toBe(1);

    // Обновления: кнопка отката закрыта по умолчанию
    expect(html).toContain("Откатиться на прошлую версию");
    expect(html).toContain('aria-expanded="false"');
  });

  it("maps windowCorner 0..3 to 4 PopupPosition corners", () => {
    expect(cornerIndexToPopupPosition("0")).toBe("top_right");
    expect(cornerIndexToPopupPosition("1")).toBe("top_left");
    expect(cornerIndexToPopupPosition("2")).toBe("bottom_right");
    expect(cornerIndexToPopupPosition("3")).toBe("bottom_left");

    expect(popupPositionToCornerIndex("top_right")).toBe("0");
    expect(popupPositionToCornerIndex("top_left")).toBe("1");
    expect(popupPositionToCornerIndex("bottom_right")).toBe("2");
    expect(popupPositionToCornerIndex("bottom_left")).toBe("3");
    expect(popupPositionToCornerIndex("top_center")).toBe("0");
  });
});
