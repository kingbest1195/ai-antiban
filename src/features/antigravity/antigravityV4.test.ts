import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { getAntigravityShieldStatus } from "../../utils/api/antigravityShield";
import { AntigravityV4Screen } from "./AntigravityV4Screen";
import { TeleportProjectCard } from "./TeleportProjectCard";

describe("AntigravityV4Screen", () => {
  it("рендерит 5-векторный Антигравити-щит, честную подсказку 400, кнопки кэша/перезапуска и переезд контекста", async () => {
    const initialReport = await getAntigravityShieldStatus();
    const html = renderToStaticMarkup(createElement(AntigravityV4Screen, { initialReport }));

    expect(html).toContain('data-testid="antigravity-v4-screen"');
    expect(html).toContain("Войти в Antigravity из России и Беларуси");
    expect(html).toContain("Маршрут Google AI + OAuth");
    expect(html).toContain("DNS / DoH для *.googleapis.com");
    expect(html).toContain("WebRTC / STUN (UDP)");
    expect(html).toContain("Часовой пояс и локаль ОС");
    expect(html).toContain("Регион платёжного профиля Google (400)");
    expect(html).toContain("Почему ошибка 400?");
    expect(html).toContain("Обновить защиту Antigravity");
    expect(html).not.toContain("antigravity_full");
    expect(html).toContain('data-explain="clean"');
    expect(html).toContain('data-explain="restart"');
    expect(html).not.toContain("Если появляется ошибка 400");
    expect(html).toContain("Перенос инструкций между ИИ-редакторами");
    expect(html).toContain("Claude → Antigravity / Codex");
    expect(html).toContain("Antigravity / Codex → Claude");
    expect(html).toContain("Технические детали");
    expect(html).toContain('data-explain="restore"');
  });

  it("показывает кнопку «Проверить ещё раз» на Direct VPN и баннер 400 только при грязной сети", async () => {
    const cleanDirect = await getAntigravityShieldStatus();
    cleanDirect.routeId = null;
    const cleanHtml = renderToStaticMarkup(
      createElement(AntigravityV4Screen, { initialReport: cleanDirect }),
    );
    expect(cleanHtml).toContain("Проверить ещё раз");
    expect(cleanHtml).not.toContain("Настроить защиту Antigravity");
    expect(cleanHtml).not.toContain("Исправить пояс");
    expect(cleanHtml).not.toContain("Если появляется ошибка 400");

    const dirtyReport = await getAntigravityShieldStatus();
    dirtyReport.overallOk = false;
    dirtyReport.antigravityFullActive = false;
    dirtyReport.vectors = dirtyReport.vectors.map((v) =>
      v.id === "google_billing_400" ? { ...v, status: "warning" } : v,
    );
    const dirtyHtml = renderToStaticMarkup(
      createElement(AntigravityV4Screen, { initialReport: dirtyReport }),
    );
    expect(dirtyHtml).toContain("Настроить защиту Antigravity");
    expect(dirtyHtml).toContain("Если появляется ошибка 400");
  });

  it("TeleportProjectCard рендерится изолированно с полем папки, кнопкой выбора, чипами и кнопками", () => {
    const html = renderToStaticMarkup(createElement(TeleportProjectCard, {}));
    expect(html).toContain("Папка проекта");
    expect(html).toContain("Выбрать папку…");
    expect(html).toContain("za-tag");
    expect(html).toContain("Перенести в 1 клик");
    expect(html).toContain("Скопировать текст");
    expect(html).toContain("Вернуть старый файл");
  });
});
