import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "../../ui";
import { getAntigravityShieldStatus, type AntigravityReanimatorReport } from "../../utils/api/antigravityShield";
import { AntigravityV4Screen } from "./AntigravityV4Screen";
import { AntigravityReanimatorCard, formatPreservedSections } from "./AntigravityReanimatorCard";

function makeReanimatorReport(over: Partial<AntigravityReanimatorReport> = {}): AntigravityReanimatorReport {
  return {
    checkedAt: 1_765_000_000,
    overallOk: false,
    pacOnlyWarning: true,
    failedPreconditionDetected: false,
    ipv6LeakDetected: true,
    cleanRoomCountryJump: false,
    exitIp: "198.51.100.10",
    exitCountry: "US",
    detectedLocks: ["/tmp/ag.lock"],
    detectedRegionCaches: ["~/Library/Application Support/Antigravity/Cache"],
    conflictingTools: [],
    vectors: [
      {
        id: "ipv6_leak",
        title: "Проверка IPv6 для сервисов Google",
        status: "warning",
        summary: "Обнаружен локальный IPv6 — запросы Google могут уходить мимо VPN.",
      },
      {
        id: "locks_and_region_cache",
        title: "Старый кэш страны и зависшие файлы",
        status: "warning",
        summary:
          "Найдены старые файлы сессии Antigravity (2) — Google может помнить прежнюю страну. Нажмите «Реанимировать», чтобы безопасно их сбросить.",
      },
      {
        id: "cloudcode_health",
        title: "Доступность серверов Antigravity",
        status: "warning",
        summary:
          "Серверы Antigravity отвечают, но при ошибке 400 в самом редакторе переключитесь на «Через ваш VPN».",
      },
      {
        id: "google_account_ban_risk",
        title: "Стабильность страны для Google-аккаунта",
        status: "ok",
        summary: "Резкой смены страны и конфликтующих программ не обнаружено.",
      },
    ],
    ...over,
  };
}

const BANNED_JARGON = [
  "language_server",
  "gRPC",
  "cloudcode-pa",
  "FAILED_PRECONDITION",
  "state.vscdb",
  "lock-файлы",
  "Lock-файлов",
];

describe("F3: Восстановление Antigravity внутри AntigravityV4Screen", () => {
  it("рендерит 4-векторную диагностику без жаргона, блок «Когда нажимать», кнопку восстановления с explain и critical step", async () => {
    const initialReport = await getAntigravityShieldStatus();
    const initialReanimatorReport = makeReanimatorReport({
      failedPreconditionDetected: true,
      vectors: [
        {
          id: "ipv6_leak",
          title: "Проверка IPv6 для сервисов Google",
          status: "warning",
          summary: "Обнаружен локальный IPv6 — запросы Google могут уходить мимо VPN.",
        },
        {
          id: "locks_and_region_cache",
          title: "Старый кэш страны и зависшие файлы",
          status: "warning",
          summary:
            "Найдены старые файлы сессии Antigravity (2) — Google может помнить прежнюю страну. Нажмите «Сбросить кэш и починить», чтобы безопасно их сбросить.",
        },
        {
          id: "cloudcode_health",
          title: "Доступность серверов Antigravity",
          status: "warning",
          summary:
            "Серверы Antigravity отвечают, но при ошибке 400 в самом редакторе переключитесь на «Через ваш VPN».",
        },
        {
          id: "google_account_ban_risk",
          title: "Стабильность страны для Google-аккаунта",
          status: "critical",
          summary: "Зафиксирована смена страны или запущены мешающие прокси-программы.",
        },
      ],
    });

    const html = renderToStaticMarkup(
      createElement(AntigravityV4Screen, {
        initialReport,
        initialReanimatorReport,
      }),
    );

    expect(html).toContain('data-testid="antigravity-reanimator-card"');
    expect(html).toContain("Восстановление Antigravity");
    expect(html).not.toContain("Neon");
    expect(html).toContain("Когда нажимать:");
    expect(html).toContain("Нажимайте, если Antigravity зависает, выдаёт ошибку 400/403 или помнит старую страну.");
    expect(html).toContain("Проверка IPv6 для сервисов Google");
    expect(html).toContain("Старый кэш страны и зависшие файлы");
    expect(html).toContain("Доступность серверов Antigravity");
    expect(html).toContain("Стабильность страны для Google-аккаунта");
    expect(html).toContain("za-step--danger");
    expect(html).not.toContain('<span class="za-step__mark">4</span>');
    expect(html).toContain("Для Antigravity может потребоваться полный VPN");
    expect(html).toContain("Сбросить кэш и починить");
    expect(html).toContain('data-explain="antigravityReanimate"');
    for (const term of BANNED_JARGON) {
      expect(html).not.toContain(term);
    }
    // Не дублируем Gemini403Card из SOS
    expect(html).not.toContain("403 Forbidden");
  });

  it("нормализует 4 вектора при сокращённом отчёте без жаргона и скрывает баннер полного VPN при false", () => {
    const html = renderToStaticMarkup(
      createElement(AntigravityReanimatorCard, {
        initialReanimatorReport: makeReanimatorReport({
          overallOk: true,
          pacOnlyWarning: false,
          ipv6LeakDetected: false,
          detectedLocks: [],
          detectedRegionCaches: [],
          vectors: [],
        }),
      }),
    );

    expect(html).toContain("Проверка IPv6 для сервисов Google");
    expect(html).toContain("Старый кэш страны и зависшие файлы");
    expect(html).toContain("Доступность серверов Antigravity");
    expect(html).toContain("Стабильность страны для Google-аккаунта");
    expect(html).not.toContain("Для Antigravity может потребоваться полный VPN");
    for (const term of BANNED_JARGON) {
      expect(html).not.toContain(term);
    }
  });

  it("не падает при частичном/undefined отчёте и не содержит жаргон", () => {
    const partialReport = {
      checkedAt: 1_765_000_000,
      overallOk: true,
      pacOnlyWarning: false,
      failedPreconditionDetected: false,
      ipv6LeakDetected: false,
      cleanRoomCountryJump: false,
    } as unknown as AntigravityReanimatorReport;

    const html = renderToStaticMarkup(
      createElement(AntigravityReanimatorCard, {
        initialReanimatorReport: partialReport,
      }),
    );

    expect(html).toContain('data-testid="antigravity-reanimator-card"');
    expect(html).toContain("Проверка IPv6 для сервисов Google");
    expect(html).toContain("Старый кэш страны и зависшие файлы");
    expect(html).toContain("Доступность серверов Antigravity");
    expect(html).toContain("Стабильность страны для Google-аккаунта");
    for (const term of BANNED_JARGON) {
      expect(html).not.toContain(term);
    }

    const preservedText = formatPreservedSections([
      "User/settings.json",
      "User/globalStorage/state.vscdb",
      "extensions",
      "projects",
      "GEMINI.md",
      "MCP",
      "rules",
      "skills",
    ]);
    expect(preservedText).toBe(
      "настройки редактора, история и база, расширения, проекты, правила и инструменты",
    );
    for (const term of BANNED_JARGON) {
      expect(preservedText).not.toContain(term);
    }
  });
});

describe("ErrorBoundary: защита от чёрного экрана", () => {
  it("рендерит дочерний UI при отсутствии ошибки и отображает fallback с кнопками при ошибке", () => {
    const okHtml = renderToStaticMarkup(
      createElement(
        ErrorBoundary,
        { resetKey: "antigravity" },
        createElement("div", null, "Контент вкладки"),
      ),
    );
    expect(okHtml).toContain("Контент вкладки");
    expect(okHtml).not.toContain("error-boundary-fallback");

    const onGoOverview = vi.fn();
    const boundary = new ErrorBoundary({
      resetKey: "antigravity",
      onGoOverview,
      children: createElement("div", null, "Невидимый контент"),
    });
    const derived = ErrorBoundary.getDerivedStateFromError(
      new Error("Cannot read properties of undefined (reading 'length')"),
    );
    boundary.state = { ...boundary.state, ...derived };

    const fallbackHtml = renderToStaticMarkup(boundary.render() as React.ReactElement);
    expect(fallbackHtml).toContain('data-testid="error-boundary-fallback"');
    expect(fallbackHtml).toContain("Экран временно недоступен");
    expect(fallbackHtml).toContain("Cannot read properties of undefined");
    expect(fallbackHtml).toContain("Перезагрузить экран");
    expect(fallbackHtml).toContain("На Обзор");

    // Смена вкладки (resetKey) автоматически сбрасывает ошибку.
    const resetPatch = ErrorBoundary.getDerivedStateFromProps(
      { resetKey: "overview", onGoOverview, children: null },
      boundary.state,
    );
    expect(resetPatch).toEqual({
      hasError: false,
      errorMessage: null,
      lastResetKey: "overview",
    });
  });
});
