import type { ReactElement } from "react";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { StartupProof } from "../../../utils/api/startupProof";
import { mockStartupProof, resetMockStartupProof } from "../../../utils/api/mocks/startupProof";
import { isRestartableAiApp, restartAiApp } from "../../../utils/api/startupProof";
import { StartupProofBlockView } from "./StartupProofBlock";
import {
  describeStartupProof,
  formatDelaySeconds,
  loadStartupProof,
  restartAndRefreshStartupProof,
  startupAppDisplayName,
} from "./startupProofView";

function proof(overrides: Partial<StartupProof> = {}): StartupProof {
  return {
    process_started_ms: 1000,
    proxy_bound_ms: 1800,
    protection_on_ms: 2400,
    protection_delay_ms: 1400,
    apps: [],
    log_path: "/tmp/startup.log",
    ...overrides,
  };
}

const render = (p: StartupProof | null, extra: Partial<Parameters<typeof StartupProofBlockView>[0]> = {}) =>
  renderToStaticMarkup(
    createElement(StartupProofBlockView, {
      proof: p,
      loading: false,
      error: false,
      logError: false,
      onOpenLog: vi.fn(),
      onRecheck: vi.fn(),
      ...extra,
    }),
  );

describe("Порядок запуска", () => {
  it("formatDelaySeconds: запятая и без дробей после десяти секунд", () => {
    expect(formatDelaySeconds(1400)).toBe("1,4 с");
    expect(formatDelaySeconds(800)).toBe("0,8 с");
    expect(formatDelaySeconds(12400)).toBe("12 с");
  });

  it("after_protection: человеческая фраза без дублирования имени и зелёный итог", () => {
    const html = render(
      proof({ apps: [{ name: "ChatGPT", started_at_ms: 9000, verdict: "after_protection" }] }),
    );
    expect(html).toContain("Застава включила защиту через 1,4 с после запуска.");
    expect(html).toContain("Запущено после защиты — трафик идёт через Заставу.");
    expect(html).toContain("Под защитой");
    expect(html).toContain("Открыть журнал запуска");
  });

  it("before_protection: жёлтый тон (warn) и кнопка «Перезапустить» вместо некликабельного бейджа", () => {
    const html = render(
      proof({ apps: [{ name: "Claude", started_at_ms: 10, verdict: "before_protection" }] }),
    );
    expect(html).toContain("Запущено раньше защиты — перезапустите, чтобы трафик пошёл через Заставу.");
    expect(html).toMatch(/<button[^>]*>Перезапустить<\/button>/);
    expect(html).not.toContain("Нужен перезапуск");
    expect(html).toContain("zs-banner--warn");
    expect(html).not.toContain("danger");
    const view = describeStartupProof(
      proof({ apps: [{ name: "Claude", started_at_ms: 10, verdict: "before_protection" }] }),
    );
    expect(view.tone).toBe("warn");
    expect(view.apps[0].tone).toBe("warn");
  });

  it("restartingApp: показывает спиннер «Перезапускаем…» и блокирует кнопки на время перезапуска", () => {
    const html = render(
      proof({ apps: [{ name: "ChatGPT", started_at_ms: 10, verdict: "before_protection" }] }),
      { restartingApp: "ChatGPT" },
    );
    expect(html).toContain("zs-spinner");
    expect(html).toContain("Перезапускаем…");
    expect(html).toMatch(/<button[^>]*disabled[^>]*aria-busy="true"/);
  });

  it("клик по «Перезапустить» вызывает onRestartApp с именем приложения", () => {
    const onRestartApp = vi.fn();
    const tree = StartupProofBlockView({
      proof: proof({ apps: [{ name: "ChatGPT", started_at_ms: 10, verdict: "before_protection" }] }),
      loading: false,
      error: false,
      logError: false,
      restartingApp: null,
      onOpenLog: vi.fn(),
      onRecheck: vi.fn(),
      onRestartApp,
    }) as ReactElement;

    const buttons: Array<{ props?: { children?: unknown; onClick?: () => void } }> = [];
    const walk = (node: unknown) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        node.forEach(walk);
        return;
      }
      const el = node as { type?: unknown; props?: { children?: unknown; onClick?: () => void; trail?: unknown } };
      if (typeof el.props?.onClick === "function") buttons.push(el);
      if (el.props?.trail) walk(el.props.trail);
      if (el.props?.children) walk(el.props.children);
    };
    walk(tree);

    const restartBtn = buttons.find((b) => b.props?.children === "Перезапустить");
    expect(restartBtn).toBeTruthy();
    restartBtn?.props?.onClick?.();
    expect(onRestartApp).toHaveBeenCalledWith("ChatGPT");
  });

  it("restartAndRefreshStartupProof: вызывает команду перезапуска, ждёт паузу и автообновляет get_startup_proof в зелёный", async () => {
    resetMockStartupProof();
    const order: string[] = [];
    const refreshed = await restartAndRefreshStartupProof({
      appName: "Claude",
      restart: async (name) => {
        order.push(`restart:${name}`);
        await restartAiApp(name);
      },
      wait: async (ms) => {
        order.push(`wait:${ms}`);
      },
      refresh: async () => {
        order.push("refresh");
        return mockStartupProof();
      },
    });

    expect(order).toEqual(["restart:Claude", "wait:1600", "refresh"]);
    expect(refreshed.ok).toBe(true);
    if (refreshed.ok && refreshed.refreshed.ok) {
      const claude = refreshed.refreshed.proof.apps.find((a) => a.name === "Claude");
      expect(claude?.verdict).toBe("after_protection");
    }
    resetMockStartupProof();
  });

  it("restartAndRefreshStartupProof: при ошибке перезапуска не обновляет и возвращает ошибку для тоста", async () => {
    const refresh = vi.fn(async () => proof());
    const outcome = await restartAndRefreshStartupProof({
      appName: "ChatGPT",
      restart: async () => {
        throw new Error("Нет прав на перезапуск");
      },
      wait: async () => {},
      refresh,
    });
    expect(outcome).toEqual({ ok: false, error: "Нет прав на перезапуск" });
    expect(refresh).not.toHaveBeenCalled();
  });

  it("unknown: короткое сообщение и нейтральный тон", () => {
    const html = render(proof({ apps: [{ name: "Cursor", started_at_ms: null, verdict: "unknown" }] }));
    expect(html).toContain("Не удалось определить время запуска.");
    expect(html).not.toContain("zs-banner--warn");
    expect(html).not.toContain("danger");
  });

  it("защита ещё не включена: нет времени и приложений — нейтральное пояснение", () => {
    const html = render(proof({ protection_on_ms: null, protection_delay_ms: null }));
    expect(html).toContain("Защита сейчас выключена");
    expect(html).toContain("Запущенных ИИ-приложений сейчас нет");
  });

  it("нет log_path, загрузка или ошибка: кнопка журнала неактивна", () => {
    expect(render(proof({ log_path: null }))).toMatch(/<button[^>]*disabled[^>]*>Открыть журнал запуска/);
    expect(render(null, { loading: true })).toMatch(/<button[^>]*disabled[^>]*>Открыть журнал запуска/);
    expect(render(null, { error: true })).toMatch(/<button[^>]*disabled[^>]*>Открыть журнал запуска/);
  });

  it("ошибка команды: аккуратное сообщение и кнопка «Проверить снова»", async () => {
    const result = await loadStartupProof(async () => {
      throw new Error("boom");
    });
    expect(result).toEqual({ ok: false });
    const html = render(null, { error: true });
    expect(html).toContain("Не удалось получить данные о запуске");
    expect(html).toContain("Проверить снова");
    expect(html).not.toContain("boom");
  });

  it("не удалось открыть журнал: короткая подсказка", () => {
    expect(render(proof(), { logError: true })).toContain("Не удалось открыть журнал запуска.");
  });

  it("загрузка и успешный fetch", async () => {
    expect(render(null, { loading: true })).toContain("Проверяем порядок запуска…");
    const ok = await loadStartupProof(async () => mockStartupProof());
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      const view = describeStartupProof(ok.proof);
      expect(view.tone).toBe("warn");
      expect(view.apps.map((a) => a.verdict)).toEqual(["after_protection", "before_protection"]);
    }
  });

  it("VSCode: отображается как «VS Code», поддерживает перезапуск и передаёт каноничный ID", () => {
    expect(isRestartableAiApp("VSCode")).toBe(true);
    expect(isRestartableAiApp("Visual Studio Code")).toBe(true);
    expect(startupAppDisplayName("VSCode")).toBe("VS Code");
    expect(startupAppDisplayName("Cursor")).toBe("Cursor");

    const html = render(proof({ apps: [{ name: "VSCode", started_at_ms: 10, verdict: "before_protection" }] }));
    expect(html).toContain("VS Code");
    expect(html).toMatch(/<button[^>]*>Перезапустить<\/button>/);

    const onRestartApp = vi.fn();
    const tree = StartupProofBlockView({
      proof: proof({ apps: [{ name: "VSCode", started_at_ms: 10, verdict: "before_protection" }] }),
      loading: false,
      error: false,
      logError: false,
      restartingApp: null,
      onOpenLog: vi.fn(),
      onRecheck: vi.fn(),
      onRestartApp,
    }) as ReactElement;
    const buttons: Array<{ props?: { children?: unknown; onClick?: () => void } }> = [];
    const walk = (node: unknown) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        node.forEach(walk);
        return;
      }
      const el = node as { props?: { children?: unknown; onClick?: () => void; trail?: unknown } };
      if (typeof el.props?.onClick === "function") buttons.push(el);
      if (el.props?.trail) walk(el.props.trail);
      if (el.props?.children) walk(el.props.children);
    };
    walk(tree);
    buttons.find((b) => b.props?.children === "Перезапустить")?.props?.onClick?.();
    expect(onRestartApp).toHaveBeenCalledWith("VSCode");
  });
});
