// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

const hookRuntime = vi.hoisted(() => {
  const slots: Array<{ kind: "state"; value: unknown }> = [];
  let cursor = 0;
  let currentRender: (() => void) | null = null;
  return {
    reset(renderFn: () => void) {
      slots.length = 0;
      cursor = 0;
      currentRender = renderFn;
    },
    beginRender() {
      cursor = 0;
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = cursor++;
      if (idx >= slots.length) {
        const val = typeof initial === "function" ? (initial as () => T)() : initial;
        slots.push({ kind: "state", value: val });
      }
      const slot = slots[idx];
      const setState = (next: T | ((prev: T) => T)) => {
        const resolved = typeof next === "function" ? (next as (prev: T) => T)(slot.value as T) : next;
        if (!Object.is(slot.value, resolved)) {
          slot.value = resolved;
          currentRender?.();
        }
      };
      return [slot.value as T, setState];
    },
  };
});

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: hookRuntime.useState.bind(hookRuntime),
  };
});

import { settings as copy } from "../../../shared/copy/ru";
import { ExpandRow } from "../../../ui";
import { SystemGuardSection } from "./SystemGuardSection";
import { UpdatesSection } from "./UpdatesSection";

const settingsCssRaw = readFileSync(new URL("../settings.css", import.meta.url), "utf8");

function collectElements(node: unknown, predicate: (el: ReactElement) => boolean, out: ReactElement[] = []): ReactElement[] {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) collectElements(item, predicate, out);
    return out;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if ("type" in el && "props" in el) {
    if (predicate(el)) out.push(el);
    if (el.props?.children) collectElements(el.props.children, predicate, out);
  }
  return out;
}

function collectText(node: unknown): string {
  if (node == null || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(collectText).join(" ");
  if (typeof node === "object" && "props" in (node as ReactElement)) {
    const props = (node as ReactElement<Record<string, unknown>>).props;
    return [props.title, props.sub, props.action, props.description, props.target, props.children].map(collectText).join(" ");
  }
  return "";
}

describe("SystemGuardSection Tier 2 («Под капотом / Для специалистов»)", () => {
  it("свёрнут по умолчанию и раскрывает «Что Застава настраивает в системе» + «Куда Застава обращается в сеть» при клике", () => {
    let tree: ReactElement | null = null;
    const onTogglePreview = vi.fn();

    const render = () => {
      hookRuntime.beginRender();
      tree = SystemGuardSection({
        autoUpdateEnabled: true,
        coworkStatus: null,
        coworkBusy: false,
        onInstallCoworkGuard: vi.fn(),
        onRefreshCoworkGuard: vi.fn(),
        exportBusy: false,
        onExportDiagnostics: vi.fn(async () => {}),
        previewItems: [
          {
            category: "sysproxy",
            action: "Локальный прокси-фильтр",
            description: "Направляет только домены ИИ через локальный шлюз.",
            target: "127.0.0.1:8899/proxy.pac",
            reversible: true,
          },
        ],
        previewLoading: false,
        previewError: null,
        previewOpen: false,
        onTogglePreview,
        cleaningProxy: false,
        proxyResult: null,
        onRequestCleanProxy: vi.fn(),
      }) as ReactElement;
    };

    hookRuntime.reset(render);
    render();

    const expandRowBefore = collectElements(
      tree,
      (el) => el.type === ExpandRow && (el.props as Record<string, unknown>).title === copy.advanced.title,
    )[0];
    expect(expandRowBefore).toBeTruthy();
    expect((expandRowBefore.props as Record<string, unknown>).open).toBe(false);

    // Кликаем по ExpandRow (onToggle)
    (expandRowBefore.props as { onToggle: () => void }).onToggle();
    expect(onTogglePreview).toHaveBeenCalledTimes(1);

    const expandRowAfter = collectElements(
      tree,
      (el) => el.type === ExpandRow && (el.props as Record<string, unknown>).title === copy.advanced.title,
    )[0];
    expect((expandRowAfter.props as Record<string, unknown>).open).toBe(true);

    const expandedText = collectText((expandRowAfter.props as Record<string, unknown>).children);
    expect(expandedText).toContain(copy.diagnostics.previewTitle);
    expect(expandedText).toContain(copy.privacy.networkTitle);
    expect(expandedText).toContain("Локальный прокси-фильтр");
  });

  it("отображает inline coworkError при сбое настройки защиты службы Windows", () => {
    let tree: ReactElement | null = null;
    const render = () => {
      hookRuntime.beginRender();
      tree = SystemGuardSection({
        autoUpdateEnabled: true,
        coworkStatus: {
          platform: "windows",
          supported: true,
          service_present: true,
          start_type: 2,
          service_running: true,
          task_installed: false,
          task_healthy: false,
          needs_repair: true,
          summary: "Фоновая служба Claude стоит на автозапуске.",
          detected_ai_apps: [],
        },
        coworkBusy: false,
        coworkError: "Планировщик задач отказал в регистрации.",
        onInstallCoworkGuard: vi.fn(),
        onRefreshCoworkGuard: vi.fn(),
        exportBusy: false,
        onExportDiagnostics: vi.fn(async () => {}),
        previewItems: [],
        previewLoading: false,
        previewError: null,
        previewOpen: false,
        onTogglePreview: vi.fn(),
        cleaningProxy: false,
        proxyResult: null,
        onRequestCleanProxy: vi.fn(),
      }) as ReactElement;
    };
    hookRuntime.reset(render);
    render();

    const text = collectText(tree);
    expect(text).toContain(copy.coworkGuard.toastErrTitle);
    expect(text).toContain("Планировщик задач отказал в регистрации.");
  });

  it("в заголовках copy.coworkGuard разделяет успешную настройку и предупреждение при needs_repair", () => {
    expect(copy.coworkGuard.statusNeedsRepair).toBe("Требуется настройка");
    expect(copy.coworkGuard.toastOkTitle).toBe("Защита фоновой службы настроена");
    expect(copy.coworkGuard.statusNeedsRepair).not.toBe(copy.coworkGuard.toastOkTitle);
  });

  it("на macOS рендерит заголовок «Порядок запуска и ИИ-приложения» (без «на Windows») и обрезает длинные пути с title", () => {
    const html = renderToStaticMarkup(
      createElement(SystemGuardSection, {
        autoUpdateEnabled: true,
        coworkStatus: {
          platform: "macos",
          supported: true,
          service_present: false,
          start_type: null,
          service_running: false,
          task_installed: false,
          task_healthy: false,
          needs_repair: false,
          summary: "На macOS порядок запуска в порядке.",
          detected_ai_apps: [
            {
              name: "ChatGPT",
              kind: "process",
              detail: "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
            },
          ],
        },
        coworkBusy: false,
        onInstallCoworkGuard: vi.fn(),
        onRefreshCoworkGuard: vi.fn(),
        exportBusy: false,
        onExportDiagnostics: vi.fn(async () => {}),
        previewItems: [],
        previewLoading: false,
        previewError: null,
        previewOpen: false,
        onTogglePreview: vi.fn(),
        cleaningProxy: false,
        proxyResult: null,
        onRequestCleanProxy: vi.fn(),
      }),
    );

    expect(html).toContain(copy.coworkGuard.sectionMacos);
    expect(html).not.toContain("на Windows");
    expect(html).toContain("zs-settings__path");
    expect(html).toContain('title="/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"');
    expect(settingsCssRaw).toContain(".zs-settings__path");
    expect(settingsCssRaw).toContain("text-overflow:ellipsis");
  });

  it("UpdatesSection скрывает технический target/SMAppService в норме и показывает предупреждения при requires_approval / DMG / ошибке", () => {
    const healthyHtml = renderToStaticMarkup(
      createElement(UpdatesSection, {
        appVersion: "3.3.1",
        autoUpdateEnabled: true,
        updatingToggle: false,
        onToggleAutoUpdate: vi.fn(),
        rollbackReleases: [],
        rollbackLoading: false,
        rollbackLoaded: false,
        rollbackError: null,
        rollingBackVersion: null,
        installingUpdate: false,
        updateProgress: null,
        updaterStatus: null,
        confirmRollbackVersion: null,
        setConfirmRollbackVersion: vi.fn(),
        autostartStatus: {
          platform: "macos",
          supported: true,
          enabled: true,
          active_in_os: true,
          target: "SMAppService.mainApp (/Applications/Zastava.app)",
          detail: "Застава зарегистрирована в «Объектах входа» macOS (SMAppService) и запускается в трей при входе.",
        },
        autostartBusy: false,
        onToggleAutostart: vi.fn(),
      }),
    );

    expect(healthyHtml).toContain(copy.autostart.title);
    expect(healthyHtml).toContain(copy.autostart.subOn);
    expect(healthyHtml).not.toContain("SMAppService");
    expect(healthyHtml).not.toContain("/Applications/Zastava.app");
    expect(healthyHtml).not.toContain("zs-banner");

    const approvalHtml = renderToStaticMarkup(
      createElement(UpdatesSection, {
        appVersion: "3.3.1",
        autoUpdateEnabled: true,
        updatingToggle: false,
        onToggleAutoUpdate: vi.fn(),
        rollbackReleases: [],
        rollbackLoading: false,
        rollbackLoaded: false,
        rollbackError: null,
        rollingBackVersion: null,
        installingUpdate: false,
        updateProgress: null,
        updaterStatus: null,
        confirmRollbackVersion: null,
        setConfirmRollbackVersion: vi.fn(),
        autostartStatus: {
          platform: "macos",
          supported: true,
          enabled: true,
          active_in_os: false,
          target: "sm_app_service",
          requires_approval: true,
          detail: "Требуется разрешение в Объектах входа.",
        },
        autostartBusy: false,
        onToggleAutostart: vi.fn(),
      }),
    );

    expect(approvalHtml).not.toContain("sm_app_service");
    expect(approvalHtml).toContain(copy.autostart.approvalTitle);
    expect(approvalHtml).toContain("Требуется разрешение в Объектах входа.");

    const dmgHtml = renderToStaticMarkup(
      createElement(UpdatesSection, {
        appVersion: "3.3.1",
        autoUpdateEnabled: true,
        updatingToggle: false,
        onToggleAutoUpdate: vi.fn(),
        rollbackReleases: [],
        rollbackLoading: false,
        rollbackLoaded: false,
        rollbackError: null,
        rollingBackVersion: null,
        installingUpdate: false,
        updateProgress: null,
        updaterStatus: null,
        confirmRollbackVersion: null,
        setConfirmRollbackVersion: vi.fn(),
        autostartStatus: {
          platform: "macos",
          supported: false,
          enabled: false,
          active_in_os: false,
          target: "/Volumes/Zastava/Zastava.app",
        },
        autostartBusy: false,
        onToggleAutostart: vi.fn(),
      }),
    );

    expect(dmgHtml).toContain(copy.autostart.dmgTitle);
    expect(dmgHtml).toContain(copy.autostart.dmgText);

    const errorHtml = renderToStaticMarkup(
      createElement(UpdatesSection, {
        appVersion: "3.3.1",
        autoUpdateEnabled: true,
        updatingToggle: false,
        onToggleAutoUpdate: vi.fn(),
        rollbackReleases: [],
        rollbackLoading: false,
        rollbackLoaded: false,
        rollbackError: null,
        rollingBackVersion: null,
        installingUpdate: false,
        updateProgress: null,
        updaterStatus: null,
        confirmRollbackVersion: null,
        setConfirmRollbackVersion: vi.fn(),
        autostartStatus: {
          platform: "macos",
          supported: true,
          enabled: true,
          active_in_os: false,
          target: "login_item",
        },
        autostartBusy: false,
        onToggleAutostart: vi.fn(),
      }),
    );

    expect(errorHtml).toContain(copy.autostart.error);
    expect(errorHtml).toContain(copy.autostart.errorText);
  });
});
