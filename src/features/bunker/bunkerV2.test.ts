import { createElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  BunkerRestorePreview,
  BunkerRestoreResult,
  BunkerSnapshotMeta,
  BunkerStatus,
  DetectedWebExport,
  WebExportImportResult,
  WebExportNudge,
} from "../../types";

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

  const depsChanged = (prev: unknown[] | undefined, next: unknown[] | undefined) =>
    !prev || !next || prev.length !== next.length || prev.some((v, i) => !Object.is(v, next[i]));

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
    beginRender() {
      cursor = 0;
    },
    flushEffects() {
      const queue = pendingEffects;
      pendingEffects = [];
      for (const item of queue) {
        const slot = slots[item.slotIdx] as Extract<Slot, { kind: "effect" }>;
        slot.cleanup?.();
        slot.deps = item.deps;
        const cleanup = item.fn();
        slot.cleanup = typeof cleanup === "function" ? cleanup : undefined;
      }
    },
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
            if (currentRender) {
              currentRender();
              this.flushEffects();
            }
          }
        },
      ];
    },
    useRef<T>(init: T) {
      const idx = cursor++;
      if (idx >= slots.length) slots.push({ kind: "ref", value: { current: init } });
      return (slots[idx] as Extract<Slot, { kind: "ref" }>).value as { current: T };
    },
    useMemo<T>(factory: () => T, deps: unknown[]): T {
      const idx = cursor++;
      if (idx >= slots.length) {
        const value = factory();
        slots.push({ kind: "memo", deps, value });
        return value;
      }
      const slot = slots[idx] as Extract<Slot, { kind: "memo" }>;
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
        const slot = slots[idx] as Extract<Slot, { kind: "effect" }>;
        if (!deps || depsChanged(slot.deps, deps)) pendingEffects.push({ slotIdx: idx, fn, deps });
      }
    },
  };
});

const apiMocks = vi.hoisted(() => ({
  previewBunkerRestore: vi.fn(),
  executeBunkerRestore: vi.fn(),
  importDetectedWebExport: vi.fn(),
  openExternal: vi.fn().mockResolvedValue(undefined),
  writeClipboard: vi.fn().mockResolvedValue(true),
}));

vi.mock("react", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react")>();
  return {
    ...actual,
    useState: (init: unknown) => (hookRuntime.isActive() ? hookRuntime.useState(init) : actual.useState(init)),
    useRef: (init: unknown) => (hookRuntime.isActive() ? hookRuntime.useRef(init) : actual.useRef(init)),
    useMemo: (f: () => unknown, d: unknown[]) => (hookRuntime.isActive() ? hookRuntime.useMemo(f, d) : actual.useMemo(f, d)),
    useCallback: (f: (...a: never[]) => unknown, d: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useCallback(f, d) : actual.useCallback(f, d),
    useEffect: (fn: () => void | (() => void), deps?: unknown[]) =>
      hookRuntime.isActive() ? hookRuntime.useEffect(fn, deps) : actual.useEffect(fn, deps),
  };
});

vi.mock("../../ui/Modal", () => ({
  Modal: ({ open, title, children, footer }: { open: boolean; title: string; children?: ReactNode; footer?: ReactNode }) =>
    open ? createElement("div", { "data-modal": title }, children, footer) : null,
}));

vi.mock("../../ui/Icon", () => ({
  Icon: ({ name }: { name: string }) => createElement("span", { "data-icon": name }),
  ICONS: {},
  ICON_NAMES: [],
}));

vi.mock("../../utils/opener", () => ({
  openExternal: apiMocks.openExternal,
}));

vi.mock("../../shared/lib/clipboard", () => ({
  writeClipboard: apiMocks.writeClipboard,
}));

vi.mock("../../utils/api/bunker", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../utils/api/bunker")>();
  return {
    ...actual,
    previewBunkerRestore: (...args: unknown[]) =>
      apiMocks.previewBunkerRestore.getMockImplementation()
        ? apiMocks.previewBunkerRestore(...args)
        : actual.previewBunkerRestore(...(args as [string])),
    executeBunkerRestore: (...args: unknown[]) =>
      apiMocks.executeBunkerRestore.getMockImplementation()
        ? apiMocks.executeBunkerRestore(...args)
        : actual.executeBunkerRestore(...(args as [string, string[]])),
    importDetectedWebExport: (...args: unknown[]) =>
      apiMocks.importDetectedWebExport.getMockImplementation()
        ? apiMocks.importDetectedWebExport(...args)
        : actual.importDetectedWebExport(...(args as [string])),
  };
});

import {
  checkWebExportNudge,
  detectDownloadsWebExports,
  executeBunkerRestore,
  importDetectedWebExport,
  previewBunkerRestore,
} from "../../utils/api/bunker";
import { BunkerCard, BunkerHistory, BunkerRestoreModal, WebExportNudgeBanner } from "./index";

function walkElements(node: ReactNode, visitor: (el: ReactElement<Record<string, unknown>>) => void): void {
  if (!node || typeof node !== "object") return;
  if (Array.isArray(node)) {
    for (const child of node) walkElements(child, visitor);
    return;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if (!el.type) return;
  if (typeof el.type === "function") {
    const rendered = (el.type as (p: Record<string, unknown>) => ReactNode)(el.props);
    walkElements(rendered, visitor);
    return;
  }
  if (typeof el.type === "object" && "render" in el.type) {
    const fn = (el.type as { render: (p: Record<string, unknown>, r: null) => ReactNode }).render;
    walkElements(fn(el.props, null), visitor);
    return;
  }
  visitor(el);
  if (el.props?.children) walkElements(el.props.children as ReactNode, visitor);
}

function findElements(tree: ReactNode, predicate: (el: ReactElement<Record<string, unknown>>) => boolean) {
  const matches: Array<ReactElement<Record<string, unknown>>> = [];
  walkElements(tree, (el) => {
    if (predicate(el)) matches.push(el);
  });
  return matches;
}

function textOf(node: unknown): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (node && typeof node === "object" && "props" in node) {
    return textOf((node as ReactElement<{ children?: ReactNode }>).props.children);
  }
  return "";
}

function renderMarkup(node: ReactNode): string {
  return renderToStaticMarkup(node as ReactElement);
}

async function flushAsync() {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

const sampleSnapshot: BunkerSnapshotMeta = {
  id: "2026-12-01_120000",
  created_at: 1_764_590_400,
  snapshot_dir: "~/.zastava/bunker/snapshots/2026-12-01_120000",
  total_bytes: 12_400,
  files_count: 4,
  sources: ["claude_code", "codex", "cursor"],
  has_restore_prompt: true,
  trigger: "manual",
};

const samplePreview: BunkerRestorePreview = {
  snapshot_id: sampleSnapshot.id,
  total_files: 3,
  existing_files: 2,
  skipped_protected_files: 2,
  categories: [
    {
      category: "claude_code",
      label: "Claude Code & Desktop",
      files_count: 2,
      existing_count: 2,
      total_bytes: 5_120,
      files: [
        {
          category: "claude_code",
          snapshot_rel_path: "CLAUDE.md",
          target_path: "~/.claude/CLAUDE.md",
          exists_locally: true,
          snapshot_bytes: 2_048,
          local_bytes: 1_900,
          merges_secrets: false,
          diff_summary: "Файл отличается",
        },
        {
          category: "claude_code",
          snapshot_rel_path: "configs/claude_cli_config.json",
          target_path: "~/.claude.json",
          exists_locally: true,
          snapshot_bytes: 3_072,
          local_bytes: 3_200,
          merges_secrets: true,
          diff_summary: "JSON: токены сохранятся",
        },
      ],
    },
    {
      category: "codex",
      label: "Codex CLI (~/.codex)",
      files_count: 1,
      existing_count: 0,
      total_bytes: 1_400,
      files: [
        {
          category: "codex",
          snapshot_rel_path: "codex/config.toml",
          target_path: "~/.codex/config.toml",
          exists_locally: false,
          snapshot_bytes: 1_400,
          local_bytes: null,
          merges_secrets: false,
          diff_summary: "Новый файл",
        },
      ],
    },
  ],
};

const sampleResult: BunkerRestoreResult = {
  snapshot_id: sampleSnapshot.id,
  safety_snapshot_id: "auto-pre-restore-20261201",
  safety_snapshot_dir: "~/.zastava/bunker/snapshots/auto-pre-restore-20261201",
  restored_files: 2,
  skipped_files: 2,
  merged_json_files: 1,
  restored_paths: ["~/.claude/CLAUDE.md", "~/.claude.json"],
};

describe("Bunker 2.0 UI & API (Safe Restore, Web-Export Nudge, Downloads Auto-Detect)", () => {
  beforeEach(() => {
    hookRuntime.unmount();
    vi.clearAllMocks();
    apiMocks.previewBunkerRestore.mockReset();
    apiMocks.executeBunkerRestore.mockReset();
    apiMocks.importDetectedWebExport.mockReset();
  });

  it("API browser-preview fallbacks: preview, execute, nudge, detectDownloads, importDetectedWebExport", async () => {
    const preview = await previewBunkerRestore("2026-12-01_120000");
    expect(preview.categories.length).toBeGreaterThanOrEqual(2);
    expect(preview.categories[0].files[1].merges_secrets).toBe(true);

    await expect(executeBunkerRestore("2026-12-01_120000", [])).rejects.toThrow();
    const res = await executeBunkerRestore("2026-12-01_120000", ["claude_code", "codex"]);
    expect(res.safety_snapshot_id).toContain("auto-pre-restore-");
    expect(res.restored_files).toBe(3);

    const nudge = await checkWebExportNudge();
    expect(nudge.should_nudge).toBe(true);
    expect(nudge.recommended_url).toContain("claude.ai/settings/data-privacy-controls");

    const detected = await detectDownloadsWebExports();
    expect(detected.length).toBe(1);
    expect(detected[0].kind).toBe("zip");

    const imported = await importDetectedWebExport(detected[0].path, "cursor");
    expect(imported.convert.markdown_files.length).toBeGreaterThan(0);
    expect(imported.teleport.target).toBe("cursor");

    const afterDetected = await detectDownloadsWebExports();
    expect(afterDetected).toEqual([]);
    const afterNudge = await checkWebExportNudge();
    expect(afterNudge.should_nudge).toBe(false);
  });

  it("BunkerRestoreModal: загружает превью, переключает категории и показывает safety_snapshot_id после применения", async () => {
    apiMocks.previewBunkerRestore.mockResolvedValue(samplePreview);
    apiMocks.executeBunkerRestore.mockResolvedValue(sampleResult);
    const onRestored = vi.fn();
    const onToast = vi.fn();

    let tree: ReactNode = null;
    const render = () => {
      hookRuntime.beginRender();
      tree = BunkerRestoreModal({
        open: true,
        snapshot: sampleSnapshot,
        onClose: vi.fn(),
        onRestored,
        onToast,
      });
    };

    hookRuntime.reset(render);
    render();
    hookRuntime.flushEffects();
    await flushAsync();

    expect(apiMocks.previewBunkerRestore).toHaveBeenCalledWith(sampleSnapshot.id);
    const html = renderMarkup(tree);
    expect(html).toContain("auto-pre-restore");
    expect(html).toContain("Исключено защищённых файлов входа: 2");
    expect(html).toContain("CLAUDE.md");
    expect(html).toContain("Обновит");
    expect(html).toContain("Новый");
    expect(html).toContain("Ключи сохранятся");

    const checkboxes = findElements(tree, (el) => el.type === "input" && el.props.type === "checkbox");
    expect(checkboxes).toHaveLength(2);
    expect(checkboxes.every((c) => c.props.checked === true)).toBe(true);

    // Снимаем чекбокс Codex CLI, оставляем только Claude Code & Desktop
    (checkboxes[1].props.onChange as () => void)();
    await flushAsync();

    const applyBtns = findElements(
      tree,
      (el) => el.type === "button" && textOf(el.props.children).includes("Восстановить выбранное"),
    );
    expect(applyBtns).toHaveLength(1);
    (applyBtns[0].props.onClick as () => void)();
    await flushAsync();

    expect(apiMocks.executeBunkerRestore).toHaveBeenCalledWith(sampleSnapshot.id, ["claude_code"]);
    expect(onRestored).toHaveBeenCalledTimes(1);
    expect(onToast).toHaveBeenCalled();

    const resultHtml = renderMarkup(tree);
    expect(resultHtml).toContain("Окружение восстановлено");
    expect(resultHtml).toContain("auto-pre-restore-20261201");
  });

  it("WebExportNudgeBanner: рендерит nudge, открывает URL, закрывается и импортирует экспорт из Загрузок в 1 клик", async () => {
    const mockImport: WebExportImportResult = {
      convert: {
        source_path: "~/Downloads/data-2026-12-01.zip",
        detected_provider: "claude",
        output_dir: "~/.zastava/bunker/web-exports/latest",
        markdown_files: ["01-chat.md"],
        conversations_count: 5,
        restore_prompt_path: "~/.zastava/bunker/web-exports/latest/RESTORE_PROMPT.md",
        restore_prompt_preview: "# Context",
      },
      teleport: {
        target: "universal",
        outputDir: "~/.zastava/bunker/teleports/1",
        sourcesUsed: ["web_export"],
        secretsRedactedCount: 0,
        primaryPasteText: "# Restored prompt",
        filesWritten: ["RESTORE_PROMPT.md"],
      },
    };
    apiMocks.importDetectedWebExport.mockResolvedValue(mockImport);

    const nudge: WebExportNudge = {
      should_nudge: true,
      days_since_export: null,
      recommended_url: "https://claude.ai/settings/data-privacy-controls",
      recommended_provider: "claude",
      active_providers: ["claude"],
    };
    const detected: DetectedWebExport[] = [
      {
        path: "~/Downloads/data-2026-12-01.zip",
        file_name: "data-2026-12-01.zip",
        size_bytes: 2_048_000,
        modified_at: 1_764_590_000,
        age_hours: 3,
        kind: "zip",
      },
    ];
    const onImported = vi.fn();
    const onToast = vi.fn();

    let tree: ReactNode = null;
    const render = () => {
      hookRuntime.beginRender();
      tree = WebExportNudgeBanner({
        nudge,
        detectedExports: detected,
        teleportTarget: "universal",
        onImported,
        onToast,
      });
    };

    hookRuntime.reset(render);
    render();

    const html = renderMarkup(tree);
    expect(html).toContain("Сделай страховку веб-чатов за 1 минуту — при бане экспорт станет недоступен");
    expect(html).toContain("За последние 7 дней");
    expect(html).toContain("пустой users.json без истории чатов");
    expect(html).toContain("data-2026-12-01.zip");
    expect(html).toContain("Импортировать в 1 клик");

    const openBtn = findElements(
      tree,
      (el) => el.type === "button" && textOf(el.props.children).includes("Открыть экспорт Claude.ai"),
    )[0];
    (openBtn.props.onClick as () => void)();
    expect(apiMocks.openExternal).toHaveBeenCalledWith("https://claude.ai/settings/data-privacy-controls");

    const importBtn = findElements(
      tree,
      (el) => el.type === "button" && textOf(el.props.children).includes("Импортировать в 1 клик"),
    )[0];
    (importBtn.props.onClick as () => void)();
    await flushAsync();

    expect(apiMocks.importDetectedWebExport).toHaveBeenCalledWith("~/Downloads/data-2026-12-01.zip", "universal");
    expect(apiMocks.writeClipboard).toHaveBeenCalledWith("# Restored prompt");
    expect(onImported).toHaveBeenCalledTimes(1);
    expect(onToast).toHaveBeenCalled();

    const dismissBtn = findElements(
      tree,
      (el) => el.type === "button" && el.props["aria-label"] === "Скрыть напоминание",
    )[0];
    (dismissBtn.props.onClick as () => void)();
    const afterDismiss = renderMarkup(tree);
    expect(afterDismiss).not.toContain("Сделай страховку веб-чатов за 1 минуту");
  });

  it("BunkerHistory & BunkerCard: кнопка «Восстановить окружение» и отображение новых источников", () => {
    const onRestore = vi.fn();
    const histTree = BunkerHistory({
      snapshots: [sampleSnapshot],
      webExportSource: {
        kind: "web_export",
        available: true,
        label: "Web Export",
        path_hint: "~/.zastava/bunker/web-exports",
        items_count: 3,
        total_bytes: 120_000,
      },
      onRestoreSnapshot: onRestore,
    });
    const histHtml = renderToStaticMarkup(histTree as ReactElement);
    expect(histHtml).toContain("Восстановить окружение");
    expect(histHtml).toContain("Веб-архивы переписок");

    const restoreBtn = findElements(
      histTree,
      (el) => el.type === "button" && textOf(el.props.children).includes("Восстановить окружение"),
    )[0];
    (restoreBtn.props.onClick as () => void)();
    expect(onRestore).toHaveBeenCalledWith(sampleSnapshot);

    const status: BunkerStatus = {
      settings: {
        auto_backup_enabled: true,
        interval_hours: 24,
        retention_count: 7,
        max_total_mb: 500,
        last_backup_at: sampleSnapshot.created_at,
        last_backup_size_bytes: sampleSnapshot.total_bytes,
      },
      bunker_dir: "~/.zastava/bunker/snapshots",
      snapshots_count: 1,
      total_snapshots_bytes: sampleSnapshot.total_bytes,
      latest_snapshot: sampleSnapshot,
      has_any_local_data: true,
      sources: [
        { kind: "claude_code", available: true, label: "Claude Code (~/.claude)", path_hint: "~/.claude", items_count: 2, total_bytes: 1000 },
        { kind: "codex", available: true, label: "Codex CLI (~/.codex)", path_hint: "~/.codex", items_count: 1, total_bytes: 500 },
        { kind: "antigravity", available: true, label: "Antigravity & Gemini CLI", path_hint: "~/.gemini", items_count: 2, total_bytes: 800 },
        { kind: "cursor", available: true, label: "Cursor IDE (settings, MCP & .mdc rules)", path_hint: "~/.cursor", items_count: 1, total_bytes: 300 },
        { kind: "vscode", available: false, label: "VS Code & Copilot", path_hint: null, items_count: 0, total_bytes: 0 },
      ],
    };

    const cardHtml = renderToStaticMarkup(createElement(BunkerCard, { initialStatus: status, onToast: vi.fn() }));
    expect(cardHtml).toContain("Источники на компьютере: 4 из 5");
    expect(cardHtml).toContain("Бесплатный локальный Бункер");
  });
});
