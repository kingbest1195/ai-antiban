import type {
  BidirectionalTeleportResult,
  BunkerBackupResult,
  BunkerRestoreCategory,
  BunkerRestorePreview,
  BunkerRestoreResult,
  BunkerSettings,
  BunkerSettingsPatch,
  BunkerSnapshotMeta,
  BunkerStatus,
  BunkerZipExportResult,
  ContextDirection,
  ContextTeleportResult,
  DetectedWebExport,
  ProjectRestoreBackupResult,
  RestoreCategoryPreview,
  TeleportTarget,
  WebExportConvertResult,
  WebExportImportResult,
  WebExportNudge,
} from "../../types";
import {
  restoreProjectContextBackup,
  teleportProjectContext,
} from "./antigravityShield";
import { isTauri, tauriInvoke } from "./client";
import {
  mockClearBunkerSnapshots,
  mockConvertWebExport,
  mockGenerateBunkerRestorePrompt,
  mockGetBunkerStatus,
  mockListBunkerSnapshots,
  mockRunBunkerBackupNow,
  mockRunContextTeleport,
  mockUpdateBunkerSettings,
} from "./mocks/bunker";

const mockImportedExportPaths = new Set<string>();

function buildMockRestoreCategories(): RestoreCategoryPreview[] {
  return [
    {
      category: "claude_code",
      label: "Claude Code & Desktop",
      files_count: 2,
      existing_count: 1,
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
          diff_summary: "Файл отличается (в копии 2.0 КБ, локально 1.9 КБ)",
        },
        {
          category: "claude_code",
          snapshot_rel_path: "configs/claude_cli_config.json",
          target_path: "~/.claude.json",
          exists_locally: true,
          snapshot_bytes: 3_072,
          local_bytes: 3_200,
          merges_secrets: true,
          diff_summary: "JSON: локальные токены и ключи сохранятся",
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
          diff_summary: "Новый файл (1.4 КБ)",
        },
      ],
    },
    {
      category: "cursor",
      label: "Cursor IDE",
      files_count: 1,
      existing_count: 1,
      total_bytes: 980,
      files: [
        {
          category: "cursor",
          snapshot_rel_path: "cursor/.cursor/rules/project.mdc",
          target_path: "~/.cursor/rules/project.mdc",
          exists_locally: true,
          snapshot_bytes: 980,
          local_bytes: 980,
          merges_secrets: false,
          diff_summary: "Идентичен локальному файлу",
        },
      ],
    },
  ];
}

/** Получить сводку локального «Бункера данных»: настройки, источники и последний снапшот. */
export async function getBunkerStatus(): Promise<BunkerStatus> {
  if (isTauri()) {
    return await tauriInvoke<BunkerStatus>("get_bunker_status");
  }
  return mockGetBunkerStatus();
}

/** Обновить настройки автобэкапа и ротации снапшотов Бункера. */
export async function updateBunkerSettings(
  settings: BunkerSettingsPatch,
): Promise<BunkerSettings> {
  if (isTauri()) {
    return await tauriInvoke<BunkerSettings>("update_bunker_settings", { settings });
  }
  return mockUpdateBunkerSettings(settings);
}

/** Немедленно создать локальный снапшот Бункера (и опционально скопировать в destinationDir). */
export async function runBunkerBackupNow(
  destinationDir?: string,
): Promise<BunkerBackupResult> {
  if (isTauri()) {
    return await tauriInvoke<BunkerBackupResult>("run_bunker_backup_now", {
      destinationDir: destinationDir ?? null,
    });
  }
  return mockRunBunkerBackupNow(destinationDir);
}

/** Получить список локальных снапшотов Бункера (от новых к старым). */
export async function listBunkerSnapshots(): Promise<BunkerSnapshotMeta[]> {
  if (isTauri()) {
    return await tauriInvoke<BunkerSnapshotMeta[]>("list_bunker_snapshots");
  }
  return mockListBunkerSnapshots();
}

/** Открыть папку снапшотов Бункера в системном файловом менеджере. */
export async function openBunkerFolder(): Promise<void> {
  if (isTauri()) {
    return await tauriInvoke<void>("open_bunker_folder");
  }
}

/** Локально сконвертировать официальный экспорт Claude / ChatGPT (`conversations.json` / `.zip`) в Markdown + `RESTORE_PROMPT.md`. */
export async function convertWebExport(
  sourcePath: string,
  outputDir?: string,
): Promise<WebExportConvertResult> {
  if (isTauri()) {
    return await tauriInvoke<WebExportConvertResult>("convert_web_export", {
      sourcePath,
      outputDir: outputDir ?? null,
    });
  }
  return mockConvertWebExport(sourcePath, outputDir);
}

/** Сгенерировать актуальный текст промпта переноса для быстрого восстановления контекста (Claude Code + Cursor + MCP). */
export async function generateBunkerRestorePrompt(): Promise<string> {
  if (isTauri()) {
    return await tauriInvoke<string>("generate_bunker_restore_prompt");
  }
  return mockGenerateBunkerRestorePrompt();
}

/** Удалить старые снапшоты Бункера и освободить место на диске. */
export async function clearBunkerSnapshots(keepLatest = true): Promise<BunkerStatus> {
  if (isTauri()) {
    return await tauriInvoke<BunkerStatus>("clear_bunker_snapshots", { keepLatest });
  }
  return mockClearBunkerSnapshots();
}

/** Локально сконвертировать контекст в формат целевого ИИ-клиента без отправки в сеть. */
export async function runContextTeleport(
  target: TeleportTarget,
  destinationDir?: string,
  copyOnly?: boolean,
): Promise<ContextTeleportResult> {
  if (isTauri()) {
    return await tauriInvoke<ContextTeleportResult>("run_context_teleport", {
      target,
      destinationDir: destinationDir ?? null,
      copyOnly: copyOnly ?? null,
    });
  }
  return mockRunContextTeleport(target, destinationDir, copyOnly);
}

/** Предварительно оценить безопасное восстановление выбранного снапшота по категориям. */
export async function previewBunkerRestore(snapshotId: string): Promise<BunkerRestorePreview> {
  if (isTauri()) {
    return await tauriInvoke<BunkerRestorePreview>("preview_bunker_restore", { snapshotId });
  }
  const categories = buildMockRestoreCategories();
  const files = categories.flatMap((c) => c.files);
  return {
    snapshot_id: snapshotId,
    categories,
    total_files: files.length,
    existing_files: files.filter((f) => f.exists_locally).length,
    skipped_protected_files: 2,
  };
}

/** Выполнить 1-Click Safe Restore выбранных категорий после обязательного создания pre-restore снапшота. */
export async function executeBunkerRestore(
  snapshotId: string,
  categories: BunkerRestoreCategory[],
): Promise<BunkerRestoreResult> {
  if (isTauri()) {
    return await tauriInvoke<BunkerRestoreResult>("execute_bunker_restore", {
      snapshotId,
      categories,
    });
  }
  const selected = new Set(categories.map((c) => c.trim()).filter(Boolean));
  if (selected.size === 0) {
    throw new Error("Выберите хотя бы одну категорию для восстановления.");
  }
  const previewCats = buildMockRestoreCategories().filter((c) => selected.has(c.category));
  const files = previewCats.flatMap((c) => c.files);
  const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 15);
  const safetyId = `auto-pre-restore-${stamp}`;
  return {
    snapshot_id: snapshotId,
    safety_snapshot_id: safetyId,
    safety_snapshot_dir: `~/.zastava/bunker/snapshots/${safetyId}`,
    restored_files: files.length,
    skipped_files: 2,
    merged_json_files: files.filter((f) => f.merges_secrets).length,
    restored_paths: files.map((f) => f.target_path),
  };
}

/** Проверить, нужно ли мягко напомнить о резервном веб-экспорте чатов (локальный Zero-Telemetry анализ). */
export async function checkWebExportNudge(): Promise<WebExportNudge> {
  if (isTauri()) {
    return await tauriInvoke<WebExportNudge>("check_web_export_nudge");
  }
  const hasImported = mockImportedExportPaths.size > 0;
  return {
    should_nudge: !hasImported,
    days_since_export: hasImported ? 0 : null,
    recommended_url: hasImported ? null : "https://claude.ai/settings/data-privacy-controls",
    recommended_provider: hasImported ? null : "claude",
    active_providers: ["claude"],
  };
}

/** Просканировать `Downloads` на свежие (< 48 ч) неимпортированные `data-*.zip` и `conversations*.json`. */
export async function detectDownloadsWebExports(): Promise<DetectedWebExport[]> {
  if (isTauri()) {
    return await tauriInvoke<DetectedWebExport[]>("detect_downloads_web_exports");
  }
  const now = Math.floor(Date.now() / 1000);
  const sample: DetectedWebExport[] = [
    {
      path: "~/Downloads/data-2026-12-01.zip",
      file_name: "data-2026-12-01.zip",
      size_bytes: 1_480_000,
      modified_at: now - 7200,
      age_hours: 2,
      kind: "zip",
    },
  ];
  return sample.filter((item) => !mockImportedExportPaths.has(item.path));
}

/** Импортировать найденный экспорт из `Downloads` в Markdown и обновить `Context Teleport` (`RESTORE_PROMPT.md`). */
export async function importDetectedWebExport(
  sourcePath: string,
  teleportTarget?: TeleportTarget,
): Promise<WebExportImportResult> {
  if (isTauri()) {
    return await tauriInvoke<WebExportImportResult>("import_detected_web_export", {
      sourcePath,
      teleportTarget: teleportTarget ?? null,
    });
  }
  const convert = mockConvertWebExport(sourcePath);
  const teleport = mockRunContextTeleport(teleportTarget ?? "universal");
  mockImportedExportPaths.add(sourcePath);
  return { convert, teleport };
}

/** Экспортировать выбранный (или последний) снапшот Бункера в ZIP-архив. */
export async function exportBunkerZip(
  snapshotId?: string,
  outputPath?: string,
): Promise<BunkerZipExportResult> {
  if (isTauri()) {
    return await tauriInvoke<BunkerZipExportResult>("export_bunker_zip", {
      snapshotId: snapshotId ?? null,
      outputPath: outputPath ?? null,
    });
  }
  const latest = mockListBunkerSnapshots()[0];
  const id = snapshotId ?? latest?.id ?? "2026-11-20_053000";
  return {
    zipPath: outputPath ?? `~/Downloads/Zastava_Bunker_${id}.zip`,
    snapshotId: id,
    filesCount: latest?.files_count ?? 12,
    totalBytes: latest?.total_bytes ?? 512_000,
  };
}

export {
  restoreProjectContextBackup,
  teleportProjectContext,
  type BidirectionalTeleportResult,
  type ContextDirection,
  type ProjectRestoreBackupResult,
};
