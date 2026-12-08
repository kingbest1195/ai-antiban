import type { BunkerSettings } from "./state";

export type { BunkerSettings };

export type BunkerSourceKind =
  | "claude_code"
  | "claude_desktop"
  | "cursor"
  | "codex"
  | "antigravity"
  | "vscode"
  | "web_export"
  | (string & {});

export type BunkerTrigger = "auto" | "manual" | "emergency" | "auto-pre-restore" | (string & {});

export type BunkerRestoreCategory =
  | "claude_code"
  | "codex"
  | "antigravity"
  | "cursor"
  | "vscode"
  | (string & {});

export interface BunkerSourceSummary {
  kind: BunkerSourceKind;
  available: boolean;
  label: string;
  path_hint: string | null;
  items_count: number;
  total_bytes: number;
}

export interface BunkerSnapshotMeta {
  id: string;
  created_at: number;
  snapshot_dir: string;
  total_bytes: number;
  files_count: number;
  sources: BunkerSourceKind[];
  has_restore_prompt: boolean;
  trigger: BunkerTrigger;
}

export interface BunkerStatus {
  settings: BunkerSettings;
  bunker_dir: string;
  snapshots_count: number;
  total_snapshots_bytes: number;
  latest_snapshot: BunkerSnapshotMeta | null;
  sources: BunkerSourceSummary[];
  has_any_local_data: boolean;
}

export interface BunkerBackupResult {
  snapshot: BunkerSnapshotMeta;
  restore_prompt_path: string;
  exported_copy_dir: string | null;
  pruned_snapshots: number;
}

export interface WebExportConvertResult {
  source_path: string;
  detected_provider: "claude" | "chatgpt" | "unknown" | (string & {});
  output_dir: string;
  markdown_files: string[];
  conversations_count: number;
  restore_prompt_path: string;
  restore_prompt_preview: string;
}

export interface BunkerSettingsPatch {
  auto_backup_enabled?: boolean;
  interval_hours?: number;
  retention_count?: number;
  max_total_mb?: number;
}

export type TeleportTarget =
  | "gemini_antigravity"
  | "cursor"
  | "chatgpt"
  | "universal";

export interface ContextTeleportResult {
  target: TeleportTarget;
  outputDir: string;
  sourcesUsed: string[];
  secretsRedactedCount: number;
  primaryPasteText: string;
  filesWritten: string[];
}

export interface RestoreFilePreview {
  category: BunkerRestoreCategory;
  snapshot_rel_path: string;
  target_path: string;
  exists_locally: boolean;
  snapshot_bytes: number;
  local_bytes: number | null;
  merges_secrets: boolean;
  diff_summary: string;
}

export interface RestoreCategoryPreview {
  category: BunkerRestoreCategory;
  label: string;
  files_count: number;
  existing_count: number;
  total_bytes: number;
  files: RestoreFilePreview[];
}

export interface BunkerRestorePreview {
  snapshot_id: string;
  categories: RestoreCategoryPreview[];
  total_files: number;
  existing_files: number;
  skipped_protected_files: number;
}

export interface BunkerRestoreResult {
  snapshot_id: string;
  safety_snapshot_id: string;
  safety_snapshot_dir: string;
  restored_files: number;
  skipped_files: number;
  merged_json_files: number;
  restored_paths: string[];
}

export interface WebExportNudge {
  should_nudge: boolean;
  days_since_export: number | null;
  recommended_url: string | null;
  recommended_provider: string | null;
  active_providers: string[];
}

export interface DetectedWebExport {
  path: string;
  file_name: string;
  size_bytes: number;
  modified_at: number;
  age_hours: number;
  kind: "zip" | "json" | (string & {});
}

export interface WebExportImportResult {
  convert: WebExportConvertResult;
  teleport: ContextTeleportResult;
}

export interface BunkerZipExportResult {
  zipPath: string;
  snapshotId: string;
  filesCount: number;
  totalBytes: number;
}

export type ContextDirection = "claude_to_agents" | "agents_to_claude";

export interface BidirectionalTeleportResult {
  direction: ContextDirection;
  primaryMarkdown: string;
  secretsRedactedCount: number;
  sourcesUsed: string[];
  filesWritten: string[];
  backupFiles: string[];
  projectDir: string | null;
}

export interface ProjectRestoreBackupResult {
  projectDir: string;
  restoredFiles: string[];
}
