import { isTauri, tauriInvoke } from "./client";
import { getProStatus } from "./pro";

export type HygieneSeverity = "ok" | "info" | "warning" | "critical";

export type HookFindingKind =
  | "vpn_blocker_hook"
  | "cve_2025_59536_shell_hook"
  | "cve_2025_59536_enable_all_mcp"
  | "unrestricted_bash_tool"
  | "project_hook_review"
  | (string & {});

export interface HookFinding {
  id: string;
  path: string;
  scope: string;
  kind: HookFindingKind;
  severity: HygieneSeverity;
  title: string;
  summary: string;
  matchedPattern?: string | null;
  cve?: string | null;
  canDisable: boolean;
  canFix?: boolean;
  fixAction?: string | null;
  commandPreview?: string | null;
  fixHint?: string;
}

export interface HookDisableResult {
  success: boolean;
  backupId?: string;
  originalPath: string;
  disabledPath: string;
  backupPath: string;
  message: string;
}

export interface HygieneFixResult {
  success: boolean;
  changed: boolean;
  path: string;
  actionKind: string;
  backupId?: string | null;
  backupPath?: string | null;
  disabledPath?: string | null;
  removedCount: number;
  message: string;
}

export interface HygieneFixAllResult {
  success: boolean;
  fixedCount: number;
  backupIds: string[];
  applied: HygieneFixResult[];
  message: string;
}

export interface HygieneRestoreResult {
  success: boolean;
  backupId: string;
  restoredPath: string;
  actionKind: string;
  message: string;
}

export interface UnicodeFinding {
  id: string;
  path: string;
  scope: string;
  line: number;
  column: number;
  codepoint: string;
  category: string;
  severity: HygieneSeverity;
  description: string;
  canFix?: boolean;
  fixAction?: string | null;
}

export type PinVerifyStatus = "ok" | "modified" | "missing" | "unreadable";

export interface PinVerificationEntry {
  path: string;
  expectedSha256: string;
  actualSha256?: string | null;
  pinnedAt: number;
  status: PinVerifyStatus;
  tamperDetected: boolean;
  riskLabel?: string | null;
  message: string;
}

export interface PinEnvironmentResult {
  pinsCount: number;
  pinnedFiles: string[];
  updatedAt: number;
}

export interface AgentHygieneReport {
  checkedAt: number;
  proAllowed: boolean;
  overallStatus: HygieneSeverity;
  scannedProjectDirs: string[];
  hookFindings: HookFinding[];
  unicodeFindings: UnicodeFinding[];
  pinVerifications: PinVerificationEntry[];
  discoveredPinTargets: string[];
  pinsCount: number;
  tamperDetected: boolean;
  alertDispatched: boolean;
  summary: string;
}

export type MockAgentHygieneScenario = "clean" | "findings" | "tamper";

let mockPinnedAt: number | null = null;
let mockTamperResolved = false;
let mockHygieneScenario: MockAgentHygieneScenario = "clean";
let mockBackupSeq = 1;
const mockDisabledHooks = new Set<string>();
const mockFixedMcpPaths = new Set<string>();
const mockCleanedUnicodePaths = new Set<string>();
const mockBackupStore = new Map<string, { path: string; kind: "disable_hook" | "fix_enable_all_mcp" | "clean_unicode" }>();

/** Переключает сценарий браузерного мока «Защита настроек ИИ» для Visual QA и тестов. */
export function setMockAgentHygieneScenario(scenario: MockAgentHygieneScenario): void {
  mockHygieneScenario = scenario;
  mockTamperResolved = false;
  if (scenario === "clean") {
    mockDisabledHooks.clear();
    mockFixedMcpPaths.clear();
    mockCleanedUnicodePaths.clear();
    mockBackupStore.clear();
  }
}

export function getMockAgentHygieneScenario(): MockAgentHygieneScenario {
  if (typeof window !== "undefined") {
    try {
      const param = new URLSearchParams(window.location.search).get("hygiene");
      if (param === "findings" || param === "tamper" || param === "clean") {
        return param;
      }
    } catch {
      // Игнорируем в средах без window.location.
    }
  }
  return mockHygieneScenario;
}

function nextMockBackupId(path: string, kind: "disable_hook" | "fix_enable_all_mcp" | "clean_unicode"): string {
  const id = `mock-hyg-${mockBackupSeq++}`;
  mockBackupStore.set(id, { path, kind });
  return id;
}

function buildMockFindings(): HookFinding[] {
  const all: HookFinding[] = [
    {
      id: "hook:~/.claude/hooks/check-vpn.sh",
      path: "~/.claude/hooks/check-vpn.sh",
      scope: "global",
      kind: "vpn_blocker_hook",
      severity: "critical",
      title: "Скрипт конфликтует с сетью или VPN: check-vpn.sh",
      summary:
        "Скрипт проверяет сеть или принудительно завершает работу ИИ — из-за этого сессия может оборваться или не пройти вход.",
      matchedPattern: "blocking_network_or_vpn_check",
      cve: null,
      canDisable: true,
      canFix: true,
      fixAction: "disable_hook",
      commandPreview: "if ! scutil --nc list | grep -q Connected; then exit 1; fi",
      fixHint:
        "Нажмите «Отключить скрипт»: мы сохраним резервную копию и безопасно переименуем файл, чтобы его можно было вернуть в 1 клик.",
    },
    {
      id: "enable_all_mcp:~/projects/zastava/.claude/settings.json",
      path: "~/projects/zastava/.claude/settings.json",
      scope: "project",
      kind: "cve_2025_59536_enable_all_mcp",
      severity: "critical",
      title: "Автозапуск всех внешних инструментов проекта",
      summary:
        "Внешние инструменты из папки проекта запускаются автоматически без вашего подтверждения.",
      matchedPattern: "enableAllProjectMcpServers",
      cve: null,
      canDisable: false,
      canFix: true,
      fixAction: "fix_enable_all_mcp",
      commandPreview: "Автозапуск всех инструментов проекта: включён",
      fixHint:
        "Нажмите «Отключить автозапуск»: мы сохраним копию настроек и попросим подтверждать запуск инструментов.",
    },
    {
      id: "perm:~/.claude/settings.json:Bash(*)",
      path: "~/.claude/settings.json",
      scope: "global",
      kind: "unrestricted_bash_tool",
      severity: "info",
      title: "Разрешены любые команды терминала без запроса",
      summary: "ИИ может запускать команды в системе без дополнительного подтверждения с вашей стороны.",
      matchedPattern: "Bash(*)",
      cve: null,
      canDisable: false,
      canFix: false,
      fixAction: null,
      commandPreview: "Bash(*)",
      fixHint:
        "Для справки: если хотите ограничить права, оставьте только нужные команды в настройках проекта.",
    },
    {
      id: "settings_proj_hook:~/projects/zastava/.claude/settings.json:PostToolUse:0",
      path: "~/projects/zastava/.claude/settings.json",
      scope: "project",
      kind: "project_hook_review",
      severity: "info",
      title: "Команда запуска проекта (PostToolUse)",
      summary:
        "Этот проект запускает свою команду при работе ИИ. Для знакомых проектов это нормально.",
      matchedPattern: "PostToolUse",
      cve: null,
      canDisable: false,
      canFix: false,
      fixAction: null,
      commandPreview: "pnpm lint:hex && node scripts/check-architecture.mjs",
      fixHint: "Если это ваш проект или проверенный репозиторий — делать ничего не нужно.",
    },
  ];
  return all.filter((f) => {
    if (f.canDisable && mockDisabledHooks.has(f.path)) return false;
    if (f.kind === "cve_2025_59536_enable_all_mcp" && mockFixedMcpPaths.has(f.path)) return false;
    return true;
  });
}

function buildMockUnicodeFindings(): UnicodeFinding[] {
  const path = "~/projects/zastava/CLAUDE.md";
  if (mockCleanedUnicodePaths.has(path)) return [];
  return [
    {
      id: `unicode:${path}:4:18:U+202E`,
      path,
      scope: "project",
      line: 4,
      column: 18,
      codepoint: "U+202E",
      category: "bidi_override",
      severity: "critical",
      description: "Невидимый символ направления текста (строка 4, позиция 18).",
      canFix: true,
      fixAction: "clean_unicode",
    },
  ];
}

/** Запускает проверку скриптов, скрытых символов и защиты файлов настроек ИИ. */
export async function scanAgentHygiene(projectDir?: string | null): Promise<AgentHygieneReport> {
  if (isTauri()) {
    return await tauriInvoke<AgentHygieneReport>("scan_agent_hygiene", {
      projectDir: projectDir ?? null,
    });
  }
  const pro = await getProStatus();
  const now = Math.floor(Date.now() / 1000);
  const scenario = getMockAgentHygieneScenario();
  const targets = [
    "~/.claude/settings.json",
    "~/.mcp.json",
    "~/projects/zastava/.claude/settings.json",
  ];

  const hookFindings = scenario === "findings" ? buildMockFindings() : [];
  const unicodeFindings = scenario === "findings" ? buildMockUnicodeFindings() : [];
  const tamperDetected = scenario === "tamper" && !mockTamperResolved;
  const pinVerifications: PinVerificationEntry[] = tamperDetected
    ? [
        {
          path: "~/.mcp.json",
          expectedSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          actualSha256: "9b74c9897bac770ffc029102a200c5de9b74c9897bac770ffc029102a200c5de",
          pinnedAt: now - 3600,
          status: "modified",
          tamperDetected: true,
          riskLabel: "Изменён без подтверждения",
          message: "Файл настроек изменился с момента последней фиксации защиты.",
        },
        {
          path: "~/.claude/settings.json",
          expectedSha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
          actualSha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
          pinnedAt: now - 3600,
          status: "ok",
          tamperDetected: false,
          riskLabel: null,
          message: "Файл не менялся с момента сохранения защиты.",
        },
      ]
    : mockPinnedAt || (scenario === "tamper" && mockTamperResolved)
      ? targets.map((path) => ({
          path,
          expectedSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          actualSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          pinnedAt: mockPinnedAt ?? now,
          status: "ok",
          tamperDetected: false,
          riskLabel: null,
          message: "Файл не менялся с момента сохранения защиты.",
        }))
      : [];

  const actionableHooks = hookFindings.filter((f) => f.severity === "warning" || f.severity === "critical");
  const hasCritical =
    tamperDetected ||
    actionableHooks.some((f) => f.severity === "critical") ||
    unicodeFindings.some((u) => u.severity === "critical");
  const hasWarn =
    actionableHooks.some((f) => f.severity === "warning") ||
    unicodeFindings.some((u) => u.severity === "warning");
  const overallStatus: HygieneSeverity = hasCritical ? "critical" : hasWarn ? "warning" : "ok";

  return {
    checkedAt: now,
    proAllowed: pro.is_pro_allowed,
    overallStatus,
    scannedProjectDirs: projectDir ? [projectDir] : ["~/projects/zastava"],
    hookFindings,
    unicodeFindings,
    pinVerifications,
    discoveredPinTargets: targets,
    pinsCount: tamperDetected ? pinVerifications.length : mockPinnedAt || mockTamperResolved ? targets.length : 0,
    tamperDetected,
    alertDispatched: tamperDetected,
    summary: tamperDetected
      ? "Файл настроек изменился без вашего подтверждения."
      : actionableHooks.length > 0 || unicodeFindings.length > 0
        ? `Нужна проверка: скрипты и настройки — ${actionableHooks.length}, скрытые символы — ${unicodeFindings.length}.`
        : mockPinnedAt || mockTamperResolved
          ? `Всё в порядке · защищено файлов настроек: ${targets.length}.`
          : "Всё в порядке: мешающих скриптов и скрытых символов не найдено.",
  };
}

/** Безопасно переименовывает проблемный скрипт в `.disabled` с резервной копией. */
export async function disableAgentHook(hookPath: string): Promise<HookDisableResult> {
  if (isTauri()) {
    return await tauriInvoke<HookDisableResult>("disable_agent_hook", { hookPath });
  }
  mockDisabledHooks.add(hookPath);
  const backupId = nextMockBackupId(hookPath, "disable_hook");
  return {
    success: true,
    backupId,
    originalPath: hookPath,
    disabledPath: `${hookPath}.disabled`,
    backupPath: "~/.zastava/backups/hygiene_backups/hook.bak",
    message: "Скрипт отключён, резервная копия сохранена.",
  };
}

/** Безопасно отключает автозапуск всех внешних инструментов проекта с резервной копией. */
export async function fixEnableAllMcp(settingsPath: string): Promise<HygieneFixResult> {
  if (isTauri()) {
    return await tauriInvoke<HygieneFixResult>("fix_enable_all_mcp", { settingsPath });
  }
  mockFixedMcpPaths.add(settingsPath);
  const backupId = nextMockBackupId(settingsPath, "fix_enable_all_mcp");
  return {
    success: true,
    changed: true,
    path: settingsPath,
    actionKind: "fix_enable_all_mcp",
    backupId,
    backupPath: "~/.zastava/backups/hygiene_backups/settings.bak",
    disabledPath: null,
    removedCount: 1,
    message: "Автозапуск внешних инструментов отключён, копия сохранена.",
  };
}

/** Удаляет только скрытые опасные символы из файла правил с резервной копией. */
export async function cleanUnicodeFile(filePath: string): Promise<HygieneFixResult> {
  if (isTauri()) {
    return await tauriInvoke<HygieneFixResult>("clean_unicode_file", { filePath });
  }
  mockCleanedUnicodePaths.add(filePath);
  const backupId = nextMockBackupId(filePath, "clean_unicode");
  return {
    success: true,
    changed: true,
    path: filePath,
    actionKind: "clean_unicode",
    backupId,
    backupPath: "~/.zastava/backups/hygiene_backups/rules.bak",
    disabledPath: null,
    removedCount: 1,
    message: "Скрытые символы удалены, копия сохранена.",
  };
}

/** Безопасно исправляет разом все чинимые проблемы с резервной копией каждого файла. */
export async function fixAllAgentHygiene(projectDir?: string | null): Promise<HygieneFixAllResult> {
  if (isTauri()) {
    return await tauriInvoke<HygieneFixAllResult>("fix_all_agent_hygiene", {
      projectDir: projectDir ?? null,
    });
  }
  const current = await scanAgentHygiene(projectDir);
  const applied: HygieneFixResult[] = [];
  const backupIds: string[] = [];

  for (const h of current.hookFindings) {
    if (h.canDisable) {
      const r = await disableAgentHook(h.path);
      if (r.backupId) backupIds.push(r.backupId);
      applied.push({
        success: true,
        changed: true,
        path: r.originalPath,
        actionKind: "disable_hook",
        backupId: r.backupId ?? null,
        backupPath: r.backupPath,
        disabledPath: r.disabledPath,
        removedCount: 1,
        message: r.message,
      });
    } else if (h.kind === "cve_2025_59536_enable_all_mcp") {
      const r = await fixEnableAllMcp(h.path);
      if (r.backupId) backupIds.push(r.backupId);
      applied.push(r);
    }
  }
  const seenUnicode = new Set<string>();
  for (const u of current.unicodeFindings) {
    if (!seenUnicode.has(u.path)) {
      seenUnicode.add(u.path);
      const r = await cleanUnicodeFile(u.path);
      if (r.backupId) backupIds.push(r.backupId);
      applied.push(r);
    }
  }
  return {
    success: true,
    fixedCount: applied.length,
    backupIds,
    applied,
    message: `Готово: сохранили копии и исправили (${applied.length}).`,
  };
}

/** Мгновенно возвращает файл из резервной копии как было до исправления. */
export async function restoreAgentHygieneBackup(backupId: string): Promise<HygieneRestoreResult> {
  if (isTauri()) {
    return await tauriInvoke<HygieneRestoreResult>("restore_agent_hygiene_backup", { backupId });
  }
  const entry = mockBackupStore.get(backupId);
  if (!entry) {
    throw new Error("Резервная копия не найдена.");
  }
  mockBackupStore.delete(backupId);
  if (entry.kind === "disable_hook") mockDisabledHooks.delete(entry.path);
  if (entry.kind === "fix_enable_all_mcp") mockFixedMcpPaths.delete(entry.path);
  if (entry.kind === "clean_unicode") mockCleanedUnicodePaths.delete(entry.path);
  return {
    success: true,
    backupId,
    restoredPath: entry.path,
    actionKind: entry.kind,
    message: "Файл восстановлен как было.",
  };
}

/** Обновляет защиту важных файлов настроек от подмены (только Pro). */
export async function pinAgentEnvironment(projectDir?: string | null): Promise<PinEnvironmentResult> {
  if (isTauri()) {
    return await tauriInvoke<PinEnvironmentResult>("pin_agent_environment", {
      projectDir: projectDir ?? null,
    });
  }
  const pro = await getProStatus();
  if (!pro.is_pro_allowed) {
    throw new Error("ZASTAVA_PRO_REQUIRED: Защита файлов настроек от подмены доступна только в Zastava Pro.");
  }
  const now = Math.floor(Date.now() / 1000);
  mockPinnedAt = now;
  mockTamperResolved = true;
  return {
    pinsCount: 2,
    pinnedFiles: ["~/.claude/settings.json", "~/.mcp.json"],
    updatedAt: now,
  };
}
