import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanUnicodeFile,
  disableAgentHook,
  fixAllAgentHygiene,
  fixEnableAllMcp,
  pinAgentEnvironment,
  restoreAgentHygieneBackup,
  scanAgentHygiene,
  setMockAgentHygieneScenario,
  type AgentHygieneReport,
} from "../../utils/api/agentHygiene";
import { activateProToken, clearProToken } from "../../utils/api/pro";
import {
  countFixableIssues,
  describeHookKind,
  describeUnicodeCategory,
  groupFindingsByFile,
  resolveFindingFixHint,
  shouldDefaultDetailsOpen,
} from "./agentHygieneModel";
import { AgentHygieneV4Card } from "./AgentHygieneV4Card";
import { ChecksV4Screen } from "./ChecksV4Screen";

const noop = () => {};

const FORBIDDEN_JARGON = [
  "CVE-2025-59536",
  "Bidi",
  "Zero-Width",
  "MCPoison",
  "SHA-256",
  "tamper_detected",
  "enableAllProjectMcpServers",
  "U+202E",
];

function expectZeroJargon(html: string): void {
  for (const term of FORBIDDEN_JARGON) {
    expect(html).not.toContain(term);
  }
}

function makeHygieneReport(over: Partial<AgentHygieneReport> = {}): AgentHygieneReport {
  return {
    checkedAt: 1_765_000_000,
    proAllowed: false,
    overallStatus: "ok",
    scannedProjectDirs: ["~/projects/zastava"],
    hookFindings: [],
    unicodeFindings: [],
    pinVerifications: [],
    discoveredPinTargets: ["~/.claude/settings.json", "~/.mcp.json"],
    pinsCount: 0,
    tamperDetected: false,
    alertDispatched: false,
    summary: "Всё в порядке: мешающих скриптов и скрытых символов не найдено.",
    ...over,
  };
}

describe("F4: AgentHygieneV4Card (Zero-Jargon, 1-клик исправления и откат)", () => {
  afterEach(async () => {
    setMockAgentHygieneScenario("clean");
    await clearProToken();
  });

  it("в Free-режиме использует 100% Zero-Jargon копирайт, бейдж «Защита» и не склеивает пути", () => {
    const html = renderToStaticMarkup(
      createElement(AgentHygieneV4Card, {
        initialReport: makeHygieneReport({ proAllowed: false }),
      }),
    );
    expect(html).toContain("Защита настроек ИИ");
    expect(html).toContain("Скрипты и настройки запуска ИИ");
    expect(html).toContain("Скрытые невидимые символы в правилах");
    expect(html).toContain("Защита файлов настроек от подмены");
    expect(html).toContain("Найдено конфигов: 2");
    expect(html).not.toContain("~/.claude/settings.json, ~/.mcp.json");
    expect(html).toContain("Показать файлы (2)");
    expect(html).toContain(">Защита<");
    expect(html).not.toContain("Включить защиту файлов");
    expectZeroJargon(html);
  });

  it("показывает 1-клик кнопки исправления, общую кнопку «Исправить всё безопасно (1 клик)» и без жаргона", () => {
    const html = renderToStaticMarkup(
      createElement(AgentHygieneV4Card, {
        initialReport: makeHygieneReport({
          overallStatus: "critical",
          hookFindings: [
            {
              id: "hook-1",
              path: "~/.claude/hooks/check-vpn.sh",
              scope: "global",
              kind: "vpn_blocker_hook",
              severity: "critical",
              title: "Скрипт конфликтует с сетью или VPN: check-vpn.sh",
              summary: "Скрипт мешает подключению и завершает сессию.",
              matchedPattern: "HTTP_PROXY",
              cve: "CVE-2025-59536",
              canDisable: true,
              canFix: true,
              fixAction: "disable_hook",
              commandPreview: "if ! scutil --nc list | grep -q Connected; then exit 1; fi",
              fixHint: "Отключите скрипт, чтобы он не срывал вход.",
            },
            {
              id: "mcp-1",
              path: "/Users/putiniye/local-projects/nomad-nocode-vibecoding-portfolio/.claude/settings.local.json",
              scope: "project",
              kind: "cve_2025_59536_enable_all_mcp",
              severity: "critical",
              title: "Автозапуск всех внешних инструментов проекта",
              summary: "Инструменты запускаются автоматически без подтверждения.",
              commandPreview: "Автозапуск всех инструментов проекта: включён",
              cve: "CVE-2025-59536",
              canDisable: false,
              canFix: true,
              fixAction: "fix_enable_all_mcp",
            },
          ],
          unicodeFindings: [
            {
              id: "uni-1",
              path: "CLAUDE.md",
              scope: "project",
              line: 12,
              column: 4,
              codepoint: "U+202E",
              category: "bidi_override",
              severity: "critical",
              description: "Невидимый символ направления текста (строка 12, позиция 4).",
              canFix: true,
              fixAction: "clean_unicode",
            },
          ],
        }),
      }),
    );

    expect(html).toContain("Исправить всё безопасно (1 клик)");
    expect(html).toContain("Резервная копия сохранится · можно вернуть в 1 клик");
    expect(html).toContain("Отключить скрипт");
    expect(html).toContain("Отключить автозапуск");
    expect(html).toContain("Очистить файл");
    expect(html).toContain("Автозапуск всех внешних инструментов включён");
    expect(html).toContain("Инструменты из папки проекта запускаются без вашего подтверждения — отключите автозапуск для безопасности.");
    expect(html).toContain("Невидимый символ направления текста");
    expect(html).toContain("строка 12:4");
    expect(html).toContain("1 риск");
    expect(html).toContain("nomad-nocode-vibecoding-portfolio/.claude/settings.local.json");
    expect(html).toContain('title="/Users/putiniye/local-projects/nomad-nocode-vibecoding-portfolio/.claude/settings.local.json"');
    expect(html).toContain("Проект");
    expect(html).not.toContain("1 · проект");
    expect(html).not.toContain("Риск автозапуска");
    expect(html).not.toContain("Что это и что сделать:");
    expect(html).not.toContain("zs-hygiene__finding--critical");
    expect(html).not.toContain("zs-hygiene__tags");
    expect(html).not.toContain("zs-hygiene__meta-flag");
    expectZeroJargon(html);
  });

  it("Info-находки (project_hook_review, unrestricted_bash_tool) не красят карточку и скрыты в «Для справки»", () => {
    const html = renderToStaticMarkup(
      createElement(AgentHygieneV4Card, {
        initialReport: makeHygieneReport({
          overallStatus: "ok",
          hookFindings: [
            {
              id: "proj-1",
              path: "~/projects/zastava/.claude/settings.json",
              scope: "project",
              kind: "project_hook_review",
              severity: "info",
              title: "Команда запуска проекта (PostToolUse)",
              summary: "Для знакомых проектов это нормально.",
              canDisable: false,
              canFix: false,
              commandPreview: "pnpm lint:hex",
            },
            {
              id: "perm-1",
              path: "~/projects/zastava/.claude/settings.json",
              scope: "project",
              kind: "unrestricted_bash_tool",
              severity: "info",
              title: "Разрешены любые команды терминала без запроса",
              summary: "ИИ может запускать команды без подтверждения.",
              canDisable: false,
              canFix: false,
              commandPreview: "Bash(*)",
            },
          ],
        }),
      }),
    );

    expect(html).toContain("Всё в порядке");
    expect(html).toContain("Для справки (2)");
    expect(html).toContain('data-testid="hygiene-info-group"');
    expect(html).not.toContain("za-collapse--open");
    expect(html).not.toContain("Исправить всё безопасно");
    expectZeroJargon(html);
  });

  it("в Pro-режиме при изменении файлов показывает понятный баннер и кнопку «Это я изменил · обновить защиту»", () => {
    const html = renderToStaticMarkup(
      createElement(AgentHygieneV4Card, {
        initialReport: makeHygieneReport({
          proAllowed: true,
          overallStatus: "critical",
          pinsCount: 1,
          tamperDetected: true,
          pinVerifications: [
            {
              path: "~/.mcp.json",
              expectedSha256: "aaa",
              actualSha256: "bbb",
              pinnedAt: 1_765_000_000,
              status: "modified",
              tamperDetected: true,
              riskLabel: "Изменён без подтверждения",
              message: "Файл настроек изменился с момента последней фиксации защиты.",
            },
          ],
        }),
      }),
    );

    expect(html).toContain("Файл настроек изменился без подтверждения");
    expect(html).toContain("Это я изменил · обновить защиту");
    expect(html).toContain("Файл изменён");
    expectZeroJargon(html);
  });

  it("ChecksV4Screen содержит карточку «Защита настроек ИИ»", () => {
    const html = renderToStaticMarkup(
      createElement(ChecksV4Screen, {
        report: null,
        partial: null,
        auditError: null,
        startupPending: false,
        provider: "anthropic",
        state: null,
        rechecking: false,
        showCoverage: false,
        onToast: noop,
        onNavigateToGuide: noop,
        onSimulate: noop,
        onPinCurrentIp: noop,
        onSyncTimezone: noop,
        onOpenCrashTest: noop,
        onRecheck: noop,
      }),
    );
    expect(html).toContain('data-testid="agent-hygiene-card"');
    expect(html).toContain("Защита настроек ИИ");
  });

  it("модель группирует находки, подсчитывает чинимые проблемы и форматирует без жаргона", () => {
    const groups = groupFindingsByFile([
      {
        id: "1",
        path: "~/.claude/settings.json",
        scope: "global",
        kind: "unrestricted_bash_tool",
        severity: "info",
        title: "Свободный терминал",
        summary: "s1",
        canDisable: false,
      },
      {
        id: "2",
        path: "~/.claude/settings.json",
        scope: "global",
        kind: "cve_2025_59536_enable_all_mcp",
        severity: "critical",
        title: "Автозапуск",
        summary: "s2",
        canDisable: false,
        canFix: true,
        fixAction: "fix_enable_all_mcp",
      },
    ]);
    expect(groups).toHaveLength(1);
    expect(groups[0]?.worstSeverity).toBe("critical");
    expect(describeHookKind("project_hook_review")).toBe("Инфо");
    expect(describeHookKind("cve_2025_59536_enable_all_mcp")).toBe("Риск автозапуска");
    expect(describeUnicodeCategory("bidi_override")).toBe("Невидимый символ направления текста");
    expect(resolveFindingFixHint(groups[0]!.findings[0]!)).toContain("~/.claude/settings.json");

    expect(countFixableIssues(groups[0]!.findings, [])).toBe(1);
    expect(shouldDefaultDetailsOpen([], [])).toBe(false);
    expect(shouldDefaultDetailsOpen([groups[0]!.findings[0]!], [])).toBe(false);
    expect(shouldDefaultDetailsOpen([groups[0]!.findings[1]!], [])).toBe(true);
  });

  it("браузерный мок поддерживает 1-клик фиксы, fixAllAgentHygiene, полный откат и обновление защиты", async () => {
    const clean = await scanAgentHygiene();
    expect(clean.overallStatus).toBe("ok");

    setMockAgentHygieneScenario("findings");
    const withFindings = await scanAgentHygiene();
    expect(withFindings.overallStatus).toBe("critical");
    expect(withFindings.hookFindings.length).toBeGreaterThanOrEqual(4);
    expect(withFindings.unicodeFindings).toHaveLength(1);

    // Одиночный фикс enableAllMcp + откат
    const mcpFinding = withFindings.hookFindings.find((f) => f.kind === "cve_2025_59536_enable_all_mcp")!;
    const mcpFixed = await fixEnableAllMcp(mcpFinding.path);
    expect(mcpFixed.changed).toBe(true);
    let after = await scanAgentHygiene();
    expect(after.hookFindings.some((f) => f.kind === "cve_2025_59536_enable_all_mcp")).toBe(false);
    await restoreAgentHygieneBackup(mcpFixed.backupId!);
    after = await scanAgentHygiene();
    expect(after.hookFindings.some((f) => f.kind === "cve_2025_59536_enable_all_mcp")).toBe(true);

    // Одиночная очистка Unicode + откат
    const uni = withFindings.unicodeFindings[0]!;
    const uniClean = await cleanUnicodeFile(uni.path);
    expect(uniClean.changed).toBe(true);
    after = await scanAgentHygiene();
    expect(after.unicodeFindings).toHaveLength(0);
    await restoreAgentHygieneBackup(uniClean.backupId!);
    after = await scanAgentHygiene();
    expect(after.unicodeFindings).toHaveLength(1);

    // Отключение хука + откат
    const hookTarget = withFindings.hookFindings.find((f) => f.canDisable)!;
    const disabled = await disableAgentHook(hookTarget.path);
    expect(disabled.backupId).toBeTruthy();
    await restoreAgentHygieneBackup(disabled.backupId!);

    // Исправить всё безопасно (1 клик) -> остаётся только Info (overallStatus === "ok") -> откат
    const allRes = await fixAllAgentHygiene();
    expect(allRes.fixedCount).toBe(3);
    expect(allRes.backupIds).toHaveLength(3);
    const afterAll = await scanAgentHygiene();
    expect(afterAll.overallStatus).toBe("ok");
    expect(afterAll.unicodeFindings).toHaveLength(0);
    expect(afterAll.hookFindings.every((f) => f.severity === "info")).toBe(true);

    for (const id of allRes.backupIds) {
      await restoreAgentHygieneBackup(id);
    }
    const restored = await scanAgentHygiene();
    expect(restored.overallStatus).toBe("critical");
    expect(restored.unicodeFindings).toHaveLength(1);

    // Сценарий tamper -> «Это я изменил · обновить защиту»
    setMockAgentHygieneScenario("tamper");
    await activateProToken("ZSTV-PRO-9999-8888");
    const tampered = await scanAgentHygiene();
    expect(tampered.tamperDetected).toBe(true);
    await pinAgentEnvironment();
    const resolved = await scanAgentHygiene();
    expect(resolved.tamperDetected).toBe(false);
  });
});
