import type {
  AgentHygieneReport,
  HookFinding,
  HygieneSeverity,
  PinVerificationEntry,
  UnicodeFinding,
} from "../../utils/api/agentHygiene";

export const HYGIENE_TRUSTED_STORAGE_KEY = "zastava.agentHygiene.trusted.v1";

export interface HookFindingGroup {
  sourcePath: string;
  scope: string;
  worstSeverity: HygieneSeverity;
  findings: HookFinding[];
}

const SEVERITY_RANK: Record<HygieneSeverity, number> = {
  ok: 0,
  info: 1,
  warning: 2,
  critical: 3,
};

/** Читает список локально скрытых (доверенных) предупреждений из localStorage. */
export function loadTrustedFindingIds(): string[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(HYGIENE_TRUSTED_STORAGE_KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/** Сохраняет список локально скрытых предупреждений в localStorage. */
export function saveTrustedFindingIds(ids: readonly string[]): void {
  if (typeof window === "undefined") return;
  try {
    if (ids.length === 0) {
      window.localStorage.removeItem(HYGIENE_TRUSTED_STORAGE_KEY);
    } else {
      window.localStorage.setItem(HYGIENE_TRUSTED_STORAGE_KEY, JSON.stringify([...new Set(ids)]));
    }
  } catch {
    // Игнорируем в приватном режиме или без DOM storage.
  }
}

/** Группирует находки по файлу-источнику с сохранением порядка и max severity. */
export function groupFindingsByFile(findings: readonly HookFinding[]): HookFindingGroup[] {
  const byPath = new Map<string, HookFindingGroup>();
  for (const item of findings) {
    const key = item.path.trim() || item.scope || "unknown";
    const existing = byPath.get(key);
    if (!existing) {
      byPath.set(key, {
        sourcePath: key,
        scope: item.scope,
        worstSeverity: item.severity,
        findings: [item],
      });
    } else {
      existing.findings.push(item);
      if (SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.worstSeverity]) {
        existing.worstSeverity = item.severity;
      }
    }
  }
  return [...byPath.values()];
}

/** Человекопонятная метка типа находки без технического жаргона. */
export function describeHookKind(kind: string): string {
  switch (kind) {
    case "vpn_blocker_hook":
      return "Конфликт сети";
    case "cve_2025_59536_shell_hook":
      return "Опасный запуск";
    case "cve_2025_59536_enable_all_mcp":
      return "Риск автозапуска";
    case "unrestricted_bash_tool":
      return "Совет";
    case "project_hook_review":
      return "Инфо";
    default:
      return "Для справки";
  }
}

/** Человекопонятное название скрытого символа без технических кодов. */
export function describeUnicodeCategory(category: string): string {
  const lower = category.toLowerCase();
  if (lower.includes("bidi")) return "Невидимый символ направления текста";
  if (lower.includes("zero_width") || lower.includes("zero-width")) return "Невидимый пустой символ";
  if (lower.includes("bom")) return "Служебный символ в середине текста";
  return "Скрытый невидимый символ";
}

/** Возвращает true, если находку можно исправить в 1 клик с авто-бэкапом. */
export function isHookFixable(finding: HookFinding): boolean {
  return Boolean(
    finding.canFix ||
      finding.canDisable ||
      finding.kind === "cve_2025_59536_enable_all_mcp",
  );
}

/** Считает количество уникальных проблем, которые можно исправить в 1 клик. */
export function countFixableIssues(
  hookFindings: readonly HookFinding[],
  unicodeFindings: readonly UnicodeFinding[],
): number {
  const fixTargets = new Set<string>();
  for (const h of hookFindings) {
    if (isHookFixable(h)) {
      fixTargets.add(`${h.fixAction ?? h.kind}:${h.path}`);
    }
  }
  for (const u of unicodeFindings) {
    fixTargets.add(`clean_unicode:${u.path}`);
  }
  return fixTargets.size;
}

/** Разделяет находки на требующие внимания (warning/critical) и спокойные справки (info). */
export function splitActionableAndInfoHooks(hookFindings: readonly HookFinding[]): {
  actionable: HookFinding[];
  info: HookFinding[];
} {
  const actionable: HookFinding[] = [];
  const info: HookFinding[] = [];
  for (const f of hookFindings) {
    if (f.severity === "info" || f.severity === "ok") {
      info.push(f);
    } else {
      actionable.push(f);
    }
  }
  return { actionable, info };
}

/** Возвращает конкретную подсказку «Что это и что сделать» простыми словами. */
export function resolveFindingFixHint(finding: HookFinding): string {
  const explicit = finding.fixHint?.trim();
  if (explicit) return explicit;
  if (finding.canDisable) {
    return `Нажмите «Отключить скрипт» — Застава сохранит резервную копию файла ${finding.path} и отключит его.`;
  }
  if (finding.kind === "cve_2025_59536_enable_all_mcp") {
    return `Нажмите «Отключить автозапуск» — сохраним копию настроек ${finding.path} и отключим автоматический запуск инструментов.`;
  }
  if (finding.kind === "project_hook_review") {
    return `Правило задано в ${finding.path}. Если это ваш проект или проверенный репозиторий — делать ничего не нужно.`;
  }
  if (finding.kind === "unrestricted_bash_tool") {
    return `Для справки: в ${finding.path} разрешён свободный запуск команд терминала.`;
  }
  return `Откройте ${finding.path} и проверьте указанную настройку вручную.`;
}

/**
 * По умолчанию спойлер деталей свёрнут, чтобы не пугать стеной текста.
 * Авто-раскрывается только при наличии 1–2 критических проблем.
 */
export function shouldDefaultDetailsOpen(
  hookFindings: readonly HookFinding[],
  unicodeFindings: readonly UnicodeFinding[],
): boolean {
  const criticalCount =
    hookFindings.filter((f) => f.severity === "critical").length +
    unicodeFindings.filter((u) => u.severity === "critical").length;
  return criticalCount >= 1 && criticalCount <= 2;
}

export function severityToTone(sev: HygieneSeverity): "ok" | "warn" | "danger" {
  if (sev === "critical") return "danger";
  if (sev === "warning") return "warn";
  return "ok";
}

export function pinStatusLabel(status: string): string {
  if (status === "ok") return "Совпадает";
  if (status === "modified") return "Изменён";
  if (status === "missing") return "Удалён";
  return "Не читается";
}

export function computeEffectiveSeverity(
  report: AgentHygieneReport | null,
  visibleHookFindings: readonly HookFinding[],
): HygieneSeverity {
  if (!report) return "ok";
  if (
    report.tamperDetected ||
    visibleHookFindings.some((f) => f.severity === "critical") ||
    report.unicodeFindings.some((u) => u.severity === "critical")
  ) {
    return "critical";
  }
  if (
    visibleHookFindings.some((f) => f.severity === "warning") ||
    report.unicodeFindings.some((u) => u.severity === "warning")
  ) {
    return "warning";
  }
  return "ok";
}

export function buildPinSummaryRows(
  report: AgentHygieneReport | null,
): Array<{ path: string; entry: PinVerificationEntry | null }> {
  if (!report) return [];
  const byPath = new Map(report.pinVerifications.map((p) => [p.path, p]));
  const allPaths = Array.from(
    new Set([...report.discoveredPinTargets, ...report.pinVerifications.map((p) => p.path)]),
  );
  return allPaths.map((path) => ({ path, entry: byPath.get(path) ?? null }));
}

/** Считает реальные actionable-риски (без скрытых/информационных заметок) для сайдбара. */
export function countActionableHygieneIssues(
  report: AgentHygieneReport | null | undefined,
  trustedIds: readonly string[] = loadTrustedFindingIds(),
): { total: number; critical: number } {
  if (!report) return { total: 0, critical: 0 };
  const trustedSet = new Set(trustedIds);
  const visibleHooks = report.hookFindings.filter(
    (f) => f.severity === "critical" || !trustedSet.has(f.id),
  );
  const { actionable } = splitActionableAndInfoHooks(visibleHooks);
  const critical =
    actionable.filter((f) => f.severity === "critical").length +
    report.unicodeFindings.filter((u) => u.severity === "critical").length +
    (report.tamperDetected ? 1 : 0);
  const total =
    actionable.length +
    report.unicodeFindings.length +
    (report.tamperDetected ? 1 : 0);
  return { total, critical };
}
