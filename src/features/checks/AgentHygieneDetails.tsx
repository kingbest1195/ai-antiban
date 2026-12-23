import { Badge, Button, Collapse, Icon, cx } from "../../ui";
import type {
  HookFinding,
  HygieneSeverity,
  UnicodeFinding,
} from "../../utils/api/agentHygiene";
import {
  describeUnicodeCategory,
  groupFindingsByFile,
  splitActionableAndInfoHooks,
} from "./agentHygieneModel";

export interface AgentHygieneDetailsProps {
  hookFindings: readonly HookFinding[];
  unicodeFindings: readonly UnicodeFinding[];
  detailsOpen: boolean;
  onToggleDetails: () => void;
  busyPath: string | null;
  onDisableHook: (hookPath: string) => void;
  onFixEnableAllMcp: (settingsPath: string) => void;
  onCleanUnicode: (filePath: string) => void;
  onTrustFinding: (findingId: string) => void;
}

function severityTone(sev: HygieneSeverity): "ok" | "warn" | "danger" {
  if (sev === "critical") return "danger";
  if (sev === "warning") return "warn";
  return "ok";
}

function severityLabel(sev: HygieneSeverity): string {
  return sev === "critical" ? "Критично" : "Внимание";
}

function pluralFindings(n: number): string {
  const mod100 = n % 100;
  const mod10 = n % 10;
  if (mod100 >= 11 && mod100 <= 14) return `${n} находок`;
  if (mod10 === 1) return `${n} находка`;
  if (mod10 >= 2 && mod10 <= 4) return `${n} находки`;
  return `${n} находок`;
}

function shortenPath(rawPath: string, maxSegments = 3): string {
  const parts = rawPath.replace(/\\/g, "/").replace(/\/+$/, "").split("/").filter(Boolean);
  if (parts.length <= maxSegments) return rawPath;
  return parts.slice(-maxSegments).join("/");
}

function isShellCommandPreview(finding: HookFinding): boolean {
  if (!finding.commandPreview) return false;
  if (
    finding.kind === "cve_2025_59536_enable_all_mcp" ||
    finding.kind === "unrestricted_bash_tool"
  ) {
    return false;
  }
  const hasCyrillic = /[А-Яа-яЁё]{3,}/.test(finding.commandPreview);
  const hasShellSyntax = /[|&;$`]|^\s*(if|for|while)\b/m.test(finding.commandPreview);
  if (hasCyrillic && !hasShellSyntax) return false;
  return true;
}

function resolveFindingTitle(finding: HookFinding): string {
  if (finding.kind === "cve_2025_59536_enable_all_mcp") {
    return "Автозапуск всех внешних инструментов включён";
  }
  return finding.title;
}

function resolveFindingSentence(finding: HookFinding): string {
  if (finding.kind === "cve_2025_59536_enable_all_mcp") {
    return "Инструменты из папки проекта запускаются без вашего подтверждения — отключите автозапуск для безопасности.";
  }
  return finding.summary;
}

/** Раскрываемый блок находок «Защиты настроек ИИ», сгруппированных по файлам. */
export function AgentHygieneDetails({
  hookFindings,
  unicodeFindings,
  detailsOpen,
  onToggleDetails,
  busyPath,
  onDisableHook,
  onFixEnableAllMcp,
  onCleanUnicode,
  onTrustFinding,
}: AgentHygieneDetailsProps) {
  const { actionable, info } = splitActionableAndInfoHooks(hookFindings);
  const actionableCount = actionable.length + unicodeFindings.length;
  const totalCount = actionableCount + info.length;
  if (totalCount === 0) return null;

  const groupedActionable = groupFindingsByFile(actionable);
  const toggleLabel =
    actionableCount > 0
      ? detailsOpen
        ? `Скрыть детали (${actionableCount})`
        : `Показать детали (${actionableCount})`
      : detailsOpen
        ? `Скрыть справку (${info.length})`
        : `Для справки (${info.length})`;

  return (
    <div className="zs-hygiene__details-box">
      <button
        type="button"
        className="zs-hygiene__details-toggle"
        aria-expanded={detailsOpen}
        onClick={onToggleDetails}
      >
        <span>{toggleLabel}</span>
        <span className="zs-hygiene__toggle-meta">
          <Icon
            name="chev"
            className={cx("zs-hygiene__chev", detailsOpen && "zs-hygiene__chev--open")}
          />
        </span>
      </button>

      <Collapse open={detailsOpen}>
        <ul className="zs-hygiene__groups">
          {groupedActionable.map((group) => {
            const single = group.findings.length === 1;
            const first = group.findings[0];
            return (
              <li key={group.sourcePath} className="zs-hygiene__group">
                <div className="zs-hygiene__group-head">
                  <code className="zs-hygiene__path" title={group.sourcePath}>
                    {shortenPath(group.sourcePath)}
                  </code>
                  <span className="zs-hygiene__group-right">
                    <span className="zs-hygiene__group-meta">
                      {single
                        ? group.scope === "project" ? "Проект" : "Система"
                        : `${group.scope === "project" ? "Проект" : "Система"} · ${pluralFindings(group.findings.length)}`}
                    </span>
                    {single && first && (
                      <Badge tone={severityTone(first.severity)} icon="alert">
                        {severityLabel(first.severity)}
                      </Badge>
                    )}
                  </span>
                </div>
                <ul className="zs-hygiene__group-list">
                  {group.findings.map((finding) => {
                    const isMcpAuto =
                      finding.kind === "cve_2025_59536_enable_all_mcp" ||
                      finding.fixAction === "fix_enable_all_mcp";
                    const isBusy = busyPath === finding.path;
                    return (
                      <li key={finding.id} className="zs-hygiene__finding">
                        {single ? (
                          <p className="zs-hygiene__item-title">{resolveFindingTitle(finding)}</p>
                        ) : (
                          <div className="zs-hygiene__item-top">
                            <p className="zs-hygiene__item-title">{resolveFindingTitle(finding)}</p>
                            <Badge tone={severityTone(finding.severity)} icon="alert">
                              {severityLabel(finding.severity)}
                            </Badge>
                          </div>
                        )}

                        <p className="zs-hygiene__summary">{resolveFindingSentence(finding)}</p>

                        {finding.commandPreview && isShellCommandPreview(finding) && (
                          <pre className="zs-hygiene__cmd">
                            <code>{finding.commandPreview}</code>
                          </pre>
                        )}

                        {(finding.canDisable || isMcpAuto || finding.severity !== "critical") && (
                          <div className="zs-hygiene__actions">
                            {finding.canDisable && (
                              <>
                                <Button
                                  size="sm"
                                  variant="danger"
                                  disabled={isBusy}
                                  onClick={() => onDisableHook(finding.path)}
                                >
                                  {isBusy ? "Отключаем…" : "Отключить скрипт"}
                                </Button>
                                <span className="zs-hygiene__action-note">
                                  Резервная копия сохранится · можно вернуть в 1 клик
                                </span>
                              </>
                            )}
                            {!finding.canDisable && isMcpAuto && (
                              <>
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={isBusy}
                                  onClick={() => onFixEnableAllMcp(finding.path)}
                                >
                                  {isBusy ? "Исправляем…" : "Отключить автозапуск"}
                                </Button>
                                <span className="zs-hygiene__action-note">
                                  Резервная копия сохранится · можно вернуть в 1 клик
                                </span>
                              </>
                            )}
                            {finding.severity !== "critical" && (
                              <Button
                                size="sm"
                                variant="quiet"
                                onClick={() => onTrustFinding(finding.id)}
                              >
                                Скрыть / Доверять
                              </Button>
                            )}
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </li>
            );
          })}

          {unicodeFindings.length > 0 && (
            <li className="zs-hygiene__group">
              <div className="zs-hygiene__group-head">
                <span className="zs-hygiene__item-title">
                  Скрытые невидимые символы в правилах
                </span>
                <span className="zs-hygiene__group-meta">
                  {pluralFindings(unicodeFindings.length)}
                </span>
              </div>
              <ul className="zs-hygiene__group-list">
                {unicodeFindings.map((u) => {
                  const isBusy = busyPath === u.path;
                  return (
                    <li key={u.id} className="zs-hygiene__finding">
                      <div className="zs-hygiene__group-head">
                        <span className="zs-hygiene__group-right">
                          <code className="zs-hygiene__path" title={u.path}>
                            {shortenPath(u.path)}
                          </code>
                          <span className="zs-mono zs-hygiene__coords">
                            {`строка ${u.line}:${u.column}`}
                          </span>
                        </span>
                        <Badge tone={severityTone(u.severity)} icon="alert">
                          {severityLabel(u.severity)}
                        </Badge>
                      </div>
                      <p className="zs-hygiene__item-title">
                        {describeUnicodeCategory(u.category)}
                      </p>
                      <p className="zs-hygiene__summary">{u.description}</p>
                      <div className="zs-hygiene__actions">
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={isBusy}
                          onClick={() => onCleanUnicode(u.path)}
                        >
                          {isBusy ? "Очищаем…" : "Очистить файл"}
                        </Button>
                        <span className="zs-hygiene__action-note">
                          Резервная копия сохранится · можно вернуть в 1 клик
                        </span>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </li>
          )}

          {info.length > 0 && (
            <li className="zs-hygiene__group zs-hygiene__group--info" data-testid="hygiene-info-group">
              <div className="zs-hygiene__group-head">
                <span className="zs-hygiene__item-title">Для справки</span>
                <span className="zs-hygiene__group-meta">{pluralFindings(info.length)}</span>
              </div>
              <ul className="zs-hygiene__group-list">
                {info.map((finding) => (
                  <li key={finding.id} className="zs-hygiene__finding">
                    <code className="zs-hygiene__path" title={finding.path}>
                      {shortenPath(finding.path)}
                    </code>
                    <p className="zs-hygiene__item-title">{finding.title}</p>
                    <p className="zs-hygiene__summary">{finding.summary}</p>
                    {finding.commandPreview && isShellCommandPreview(finding) && (
                      <pre className="zs-hygiene__cmd">
                        <code>{finding.commandPreview}</code>
                      </pre>
                    )}
                    <div className="zs-hygiene__actions">
                      <Button
                        size="sm"
                        variant="quiet"
                        onClick={() => onTrustFinding(finding.id)}
                      >
                        Скрыть / Доверять
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            </li>
          )}
        </ul>
      </Collapse>
    </div>
  );
}
