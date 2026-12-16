import { Badge, Button, Collapse, Icon, cx } from "../../ui";
import type {
  HookFinding,
  HygieneSeverity,
  UnicodeFinding,
} from "../../utils/api/agentHygiene";
import {
  describeHookKind,
  describeUnicodeCategory,
  groupFindingsByFile,
  resolveFindingFixHint,
  splitActionableAndInfoHooks,
} from "./agentHygieneModel";

export interface AgentHygieneDetailsProps {
  hookFindings: readonly HookFinding[];
  unicodeFindings: readonly UnicodeFinding[];
  overallTone: "ok" | "warn" | "danger";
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

/** Раскрываемый блок находок «Защиты настроек ИИ», сгруппированных по файлам. */
export function AgentHygieneDetails({
  hookFindings,
  unicodeFindings,
  overallTone,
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
          {actionableCount > 0 ? (
            <Badge tone={overallTone} icon="alert">
              {`${actionableCount}`}
            </Badge>
          ) : (
            <Badge tone="neutral">{`${info.length}`}</Badge>
          )}
          <Icon
            name="chev"
            className={cx("zs-hygiene__chev", detailsOpen && "zs-hygiene__chev--open")}
          />
        </span>
      </button>

      <Collapse open={detailsOpen}>
        <ul className="zs-hygiene__groups">
          {groupedActionable.map((group) => (
            <li key={group.sourcePath} className="zs-hygiene__group">
              <div className="zs-hygiene__group-head">
                <code className="zs-hygiene__path">{group.sourcePath}</code>
                <Badge tone={severityTone(group.worstSeverity)}>
                  {`${group.findings.length} · ${group.scope === "project" ? "проект" : "глобально"}`}
                </Badge>
              </div>
              <ul className="zs-hygiene__group-list">
                {group.findings.map((finding) => {
                  const isMcpAuto =
                    finding.kind === "cve_2025_59536_enable_all_mcp" ||
                    finding.fixAction === "fix_enable_all_mcp";
                  const isBusy = busyPath === finding.path;
                  return (
                    <li
                      key={finding.id}
                      className={cx(
                        "zs-hygiene__finding",
                        finding.severity === "critical"
                          ? "zs-hygiene__finding--critical"
                          : "zs-hygiene__finding--warning",
                      )}
                    >
                      <div className="zs-hygiene__item-top">
                        <span className="zs-hygiene__item-title">{finding.title}</span>
                        <span className="zs-hygiene__tags">
                          <Badge tone="neutral">{describeHookKind(finding.kind)}</Badge>
                          <Badge tone={severityTone(finding.severity)} icon="alert">
                            {finding.severity === "critical" ? "Критично" : "Проверить"}
                          </Badge>
                        </span>
                      </div>

                      <p className="zs-hygiene__summary">{finding.summary}</p>

                      {finding.commandPreview && (
                        <pre className="zs-hygiene__cmd">
                          <code>{finding.commandPreview}</code>
                        </pre>
                      )}

                      <p className="zs-hygiene__hint">
                        <span className="zs-hygiene__hint-label">Что это и что сделать: </span>
                        {resolveFindingFixHint(finding)}
                      </p>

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
                              <span className="zs-row__sub">
                                Сохраним резервную копию — можно вернуть в 1 клик
                              </span>
                            </>
                          )}
                          {!finding.canDisable && isMcpAuto && (
                            <>
                              <Button
                                size="sm"
                                variant="primary"
                                disabled={isBusy}
                                onClick={() => onFixEnableAllMcp(finding.path)}
                              >
                                {isBusy ? "Исправляем…" : "Отключить автозапуск"}
                              </Button>
                              <span className="zs-row__sub">
                                Сохраним копию настроек — можно вернуть в 1 клик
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
          ))}

          {unicodeFindings.length > 0 && (
            <li className="zs-hygiene__group">
              <div className="zs-hygiene__group-head">
                <span className="zs-hygiene__item-title">
                  Скрытые невидимые символы в правилах
                </span>
                <Badge tone="danger" icon="alert">
                  {`${unicodeFindings.length}`}
                </Badge>
              </div>
              <ul className="zs-hygiene__group-list">
                {unicodeFindings.map((u) => {
                  const isBusy = busyPath === u.path;
                  return (
                    <li
                      key={u.id}
                      className={cx(
                        "zs-hygiene__finding",
                        u.severity === "critical"
                          ? "zs-hygiene__finding--critical"
                          : "zs-hygiene__finding--warning",
                      )}
                    >
                      <div className="zs-hygiene__item-top">
                        <span className="zs-hygiene__item-title">
                          {describeUnicodeCategory(u.category)}
                        </span>
                        <Badge tone={severityTone(u.severity)} icon="alert">
                          {`строка ${u.line}:${u.column}`}
                        </Badge>
                      </div>
                      <p className="zs-hygiene__summary">{u.description}</p>
                      <code className="zs-hygiene__path">{u.path}</code>
                      <div className="zs-hygiene__actions">
                        <Button
                          size="sm"
                          variant="primary"
                          disabled={isBusy}
                          onClick={() => onCleanUnicode(u.path)}
                        >
                          {isBusy ? "Очищаем…" : "Очистить файл"}
                        </Button>
                        <span className="zs-row__sub">
                          Удалит только скрытые символы с резервной копией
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
                <Badge tone="neutral">{`${info.length}`}</Badge>
              </div>
              <ul className="zs-hygiene__group-list">
                {info.map((finding) => (
                  <li key={finding.id} className="zs-hygiene__finding zs-hygiene__finding--info">
                    <div className="zs-hygiene__item-top">
                      <span className="zs-hygiene__item-title">{finding.title}</span>
                      <Badge tone="info">{describeHookKind(finding.kind)}</Badge>
                    </div>
                    <p className="zs-hygiene__summary">{finding.summary}</p>
                    <code className="zs-hygiene__path">{finding.path}</code>
                    {finding.commandPreview && (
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
