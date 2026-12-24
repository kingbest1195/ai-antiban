import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Badge, Banner, Button, Card, Collapse, Icon, Row, Rows, Skeleton, cx } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import {
  cleanUnicodeFile,
  disableAgentHook,
  fixAllAgentHygiene,
  fixEnableAllMcp,
  pinAgentEnvironment,
  restoreAgentHygieneBackup,
  scanAgentHygiene,
  type AgentHygieneReport,
} from "../../utils/api/agentHygiene";
import { AgentHygieneDetails } from "./AgentHygieneDetails";
import {
  buildPinSummaryRows,
  computeEffectiveSeverity,
  countFixableIssues,
  loadTrustedFindingIds,
  pinStatusLabel,
  saveTrustedFindingIds,
  severityToTone,
  shouldDefaultDetailsOpen,
  splitActionableAndInfoHooks,
} from "./agentHygieneModel";
import "./agentHygiene.css";

export interface AgentHygieneV4CardProps {
  initialReport?: AgentHygieneReport | null;
  onReportChange?: (report: AgentHygieneReport) => void;
  onToast?: ShowToast;
}

function pluralRisks(n: number): string {
  const mod100 = n % 100;
  const mod10 = n % 10;
  if (mod100 >= 11 && mod100 <= 14) return `${n} рисков`;
  if (mod10 === 1) return `${n} риск`;
  if (mod10 >= 2 && mod10 <= 4) return `${n} риска`;
  return `${n} рисков`;
}

function shortenPath(rawPath: string, maxSegments = 3): string {
  const parts = rawPath.replace(/\\/g, "/").replace(/\/+$/, "").split("/").filter(Boolean);
  if (parts.length <= maxSegments) return rawPath;
  return parts.slice(-maxSegments).join("/");
}

interface LastFixBanner {
  summary: string;
  backupIds: string[];
}

/** Карточка «Защита настроек ИИ» (F4) — проверка скриптов, скрытых символов и подмены файлов. */
export function AgentHygieneV4Card({
  initialReport = null,
  onReportChange,
  onToast,
}: AgentHygieneV4CardProps) {
  const [report, setReport] = useState<AgentHygieneReport | null>(initialReport);
  const [scanning, setScanning] = useState(!initialReport);
  const [busyPath, setBusyPath] = useState<string | null>(null);
  const [fixingAll, setFixingAll] = useState(false);
  const [restoring, setRestoring] = useState(false);
  const [pinning, setPinning] = useState(false);
  const [lastFixBanner, setLastFixBanner] = useState<LastFixBanner | null>(null);
  const [trustedIds, setTrustedIds] = useState<string[]>(() => loadTrustedFindingIds());
  const [pinsOpen, setPinsOpen] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState<boolean>(() =>
    initialReport
      ? shouldDefaultDetailsOpen(initialReport.hookFindings, initialReport.unicodeFindings)
      : false,
  );
  const userToggledDetailsRef = useRef(false);

  const runScan = useCallback(
    async (notify = false) => {
      setScanning(true);
      try {
        const next = await scanAgentHygiene();
        setReport(next);
        onReportChange?.(next);
        if (!userToggledDetailsRef.current) {
          const trustedSet = new Set(loadTrustedFindingIds());
          const visibleHooks = next.hookFindings.filter(
            (f) => f.severity === "critical" || !trustedSet.has(f.id),
          );
          setDetailsOpen(shouldDefaultDetailsOpen(visibleHooks, next.unicodeFindings));
        }
        if (notify) {
          onToast?.("Проверка настроек ИИ завершена", next.summary, next.tamperDetected ? "error" : "info");
        }
      } catch (err) {
        onToast?.("Не удалось проверить настройки ИИ", humanizeErrorText(err), "error");
      } finally {
        setScanning(false);
      }
    },
    [onReportChange, onToast],
  );

  useEffect(() => {
    if (initialReport) {
      setReport((prev) => prev ?? initialReport);
      return;
    }
    void runScan(false);
  }, [initialReport, runScan]);

  const handleDisableHook = async (hookPath: string) => {
    if (busyPath || fixingAll) return;
    setBusyPath(hookPath);
    try {
      const res = await disableAgentHook(hookPath);
      setLastFixBanner({
        summary: res.message,
        backupIds: res.backupId ? [res.backupId] : [],
      });
      onToast?.("Скрипт отключён", res.message, "success");
      await runScan(false);
    } catch (err) {
      onToast?.("Не удалось отключить скрипт", humanizeErrorText(err), "error");
    } finally {
      setBusyPath(null);
    }
  };

  const handleFixEnableAllMcp = async (settingsPath: string) => {
    if (busyPath || fixingAll) return;
    setBusyPath(settingsPath);
    try {
      const res = await fixEnableAllMcp(settingsPath);
      if (res.changed) {
        setLastFixBanner({
          summary: res.message,
          backupIds: res.backupId ? [res.backupId] : [],
        });
      }
      onToast?.("Автозапуск отключён", res.message, "success");
      await runScan(false);
    } catch (err) {
      onToast?.("Не удалось обновить настройки", humanizeErrorText(err), "error");
    } finally {
      setBusyPath(null);
    }
  };

  const handleCleanUnicode = async (filePath: string) => {
    if (busyPath || fixingAll) return;
    setBusyPath(filePath);
    try {
      const res = await cleanUnicodeFile(filePath);
      if (res.changed) {
        setLastFixBanner({
          summary: res.message,
          backupIds: res.backupId ? [res.backupId] : [],
        });
      }
      onToast?.("Файл очищен", res.message, "success");
      await runScan(false);
    } catch (err) {
      onToast?.("Не удалось очистить файл", humanizeErrorText(err), "error");
    } finally {
      setBusyPath(null);
    }
  };

  const handleFixAll = async () => {
    if (fixingAll || busyPath) return;
    setFixingAll(true);
    try {
      const res = await fixAllAgentHygiene();
      if (res.fixedCount > 0) {
        setLastFixBanner({ summary: res.message, backupIds: res.backupIds });
      }
      onToast?.("Безопасное исправление выполнено", res.message, "success");
      await runScan(false);
    } catch (err) {
      onToast?.("Не удалось выполнить исправление", humanizeErrorText(err), "error");
    } finally {
      setFixingAll(false);
    }
  };

  const handleRestoreLastFix = async () => {
    if (!lastFixBanner || lastFixBanner.backupIds.length === 0 || restoring) return;
    setRestoring(true);
    try {
      for (const id of lastFixBanner.backupIds) {
        await restoreAgentHygieneBackup(id);
      }
      setLastFixBanner(null);
      onToast?.("Файлы восстановлены", "Все изменения вернулись как было до исправления.", "success");
      await runScan(false);
    } catch (err) {
      onToast?.("Не удалось вернуть файлы", humanizeErrorText(err), "error");
    } finally {
      setRestoring(false);
    }
  };

  const handlePinEnvironment = async () => {
    if (pinning) return;
    setPinning(true);
    try {
      const res = await pinAgentEnvironment();
      onToast?.("Защита обновлена", `Зафиксировано файлов настроек: ${res.pinsCount}.`, "success");
      await runScan(false);
    } catch (err) {
      onToast?.("Не удалось обновить защиту", humanizeErrorText(err), "error");
    } finally {
      setPinning(false);
    }
  };

  const handleTrustFinding = (findingId: string) => {
    setTrustedIds((prev) => {
      if (prev.includes(findingId)) return prev;
      const next = [...prev, findingId];
      saveTrustedFindingIds(next);
      return next;
    });
  };

  const handleResetTrusted = () => {
    setTrustedIds([]);
    saveTrustedFindingIds([]);
  };

  const trustedSet = useMemo(() => new Set(trustedIds), [trustedIds]);
  const visibleHookFindings = useMemo(
    () =>
      report
        ? report.hookFindings.filter((f) => f.severity === "critical" || !trustedSet.has(f.id))
        : [],
    [report, trustedSet],
  );

  const { actionable: actionableHooks } = useMemo(
    () => splitActionableAndInfoHooks(visibleHookFindings),
    [visibleHookFindings],
  );

  const fixableCount = useMemo(
    () => (report ? countFixableIssues(visibleHookFindings, report.unicodeFindings) : 0),
    [report, visibleHookFindings],
  );

  const hiddenWarningsCount = report ? report.hookFindings.length - visibleHookFindings.length : 0;
  const overallTone = report ? severityToTone(computeEffectiveSeverity(report, visibleHookFindings)) : "neutral";
  const hooksTone =
    actionableHooks.length === 0
      ? "ok"
      : actionableHooks.some((f) => f.severity === "critical")
        ? "danger"
        : "warn";
  const tamperEntries = report?.pinVerifications.filter((p) => p.tamperDetected) ?? [];
  const okPinsCount = report?.pinVerifications.filter((p) => !p.tamperDetected).length ?? 0;
  const pinTargetCount = report?.discoveredPinTargets.length ?? 0;
  const pinSummaryRows = useMemo(() => buildPinSummaryRows(report), [report]);

  return (
    <Card
      title="Защита настроек ИИ"
      className="zs-hygiene"
      data-testid="agent-hygiene-card"
      aside={
        <span className="zs-hygiene__head-actions">
          {report && (
            <Badge tone={overallTone} icon={overallTone === "ok" ? "check" : "alert"}>
              {report.tamperDetected
                ? "Файл изменён"
                : overallTone === "ok"
                  ? "Всё в порядке"
                  : overallTone === "warn"
                    ? "Нужна проверка"
                    : "Есть риск"}
            </Badge>
          )}
          <Button size="sm" variant="quiet" icon="refresh" disabled={scanning} onClick={() => void runScan(true)}>
            {scanning ? "Проверяем…" : "Проверить"}
          </Button>
        </span>
      }
    >
      <p className="za-lead">
        Проверяет, не мешают ли скрипты и настройки работе ИИ, нет ли скрытых символов в правилах
        и не менялись ли важные файлы без вашего ведома.
      </p>

      {scanning && !report ? (
        <div className="zs-checks-v4__banner">
          <Skeleton variant="text" lines={3} />
        </div>
      ) : report ? (
        <>
          {report.tamperDetected && (
            <Banner
              tone="danger"
              icon="alert"
              title="Файл настроек изменился без подтверждения"
              className="zs-checks-v4__banner"
            >
              {tamperEntries.map((entry) => (
                <p key={entry.path} className="zs-hygiene__tamper-line">
                  <code title={entry.path}>{shortenPath(entry.path)}</code>: {entry.riskLabel ? `${entry.riskLabel} — ` : ""}
                  {entry.message}
                </p>
              ))}
              <div className="zs-hygiene__banner-actions">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={pinning || scanning}
                  onClick={() => void handlePinEnvironment()}
                >
                  {pinning ? "Обновляем…" : "Это я изменил · обновить защиту"}
                </Button>
              </div>
            </Banner>
          )}

          {lastFixBanner && (
            <Banner
              tone="ok"
              icon="check"
              title="Готово: сохранили копию и исправили"
              className="zs-checks-v4__banner"
            >
              <p className="zs-hygiene__tamper-line">{lastFixBanner.summary}</p>
              {lastFixBanner.backupIds.length > 0 && (
                <div className="zs-hygiene__banner-actions">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={restoring || scanning}
                    onClick={() => void handleRestoreLastFix()}
                  >
                    {restoring ? "Возвращаем…" : "Вернуть как было"}
                  </Button>
                </div>
              )}
            </Banner>
          )}

          {fixableCount >= 2 && (
            <div className="zs-hygiene__fix-all" data-testid="hygiene-fix-all">
              <Button
                size="sm"
                variant="primary"
                disabled={fixingAll || Boolean(busyPath) || scanning}
                onClick={() => void handleFixAll()}
              >
                {fixingAll ? "Исправляем…" : "Исправить всё безопасно (1 клик)"}
              </Button>
              <span className="zs-hygiene__fix-all-note">
                Сохраним резервную копию — можно вернуть в 1 клик
              </span>
            </div>
          )}

          <Rows className="zs-checks-v4__rows">
            <Row
              icon="term"
              tone={hooksTone}
              title="Скрипты и настройки запуска ИИ"
              sub={
                actionableHooks.length === 0
                  ? "Чисто · мешающих скриптов и опасного автозапуска не найдено"
                  : `Нужно проверить скриптов или настроек: ${actionableHooks.length}`
              }
              trail={
                <Badge tone={hooksTone} icon={actionableHooks.length === 0 ? "check" : "alert"}>
                  {actionableHooks.length === 0 ? "Чисто" : pluralRisks(actionableHooks.length)}
                </Badge>
              }
            />

            <Row
              icon="shield"
              tone={report.unicodeFindings.length === 0 ? "ok" : "danger"}
              title="Скрытые невидимые символы в правилах"
              sub={
                report.unicodeFindings.length === 0
                  ? "Чисто · скрытых символов в правилах не найдено"
                  : `Найдено скрытых символов: ${report.unicodeFindings.length}`
              }
              trail={
                <Badge
                  tone={report.unicodeFindings.length === 0 ? "ok" : "danger"}
                  icon={report.unicodeFindings.length === 0 ? "check" : "alert"}
                >
                  {report.unicodeFindings.length === 0 ? "Чисто" : pluralRisks(report.unicodeFindings.length)}
                </Badge>
              }
            />

            <Row
              icon="check"
              className="zs-hygiene__pin-row"
              tone={report.tamperDetected ? "danger" : report.pinsCount > 0 ? "ok" : "neutral"}
              title="Защита файлов настроек от подмены"
              sub={
                report.tamperDetected
                  ? `Обнаружены изменения (${tamperEntries.length} из ${report.pinVerifications.length})`
                  : report.pinsCount > 0
                    ? `Защита включена · подтверждено файлов: ${okPinsCount}/${report.pinVerifications.length}`
                    : pinTargetCount > 0
                      ? `Найдено конфигов: ${pinTargetCount}`
                      : "Файлы настроек ИИ пока не найдены"
              }
              trail={
                report.proAllowed ? (
                  <Button size="sm" variant="secondary" disabled={pinning || scanning} onClick={() => void handlePinEnvironment()}>
                    {pinning ? "Сохраняем…" : report.pinsCount > 0 ? "Обновить защиту" : "Включить защиту файлов"}
                  </Button>
                ) : (
                  <Badge tone="neutral">Защита</Badge>
                )
              }
            />
          </Rows>

          {pinSummaryRows.length > 0 && (
            <div className="zs-hygiene__pin-details">
              <button
                type="button"
                className="zs-hygiene__pin-toggle"
                aria-expanded={pinsOpen}
                onClick={() => setPinsOpen((v) => !v)}
              >
                <Icon name="chev" className={cx("zs-hygiene__chev", pinsOpen && "zs-hygiene__chev--open")} />
                <span>{pinsOpen ? `Скрыть файлы (${pinSummaryRows.length})` : `Показать файлы (${pinSummaryRows.length})`}</span>
              </button>
              <Collapse open={pinsOpen}>
                <ul className="zs-hygiene__pin-list">
                  {pinSummaryRows.map(({ path, entry }) => (
                    <li key={path} className="zs-hygiene__pin-item">
                      <code className="zs-hygiene__path" title={path}>
                        {shortenPath(path)}
                      </code>
                      {entry && (
                        <Badge tone={entry.tamperDetected ? "danger" : "ok"} icon={entry.tamperDetected ? "alert" : "check"}>
                          {pinStatusLabel(entry.status)}
                        </Badge>
                      )}
                    </li>
                  ))}
                </ul>
              </Collapse>
            </div>
          )}

          <AgentHygieneDetails
            hookFindings={visibleHookFindings}
            unicodeFindings={report.unicodeFindings}
            detailsOpen={detailsOpen}
            onToggleDetails={() => {
              userToggledDetailsRef.current = true;
              setDetailsOpen((v) => !v);
            }}
            busyPath={busyPath}
            onDisableHook={(p) => void handleDisableHook(p)}
            onFixEnableAllMcp={(p) => void handleFixEnableAllMcp(p)}
            onCleanUnicode={(p) => void handleCleanUnicode(p)}
            onTrustFinding={handleTrustFinding}
          />

          {hiddenWarningsCount > 0 && (
            <div className="zs-hygiene__trusted-bar">
              <span>Скрыто заметок: {hiddenWarningsCount}</span>
              <Button size="sm" variant="quiet" onClick={handleResetTrusted}>
                Показать снова
              </Button>
            </div>
          )}

          {!report.proAllowed && (
            <p className="zs-hygiene__free-note" data-testid="hygiene-free-note">
              Авто-защита файлов от подмены и мгновенные уведомления — в Pro (проверка и
              безопасное исправление всегда бесплатны).
            </p>
          )}
        </>
      ) : null}
    </Card>
  );
}
