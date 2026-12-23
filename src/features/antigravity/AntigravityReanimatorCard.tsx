import { useCallback, useEffect, useMemo, useState } from "react";
import { Badge, Banner, Button, Card, Icon, Skeleton } from "../../ui";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import {
  getAntigravityReanimatorStatus,
  reanimateAntigravity,
  type AntigravityReanimateResult,
  type AntigravityReanimatorReport,
  type AntigravityVectorReport,
  type AntigravityVectorStatus,
} from "../../utils/api/antigravityShield";
import "./antigravity.css";

export interface AntigravityReanimatorCardProps {
  initialReanimatorReport?: AntigravityReanimatorReport | null;
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

function stepClass(status: AntigravityVectorStatus): string {
  if (status === "ok") return "za-step za-step--ok";
  if (status === "warning") return "za-step za-step--warn";
  if (status === "critical") return "za-step za-step--danger";
  return "za-step za-step--todo";
}

const DEFAULT_PRESERVED_LABELS = [
  "настройки редактора",
  "история и база",
  "расширения",
  "проекты",
  "правила и инструменты",
];

function mapPreservedSectionLabel(raw: string): string | null {
  const low = raw.trim().toLowerCase();
  if (!low) return null;
  if (low.includes("settings.json")) return "настройки редактора";
  if (low.includes("state.vscdb") || low.includes("globalstorage") || low.includes("workspacestorage")) {
    return "история и база";
  }
  if (low.includes("extension")) return "расширения";
  if (low.includes("project")) return "проекты";
  if (low.includes("gemini.md") || low.includes("mcp") || low.includes("rules") || low.includes("skills")) {
    return "правила и инструменты";
  }
  return null;
}

export function formatPreservedSections(sections?: string[]): string {
  const labels: string[] = [];
  for (const s of sections ?? []) {
    const mapped = mapPreservedSectionLabel(s);
    if (mapped && !labels.includes(mapped)) labels.push(mapped);
  }
  return (labels.length > 0 ? labels : DEFAULT_PRESERVED_LABELS).join(", ");
}

function normalizeFourVectors(report: AntigravityReanimatorReport): AntigravityVectorReport[] {
  const vectorsList = report.vectors ?? [];
  const detectedLocks = report.detectedLocks ?? [];
  const detectedRegionCaches = report.detectedRegionCaches ?? [];
  const conflictingTools = report.conflictingTools ?? [];
  const byId = new Map(vectorsList.map((v) => [v.id, v]));
  const ipv6Vector: AntigravityVectorReport = byId.get("ipv6_leak") ?? {
    id: "ipv6_leak",
    title: "Проверка IPv6 для сервисов Google",
    status: report.ipv6LeakDetected ? "warning" : "ok",
    summary: report.ipv6LeakDetected
      ? "Обнаружен локальный IPv6 — запросы Google могут уходить мимо VPN."
      : "IPv6 не мешает — запросы Google не пойдут мимо вашего VPN.",
  };

  const cacheCount = detectedLocks.length + detectedRegionCaches.length;
  const cacheVector: AntigravityVectorReport = byId.get("locks_and_region_cache") ?? {
    id: "locks_and_region_cache",
    title: "Старый кэш страны и зависшие файлы",
    status: cacheCount > 0 ? "warning" : "ok",
    summary:
      cacheCount > 0
        ? `Найдены старые файлы сессии Antigravity (${cacheCount}) — Google может помнить прежнюю страну. Нажмите «Сбросить кэш и починить», чтобы безопасно их сбросить.`
        : "Зависших файлов и старого кэша страны не найдено.",
  };

  const cloudcodeVector: AntigravityVectorReport = byId.get("cloudcode_health") ?? {
    id: "cloudcode_health",
    title: "Доступность серверов Antigravity",
    status: report.failedPreconditionDetected
      ? "critical"
      : report.pacOnlyWarning
        ? "warning"
        : "ok",
    summary: report.failedPreconditionDetected
      ? "Серверы Antigravity отклонили регион входа (ошибка 400) или сохранилась старая сессия."
      : report.pacOnlyWarning
        ? "Серверы Antigravity отвечают, но при ошибке 400 в самом редакторе переключитесь на «Через ваш VPN»."
        : "Серверы Antigravity доступны без ограничений по стране.",
  };

  const riskVector: AntigravityVectorReport = byId.get("google_account_ban_risk") ?? {
    id: "google_account_ban_risk",
    title: "Стабильность страны для Google-аккаунта",
    status:
      report.cleanRoomCountryJump || conflictingTools.length > 0 ? "critical" : "ok",
    summary:
      report.cleanRoomCountryJump || conflictingTools.length > 0
        ? "Зафиксирована смена страны или запущены мешающие прокси-программы."
        : "Резкой смены страны и конфликтующих программ не обнаружено.",
  };

  return [ipv6Vector, cacheVector, cloudcodeVector, riskVector];
}

/** Карточка 4-векторного восстановления Antigravity (F3). */
export function AntigravityReanimatorCard({
  initialReanimatorReport = null,
  onToast,
  getExplainProps,
}: AntigravityReanimatorCardProps) {
  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;
  const reanimateExplain = resolvedExplainProps
    ? resolvedExplainProps("antigravityReanimate")
    : { "data-explain": "antigravityReanimate" as const };
  const [report, setReport] = useState<AntigravityReanimatorReport | null>(initialReanimatorReport);
  const [loading, setLoading] = useState(!initialReanimatorReport);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<AntigravityReanimateResult | null>(null);

  const loadReanimator = useCallback(async () => {
    setLoading(true);
    try {
      const next = await getAntigravityReanimatorStatus();
      setReport(next);
    } catch (err) {
      onToast?.(
        "Не удалось проверить реаниматор Antigravity",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    if (initialReanimatorReport) return;
    void loadReanimator();
  }, [initialReanimatorReport, loadReanimator]);

  const vectors = useMemo(() => (report ? normalizeFourVectors(report) : []), [report]);

  const handleReanimate = async () => {
    if (running) return;
    setRunning(true);
    try {
      const res = await reanimateAntigravity();
      setResult(res);
      onToast?.(
        res.success ? "Antigravity восстановлен" : "Восстановление завершено с замечаниями",
        res.message,
        res.success ? "success" : "warning",
      );
      void loadReanimator();
    } catch (err) {
      onToast?.(
        "Не удалось восстановить Antigravity",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setRunning(false);
    }
  };

  const conflictingTools = report?.conflictingTools ?? [];
  const statusTone = !report
    ? "neutral"
    : report.failedPreconditionDetected || report.cleanRoomCountryJump || conflictingTools.length > 0
      ? "danger"
      : !report.overallOk || report.pacOnlyWarning
        ? "warn"
        : "ok";

  return (
    <Card
      title="Восстановление Antigravity"
      data-testid="antigravity-reanimator-card"
      aside={
        <div className="za-reanimator__head-actions">
          <Badge
            tone={statusTone}
            icon={statusTone === "ok" ? "check" : statusTone !== "neutral" ? "alert" : undefined}
          >
            {statusTone === "ok"
              ? "Готов"
              : statusTone === "danger"
                ? "Требуется внимание"
                : statusTone === "warn"
                  ? "Есть предупреждения"
                  : "Проверка"}
          </Badge>
          <Button
            variant="quiet"
            size="sm"
            iconOnly
            icon="refresh"
            aria-label="Обновить диагностику восстановления Antigravity"
            disabled={loading || running}
            onClick={() => void loadReanimator()}
          />
        </div>
      }
    >
      <p className="za-lead">
        <strong>Когда нажимать:</strong> Нажимайте, если Antigravity зависает, выдаёт ошибку 400/403
        или помнит старую страну. Ваши проекты, чаты, настройки и расширения не трогаются —
        сбрасывается только старый кэш региона (с резервной копией).
      </p>

      {loading && !report ? (
        <div className="za-reanimator__banner">
          <Skeleton variant="text" lines={3} />
        </div>
      ) : report ? (
        <>
          {report.pacOnlyWarning && (
            <Banner
              tone="warn"
              icon="alert"
              title="Для Antigravity может потребоваться полный VPN"
              className="za-reanimator__banner"
            >
              Сейчас через ключ Заставы идут только браузерные запросы. Сам клиент Antigravity
              иногда обходит такие правила — если появится ошибка 400, переключитесь на режим
              «Через ваш VPN».
            </Banner>
          )}

          <ul className="za-steps" style={{ marginTop: 10 }}>
            {vectors.map((v, idx) => (
              <li key={v.id} className={stepClass(v.status)}>
                <span className="za-step__mark">
                  {v.status === "ok" ? (
                    <Icon name="check" />
                  ) : v.status === "warning" || v.status === "critical" ? (
                    <Icon name="alert" />
                  ) : (
                    idx + 1
                  )}
                </span>
                <div className="za-step__body">
                  <p className="za-step__title">{v.title}</p>
                  <p className="za-step__sub">
                    {v.summary}
                    {v.actionHint ? ` ${v.actionHint}` : ""}
                  </p>
                </div>
              </li>
            ))}
          </ul>
        </>
      ) : null}

      <div className="za-reanimator__actions">
        <Button
          variant="primary"
          className="za-reanimator__cta"
          disabled={running}
          onClick={() => void handleReanimate()}
          {...reanimateExplain}
        >
          {running ? "Восстанавливаем…" : "Сбросить кэш и починить"}
        </Button>
      </div>

      {result && (
        <Banner
          tone={result.success ? "ok" : "warn"}
          icon={result.success ? "check" : "alert"}
          title={result.success ? "Восстановление выполнено" : "Восстановление выполнено с предупреждениями"}
          className="za-reanimator__banner"
        >
          <p>{result.message}</p>
          <p className="za-reanimator__meta">
            Процессов остановлено: {result.terminatedCount} · Зависших файлов:{" "}
            {(result.cleanedLocks ?? []).length} · Кэшей региона:{" "}
            {(result.cleanedCaches ?? []).length} · Удалено файлов: {result.filesRemoved}
          </p>
          {result.backupPath && (
            <p className="za-reanimator__meta">
              Резервная копия: <code>{result.backupPath}</code>
            </p>
          )}
          <p className="za-reanimator__meta">
            Сохранено: {formatPreservedSections(result.preservedSections)}.
          </p>
        </Banner>
      )}
    </Card>
  );
}
