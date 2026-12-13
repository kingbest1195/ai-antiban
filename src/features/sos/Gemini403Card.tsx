import { useEffect, useState } from "react";
import type { CleanResult, RiskReport } from "../../types";
import { Badge, Banner, Button, Card, Link, Mono } from "../../ui";
import { sosCopy as copy } from "../../shared/copy/ru/sos";
import type { ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import { formatCountryWithCode } from "../../shared/lib/country";
import { auditConnection } from "../../utils/api/audit";
import { restartAppWithGateway } from "../../utils/api/coverage";
import { cleanAntigravityAuthCache } from "../../utils/api/sos";
import { openExternal } from "../../utils/opener";
import "./sos.css";

const APPEAL_STORAGE_KEY = "zastava:ag_region_appeal_submitted_at";

function readSubmittedTimestamp(): number | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(APPEAL_STORAGE_KEY);
    if (!raw) return null;
    const parsed = Number(raw);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
  } catch {
    return null;
  }
}

function writeSubmittedTimestamp(ts: number | null): void {
  if (typeof window === "undefined") return;
  try {
    if (ts === null) window.localStorage.removeItem(APPEAL_STORAGE_KEY);
    else window.localStorage.setItem(APPEAL_STORAGE_KEY, String(ts));
  } catch {
    // Игнорируем ограничения storage
  }
}

function formatAppealElapsed(submittedAtMs: number, nowMs: number): string {
  const diffMin = Math.max(0, Math.floor((nowMs - submittedAtMs) / 60_000));
  if (diffMin < 60) {
    const remainMin = Math.max(0, 120 - diffMin);
    return `прошло ${diffMin} мин · ориентир до 2 ч (осталось ~${remainMin} мин, макс. 48 ч)`;
  }
  const hours = Math.floor(diffMin / 60);
  const mins = diffMin % 60;
  if (hours < 48) {
    return `прошло ${hours} ч ${mins} мин · осталось до 48 ч макс. (${48 - hours} ч)`;
  }
  return `прошло ${hours} ч · можно проверять статус и переходить к шагу 3`;
}

export interface Gemini403CardProps {
  onToast?: ShowToast;
  /** Предзагруженный отчёт проверки маршрута для Antigravity (удобно для SSR/тестов). */
  initialGeoReport?: RiskReport | null;
}

/** Пошаговый «Мастер смены региона Antigravity» в стиле DS v4. */
export function Gemini403Card({ onToast, initialGeoReport = null }: Gemini403CardProps) {
  const t = copy.gemini403;
  const [geoReport, setGeoReport] = useState<RiskReport | null>(initialGeoReport);
  const [checkingGeo, setCheckingGeo] = useState(false);
  const [submittedAt, setSubmittedAt] = useState<number | null>(() => readSubmittedTimestamp());
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [cleaning, setCleaning] = useState(false);
  const [cleanResult, setCleanResult] = useState<CleanResult | null>(null);
  const [restartStatus, setRestartStatus] = useState<string | null>(null);

  useEffect(() => {
    if (!submittedAt) return;
    const id = window.setInterval(() => setNowMs(Date.now()), 30_000);
    return () => window.clearInterval(id);
  }, [submittedAt]);

  const handleCheckRoute = async () => {
    if (checkingGeo) return;
    setCheckingGeo(true);
    try {
      const report = await auditConnection("antigravity", true);
      setGeoReport(report);
    } catch (err) {
      onToast?.(t.step1.warnBadge, humanizeErrorText(err), "error");
    } finally {
      setCheckingGeo(false);
    }
  };

  const handleToggleSubmitted = (checked: boolean) => {
    const next = checked ? Date.now() : null;
    setSubmittedAt(next);
    setNowMs(Date.now());
    writeSubmittedTimestamp(next);
  };

  const handleCleanAndRestart = async () => {
    if (cleaning) return;
    setCleaning(true);
    setRestartStatus(null);
    try {
      const res = await cleanAntigravityAuthCache();
      setCleanResult(res);
      const outcome = await restartAppWithGateway("antigravity");
      if (outcome === "restarted") {
        setRestartStatus("Antigravity перезапущен через шлюз Заставы.");
      } else {
        setRestartStatus(`Статус перезапуска: ${outcome}. Откройте Antigravity вручную.`);
      }

      if (res.files_removed === 0) {
        onToast?.(
          t.toastEmptyTitle,
          "Старые файлы сессии уже отсутствуют (удалено: 0). Настройки и проекты сохранены.",
          "info",
        );
      } else {
        const backupNote = res.backup_path ? ` Бэкап: ${res.backup_path}.` : "";
        onToast?.(
          t.toastOkTitle,
          `Удалено файлов: ${res.files_removed}.${backupNote} Настройки, расширения, проекты и GEMINI.md сохранены.`,
          res.success ? "success" : "warning",
        );
      }
    } catch (err) {
      onToast?.(t.toastErrTitle, humanizeErrorText(err), "error");
    } finally {
      setCleaning(false);
    }
  };

  const countryCode = geoReport?.telemetry?.country_code;
  const countryLabel = countryCode ? formatCountryWithCode(countryCode) : null;
  const geoStatus = geoReport?.geo_result?.status;
  const geoOk = geoStatus === "ok" || geoStatus === "green";

  return (
    <Card title={t.title}>
      <p className="zs-t-caption zs-sos__subtitle">{t.subtitle}</p>

      <div className="zs-sos__wizard">
        <div className="zs-sos__wizard-step">
          <div className="zs-sos__wizard-head">
            <h4 className="zs-sos__wizard-title">{t.step1.title}</h4>
            {geoReport ? (
              <Badge tone={geoOk ? "ok" : "warn"} icon={geoOk ? "check" : "alert"}>
                {geoOk ? t.step1.okBadge : t.step1.warnBadge}
              </Badge>
            ) : (
              <Badge tone="neutral">{t.step1.pendingBadge}</Badge>
            )}
          </div>
          {geoReport && (
            <p className="zs-sos__wizard-note" role="status">
              {countryLabel ? (
                <>
                  Текущая страна маршрута: <strong>{countryLabel}</strong>.{" "}
                </>
              ) : null}
              {geoReport.geo_result?.message}
            </p>
          )}
          <div className="zs-sos__wizard-row">
            <Button
              size="sm"
              variant="secondary"
              icon="refresh"
              disabled={checkingGeo}
              onClick={() => void handleCheckRoute()}
            >
              {checkingGeo ? t.step1.checkingBtn : t.step1.checkBtn}
            </Button>
          </div>
          <p className="zs-sos__wizard-note">
            {t.step1.termsPrefix}
            <Link
              href={t.termsUrl}
              onClick={(e) => {
                e.preventDefault();
                void openExternal(t.termsUrl);
              }}
            >
              {t.termsLinkText}
            </Link>
            {t.step1.termsSuffix}
          </p>
        </div>

        <div className="zs-sos__wizard-step">
          <div className="zs-sos__wizard-head">
            <h4 className="zs-sos__wizard-title">{t.step2.title}</h4>
          </div>
          <ul className="zs-sos__wizard-rules">
            {t.step2.rules.map((rule) => (
              <li key={rule}>{rule}</li>
            ))}
          </ul>
          <div className="zs-sos__wizard-row">
            <Button
              size="sm"
              variant="primary"
              icon="arrow"
              onClick={() => void openExternal(t.countryUrl)}
            >
              {t.step2.openFormBtn}
            </Button>
            <Link
              href={t.countryUrl}
              onClick={(e) => {
                e.preventDefault();
                void openExternal(t.countryUrl);
              }}
            >
              {t.countryLinkText}
            </Link>
          </div>
          <label className="zs-sos__check-row">
            <input
              type="checkbox"
              checked={submittedAt !== null}
              onChange={(e) => handleToggleSubmitted(e.target.checked)}
            />
            <span>
              <strong>{t.step2.submittedCheckbox}</strong>
              {submittedAt !== null ? ` — ${formatAppealElapsed(submittedAt, nowMs)}` : ""}
            </span>
          </label>
          <Banner tone="warn" icon="alert" title={t.step2.patcherWarnTitle}>
            {t.step2.patcherWarnBody}
          </Banner>
        </div>

        <div className="zs-sos__wizard-step">
          <div className="zs-sos__wizard-head">
            <h4 className="zs-sos__wizard-title">{t.step3.title}</h4>
          </div>
          <p className="zs-sos__wizard-note">{t.step3.desc}</p>
          <div className="zs-sos__wizard-row">
            <Button
              variant="secondary"
              size="sm"
              icon="shield"
              disabled={cleaning}
              onClick={() => void handleCleanAndRestart()}
            >
              {cleaning ? t.step3.cleaningBtn : t.step3.cleanBtn}
            </Button>
          </div>
          {cleanResult && (
            <div className="zs-sos__wizard-note" role="status">
              <p style={{ margin: 0 }}>
                {cleanResult.files_removed > 0
                  ? `Удалено файлов сессии: ${cleanResult.files_removed}.`
                  : "Файлы сессии уже отсутствуют (удалено: 0)."}{" "}
                {restartStatus ?? ""}
              </p>
              {cleanResult.backup_path && (
                <p style={{ margin: "4px 0 0" }}>
                  Автобэкап: <Mono>{cleanResult.backup_path}</Mono>
                </p>
              )}
              {cleanResult.preserved_sections && cleanResult.preserved_sections.length > 0 && (
                <p style={{ margin: "4px 0 0" }}>
                  Сохранено: {cleanResult.preserved_sections.join(", ")}
                </p>
              )}
            </div>
          )}
        </div>
      </div>

      <details className="zs-sos__details">
        <summary className="zs-sos__details-summary">{t.appealDetailsSummary}</summary>
        <div className="zs-sos__details-body">
          <Banner tone="warn" icon="alert" title={t.appealWarningTitle}>
            {t.appealWarningBody}
          </Banner>
          <ol className="zs-t-body zs-sos__list">
            <li>
              {t.appealSteps.connectionsPrefix}
              <Link
                href={t.connectionsUrl}
                onClick={(e) => {
                  e.preventDefault();
                  void openExternal(t.connectionsUrl);
                }}
              >
                {t.connectionsLinkText}
              </Link>
              {t.appealSteps.connectionsSuffix}
            </li>
            <li>{t.appealSteps.appealItem}</li>
          </ol>
        </div>
      </details>
    </Card>
  );
}
