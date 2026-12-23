import { useEffect, useState } from "react";
import { Badge, Banner, Button, Segmented, Sheet, Skeleton, Switch, cx } from "../../ui";
import { WatchdogMascot } from "../mascot";
import {
  WEEKDAY_LABELS,
  buildAiRhythmViewModel,
  buildVpnBetrayalsViewModel,
  formatAiHours,
  formatLongestSession,
  formatRequestsCount,
  pluralRu,
} from "../ai-dna/aiDnaModel";
import {
  copyShareCardImage,
  copyShareSummaryText,
  exportShareCardPng,
  getShareCardDimensions,
  renderShareCardBlob,
  type ShareCardFormat,
  type ShareCardPayload,
} from "../ai-dna/renderShareCard";
import { VpnBetrayalsCard } from "../ai-dna/VpnBetrayalsCard";
import { resolveVpnBetrayalsFilename } from "../ai-dna/AiRhythmModal";
import { getAiRhythmStats, getV33State, setAiDnaHideVpn, type AiRhythmSummary } from "../../utils/api/aiDna";
import { humanizeErrorText } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import "./popups.css";

type WindowChoice = "7" | "30";
type ChartMode = "hours" | "weekdays";
const PERIOD_OPTIONS = [
  { value: "7" as WindowChoice, label: "7 дней" },
  { value: "30" as WindowChoice, label: "30 дней" },
];
const FORMAT_OPTIONS = [
  { value: "4:5" as ShareCardFormat, label: "4:5 (Threads / TG)" },
  { value: "16:9" as ShareCardFormat, label: "16:9 (X / Desktop)" },
];
const CHART_MODE_OPTIONS = [
  { value: "hours" as ChartMode, label: "По часам (0–23)" },
  { value: "weekdays" as ChartMode, label: "По дням (Пн–Вс)" },
];

export interface WeekInAiSheetProps {
  open: boolean;
  onClose: () => void;
  onToast?: ShowToast;
  initialSummary?: AiRhythmSummary;
  initialHideVpn?: boolean;
  initialFormat?: ShareCardFormat;
  isGuardian?: boolean;
}

/** Лист «Твоя неделя в ИИ» DS v4: плоский Linear/Raycast дизайн, 4:5 и 16:9 PNG, подпись-вопрос. */
export function WeekInAiSheet({
  open,
  onClose,
  onToast,
  initialSummary,
  initialHideVpn = true,
  initialFormat = "4:5",
  isGuardian: isGuardianProp,
}: WeekInAiSheetProps) {
  const [period, setPeriod] = useState<WindowChoice>(
    initialSummary && initialSummary.window_days >= 20 ? "30" : "7",
  );
  const [format, setFormat] = useState<ShareCardFormat>(initialFormat);
  const [chartMode, setChartMode] = useState<ChartMode>("hours");
  const [selectedHour, setSelectedHour] = useState<number | null>(null);
  const [selectedWeekday, setSelectedWeekday] = useState<number | null>(null);
  const [selectedProduct, setSelectedProduct] = useState<string | null>(null);
  const [summary, setSummary] = useState<AiRhythmSummary | null>(initialSummary ?? null);
  const [hideVpn, setHideVpn] = useState<boolean>(initialHideVpn);
  const [guardianState, setGuardianState] = useState<boolean>(Boolean(isGuardianProp));
  const [loading, setLoading] = useState<boolean>(!initialSummary);
  const [exporting, setExporting] = useState<boolean>(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) setSavedNotice(null);
  }, [open]);

  useEffect(() => {
    if (!open || initialSummary) return;
    let active = true;
    setLoading(true);
    setError(null);
    Promise.all([getAiRhythmStats(Number(period)), getV33State()])
      .then(([nextSummary, v33]) => {
        if (!active) return;
        setSummary(nextSummary);
        setGuardianState(Boolean(v33.supporter));
      })
      .catch((err) => {
        if (active) setError(humanizeErrorText(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [open, period, initialSummary]);

  const handlePeriodChange = (next: WindowChoice) => {
    setPeriod(next);
    if (initialSummary) setSummary({ ...initialSummary, window_days: Number(next) });
  };

  const handleToggleHideVpn = async (next: boolean) => {
    const prev = hideVpn;
    setHideVpn(next);
    try {
      const updated = await setAiDnaHideVpn(next);
      setHideVpn(updated.ai_dna_hide_vpn);
    } catch {
      setHideVpn(prev);
    }
  };

  const isGuardian = isGuardianProp ?? guardianState;
  const rhythmModel = summary ? buildAiRhythmViewModel(summary, hideVpn) : null;
  const betrayalsModel = summary ? buildVpnBetrayalsViewModel(summary, hideVpn) : null;
  const chartValues = rhythmModel
    ? chartMode === "hours"
      ? rhythmModel.hourlyActivity
      : rhythmModel.weekdayActivity
    : [];
  const maxHits = Math.max(1, ...chartValues);
  const activeHourIdx = selectedHour ?? rhythmModel?.peakHour ?? null;
  const activeWeekdayIdx = selectedWeekday ?? rhythmModel?.peakWeekday ?? null;
  const activeBarIdx = chartMode === "hours" ? activeHourIdx : activeWeekdayIdx;
  const activeBarHits = activeBarIdx !== null ? (chartValues[activeBarIdx] ?? 0) : null;
  const activeBarPeak =
    activeBarIdx !== null &&
    activeBarHits !== null &&
    activeBarHits > 0 &&
    activeBarIdx === (chartMode === "hours" ? rhythmModel?.peakHour : rhythmModel?.peakWeekday);
  const activeBarLabel =
    activeBarIdx === null || activeBarHits === null
      ? null
      : chartMode === "hours"
        ? `${String(activeBarIdx).padStart(2, "0")}:00 — ${formatRequestsCount(activeBarHits)}${activeBarPeak ? " · пик дня" : ""}`
        : `${WEEKDAY_LABELS[activeBarIdx] ?? ""} — ${formatRequestsCount(activeBarHits)}${activeBarPeak ? " · пик недели" : ""}`;
  const activeProduct =
    rhythmModel?.products.find((p) => p.product === selectedProduct) ?? rhythmModel?.products[0] ?? null;
  const dims = getShareCardDimensions(format);

  const runExportPng = async (payload: ShareCardPayload, filename: string) => {
    setExporting(true);
    setSavedNotice(null);
    try {
      const res = await exportShareCardPng(payload, filename);
      const notice = res.savedPath ? `Сохранено в ${res.savedPath}` : `Файл ${res.filename} готов.`;
      setSavedNotice(notice);
      onToast?.(`Карточка ${format} сохранена`, notice, "success");
    } catch (err) {
      onToast?.("Не удалось сохранить PNG", humanizeErrorText(err), "error");
    } finally {
      setExporting(false);
    }
  };

  const runCopyImage = async (payload: ShareCardPayload) => {
    setExporting(true);
    try {
      const blob = await renderShareCardBlob(payload);
      if (await copyShareCardImage(blob)) {
        onToast?.("Картинка скопирована", `Карточка ${dims.width}×${dims.height} готова для вставки.`, "success");
        return;
      }
      await copyShareSummaryText(payload);
      onToast?.("Скопирована подпись-вопрос", "Сохраните файл кнопкой «Скачать PNG».", "info");
    } finally {
      setExporting(false);
    }
  };

  const runCopyText = async (payload: ShareCardPayload) => {
    const ok = await copyShareSummaryText(payload);
    onToast?.(ok ? "Подпись-вопрос скопирована" : "Не удалось скопировать", "", ok ? "success" : "warning");
  };

  const headerBlock = rhythmModel && (
    <div className="za-share__head">
      <div className="za-share__head-copy">
        <div className="za-share__kicker-row">
          <p className="za-share__kicker zs-mono">
            ЗАСТАВА · {(rhythmModel.sessionBadge ?? (rhythmModel.windowDays === 30 ? "МЕСЯЦ В ИИ" : "НЕДЕЛЯ В ИИ")).toUpperCase()}
          </p>
          {isGuardian && <Badge tone="warn">Страж Заставы</Badge>}
        </div>
        <p className="za-share__arch">{rhythmModel.archetype.title}</p>
        <p className="za-lead">{rhythmModel.archetype.tagline}</p>
      </div>
      <WatchdogMascot state="night" size={48} variant="v4" guardian={isGuardian} decorative />
    </div>
  );

  const metricsBlock = rhythmModel && (
    <div className="za-share__metrics3">
      {rhythmModel.metrics.map((metric, idx) => (
        <div key={metric.id} className="za-share__metric">
          <p className="za-share__k">{metric.label}</p>
          <p className={cx("za-share__v zs-mono", idx === 0 && "za-share__v--brand")}>{metric.value}</p>
          <p className="za-share__hint">{metric.hint}</p>
        </div>
      ))}
    </div>
  );

  const toolsBlock = rhythmModel && (
    <div className="za-share__tools" aria-label="Баланс инструментов">
      <p className="za-share__k">Баланс инструментов</p>
      {rhythmModel.products.length > 0 ? (
        <>
          {rhythmModel.products.map((item, idx) => {
            const isSelected = activeProduct?.product === item.product;
            return (
              <button
                key={item.product}
                type="button"
                className="za-share__tool-row za-share__tool-btn"
                aria-pressed={isSelected}
                data-testid={`week-tool-${item.product}`}
                onClick={() => setSelectedProduct(item.product)}
              >
                <span className="za-share__tool-name">{item.name}</span>
                <div className="za-share__tool-track">
                  <div
                    className={cx("za-share__tool-fill", idx === 0 && "za-share__tool-fill--top")}
                    style={{ width: `${Math.max(4, item.sharePct)}%` }}
                  />
                </div>
                <span className={cx("za-share__tool-pct zs-mono", idx === 0 && "za-share__tool-pct--top")}>
                  {item.sharePct}%
                </span>
              </button>
            );
          })}
          {activeProduct && (
            <div className="za-share__tool-detail" data-testid="week-tool-detail">
              <span className="za-share__tool-detail-title">
                {activeProduct.name} · {formatRequestsCount(activeProduct.hits)} ({activeProduct.sharePct}%)
              </span>
              <div className="za-share__tool-stats">
                <span className="za-chipx">Время в ИИ: {formatAiHours(rhythmModel.estimatedAiHours)}</span>
                <span className="za-chipx">Сессия: {formatLongestSession(rhythmModel.longestSessionMins)}</span>
                {!hideVpn && (
                  <>
                    <span className="za-chipx">
                      Отражено сбоев: {rhythmModel.windowInterceptedLeaks}
                    </span>
                    <span className="za-chipx">
                      Без сбоев: {rhythmModel.leakFreeStreakDays} {pluralRu(rhythmModel.leakFreeStreakDays, "день", "дня", "дней")}
                    </span>
                  </>
                )}
              </div>
            </div>
          )}
        </>
      ) : (
        <p className="za-share__hint">Статистика по инструментам появится после первой сессии</p>
      )}
    </div>
  );

  const rhythmBlock = rhythmModel && (
    <div className="za-share__rhythm">
      <div className="za-share__rhythm-head">
        <p className="za-share__k">
          {chartMode === "hours" ? "Ритм по часам" : "Ритм по дням недели"}
          {chartMode === "hours" && rhythmModel.peakHour !== null
            ? ` · пик ${String(rhythmModel.peakHour).padStart(2, "0")}:00`
            : chartMode === "weekdays" && rhythmModel.peakWeekday !== null
              ? ` · пик ${WEEKDAY_LABELS[rhythmModel.peakWeekday]}`
              : ""}
        </p>
        <Segmented
          aria-label="Режим графика активности"
          options={CHART_MODE_OPTIONS}
          value={chartMode}
          onChange={setChartMode}
        />
      </div>
      {activeBarLabel && (
        <p className="za-bars__callout zs-mono" data-testid="week-chart-callout">
          {activeBarLabel}
        </p>
      )}
      <div className="za-bars" role="group" aria-label={chartMode === "hours" ? "Активность по часам 0–23" : "Активность по дням недели Пн–Вс"}>
        {chartValues.map((hits, idx) => {
          const isPeak = hits > 0 && idx === (chartMode === "hours" ? rhythmModel.peakHour : rhythmModel.peakWeekday);
          const isSelected = idx === activeBarIdx;
          const barTitle = chartMode === "hours"
            ? `${String(idx).padStart(2, "0")}:00 — ${formatRequestsCount(hits)}`
            : `${WEEKDAY_LABELS[idx]} — ${formatRequestsCount(hits)}`;
          return (
            <button
              key={idx}
              type="button"
              className="za-bars__btn"
              data-testid={chartMode === "hours" ? `week-bar-hour-${idx}` : `week-bar-day-${idx}`}
              aria-label={barTitle}
              aria-pressed={isSelected}
              onClick={() => (chartMode === "hours" ? setSelectedHour(idx) : setSelectedWeekday(idx))}
              onMouseEnter={() => (chartMode === "hours" ? setSelectedHour(idx) : setSelectedWeekday(idx))}
              onFocus={() => (chartMode === "hours" ? setSelectedHour(idx) : setSelectedWeekday(idx))}
            >
              <span
                className={cx("za-bars__bar", isPeak && "on")}
                style={{ height: `${Math.max(10, Math.round((hits / maxHits) * 100))}%` }}
              />
            </button>
          );
        })}
      </div>
      {chartMode === "hours" ? (
        <div className="za-bars__axis">
          <span>00</span><span>06</span><span>12</span><span>18</span><span>23</span>
        </div>
      ) : (
        <div className="za-bars__axis za-bars__axis--week">
          {WEEKDAY_LABELS.map((day) => (
            <span key={day}>{day}</span>
          ))}
        </div>
      )}
    </div>
  );

  const rhythmPayload: ShareCardPayload | null = rhythmModel
    ? { variant: "ai-rhythm", model: rhythmModel, guardian: isGuardian, format }
    : null;

  return (
    <Sheet open={open} wide onClose={onClose} title="Твоя неделя в ИИ">
      <div className="za-week-controls">
        <div className="za-week-controls__seg">
          <Segmented aria-label="Период" options={PERIOD_OPTIONS} value={period} onChange={handlePeriodChange} />
          <Segmented aria-label="Формат карточки" options={FORMAT_OPTIONS} value={format} onChange={setFormat} />
        </div>
        <label className="za-week-controls__privacy">
          <span>Скрыть страну/VPN</span>
          <Switch checked={hideVpn} aria-label="Скрыть страну/VPN" onChange={handleToggleHideVpn} />
        </label>
      </div>

      {error && (
        <Banner tone="danger" icon="alert" title="Не удалось загрузить статистику">
          {error}
        </Banner>
      )}
      {savedNotice && (
        <Banner tone="ok" icon="check" title={`Карточка ${format} сохранена`}>
          {savedNotice}
        </Banner>
      )}

      {loading && !rhythmModel && (
        <div className="zs-skeleton-group" aria-busy="true">
          <Skeleton variant="block" height={120} />
          <Skeleton variant="block" height={140} />
        </div>
      )}

      {rhythmModel && rhythmPayload && (
        <div className={cx("za-week", format === "16:9" && "za-week--landscape")}>
          <div
            className={cx("za-share", format === "16:9" && "za-share--wide")}
            data-format={format}
            aria-label={`Карточка ${format} для соцсетей`}
          >
            {format === "16:9" ? (
              <div className="za-share__cols">
                <div className="za-share__col">
                  {headerBlock}
                  {metricsBlock}
                </div>
                <div className="za-share__col za-share__col--right">
                  {toolsBlock}
                  {rhythmBlock}
                </div>
              </div>
            ) : (
              <>
                {headerBlock}
                {metricsBlock}
                {toolsBlock}
                {rhythmBlock}
              </>
            )}
            <div className="za-share__foot">
              <span>{rhythmModel.calmProtectionLine}</span>
              <span className="zs-mono">zastava.site</span>
            </div>
          </div>

          <div className="za-week__actions">
            <Button
              variant="primary"
              icon="download"
              disabled={exporting}
              onClick={() => void runExportPng(rhythmPayload, `zastava-ai-rhythm-${rhythmModel.windowDays}d-${format === "16:9" ? "16x9" : "4x5"}.png`)}
            >
              Сохранить PNG ({format})
            </Button>
            <Button
              icon="copy"
              disabled={exporting}
              onClick={() => void runCopyImage(rhythmPayload)}
            >
              Копировать картинку
            </Button>
            <Button
              variant="quiet"
              icon="copy"
              disabled={exporting}
              onClick={() => void runCopyText(rhythmPayload)}
            >
              Скопировать итоги текстом
            </Button>
          </div>
        </div>
      )}

      {betrayalsModel?.visible && (
        <div style={{ marginTop: "14px" }}>
          <VpnBetrayalsCard
            model={betrayalsModel}
            busy={exporting}
            onExportPng={() =>
              void runExportPng({ variant: "vpn-betrayals", model: betrayalsModel, guardian: isGuardian, format }, resolveVpnBetrayalsFilename(hideVpn))
            }
            onCopyImage={() => void runCopyImage({ variant: "vpn-betrayals", model: betrayalsModel, guardian: isGuardian, format })}
            onCopyText={() => void runCopyText({ variant: "vpn-betrayals", model: betrayalsModel, guardian: isGuardian, format })}
          />
        </div>
      )}
    </Sheet>
  );
}
