import { useEffect, useState } from "react";
import { Badge, Banner, Button, Segmented, Sheet, Skeleton, Switch, cx } from "../../ui";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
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
  copyShareSummaryText,
  exportShareCardPng,
  renderShareCardBlob,
  type ShareCardFormat,
  type ShareCardPayload,
} from "../ai-dna/renderShareCard";
import { copyOrSaveFlexCardPng } from "../ai-dna/renderFlexCard";
import type { ShareCardTheme } from "../ai-dna/shareCardPrimitives";
import { VpnBetrayalsCard } from "../ai-dna/VpnBetrayalsCard";
import { resolveVpnBetrayalsFilename } from "../ai-dna/AiRhythmModal";
import { getAiRhythmStats, getV33State, setAiDnaHideVpn, type AiRhythmSummary } from "../../utils/api/aiDna";
import { humanizeErrorText } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import { FlexCardPreview } from "./FlexCardPreview";
import "./popups.css";
import "./trayPopover.css";

type WindowChoice = "7" | "30";
type ChartMode = "hours" | "weekdays";

const PERIOD_OPTIONS = [
  { value: "7" as WindowChoice, label: "7 дней" },
  { value: "30" as WindowChoice, label: "30 дней" },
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

/** Лист «Ваша неделя в ИИ»: интерактивная статистика + Zero-Leak Flex Card. */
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
  const [theme, setTheme] = useState<ShareCardTheme>("dark");
  const [chartMode, setChartMode] = useState<ChartMode>("hours");
  const [selectedHour, setSelectedHour] = useState<number | null>(null);
  const [selectedWeekday, setSelectedWeekday] = useState<number | null>(null);
  const [selectedProduct, setSelectedProduct] = useState<string | null>(null);
  const [summary, setSummary] = useState<AiRhythmSummary | null>(initialSummary ?? null);
  const [hideVpn, setHideVpn] = useState<boolean>(initialHideVpn);
  const [guardianState, setGuardianState] = useState<boolean>(Boolean(isGuardianProp));
  const [loading, setLoading] = useState<boolean>(!initialSummary);
  const [exporting, setExporting] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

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
    ? chartMode === "hours" ? rhythmModel.hourlyActivity : rhythmModel.weekdayActivity
    : [];
  const maxHits = Math.max(1, ...chartValues);
  const activeBarIdx = chartMode === "hours"
    ? (selectedHour ?? rhythmModel?.peakHour ?? null)
    : (selectedWeekday ?? rhythmModel?.peakWeekday ?? null);
  const activeBarHits = activeBarIdx !== null ? (chartValues[activeBarIdx] ?? 0) : null;
  const isPeakBar =
    activeBarIdx !== null &&
    activeBarHits !== null &&
    activeBarHits > 0 &&
    activeBarIdx === (chartMode === "hours" ? rhythmModel?.peakHour : rhythmModel?.peakWeekday);
  const activeBarLabel =
    activeBarIdx === null || activeBarHits === null
      ? null
      : chartMode === "hours"
        ? `${String(activeBarIdx).padStart(2, "0")}:00 — ${formatRequestsCount(activeBarHits)}${isPeakBar ? " · пик дня" : ""}`
        : `${WEEKDAY_LABELS[activeBarIdx] ?? ""} — ${formatRequestsCount(activeBarHits)}${isPeakBar ? " · пик недели" : ""}`;
  const activeProduct =
    rhythmModel?.products.find((p) => p.product === selectedProduct) ?? rhythmModel?.products[0] ?? null;

  const runCopyText = async (payload: ShareCardPayload) => {
    const ok = await copyShareSummaryText(payload);
    onToast?.(ok ? "Подпись-вопрос скопирована" : "Не удалось скопировать", "", ok ? "success" : "warning");
  };

  const runBetrayalExport = async (filename: string, mode: "save" | "copy") => {
    if (!betrayalsModel) return;
    const payload: ShareCardPayload = {
      variant: "vpn-betrayals",
      model: betrayalsModel,
      guardian: isGuardian,
      format,
      theme,
    };
    setExporting(true);
    try {
      if (mode === "save") {
        const res = await exportShareCardPng(payload, filename);
        onToast?.("Карточка сохранена", res.savedPath ?? res.filename, "success");
      } else {
        const blob = await renderShareCardBlob(payload);
        const res = await copyOrSaveFlexCardPng(blob, filename);
        onToast?.(
          res.mode === "copied" ? "Картинка скопирована" : "Картинка сохранена в файл — можно прикрепить",
          res.savedPath ?? res.filename,
          res.mode === "copied" ? "success" : "info",
        );
      }
    } catch (err) {
      onToast?.("Ошибка экспорта", humanizeErrorText(err), "error");
    } finally {
      setExporting(false);
    }
  };

  const heroDays = rhythmModel ? (rhythmModel.windowDays >= 20 ? 30 : 7) : Number(period);
  const heroBars = rhythmModel ? rhythmModel.hourlyActivity : [];
  const heroMaxHit = Math.max(1, ...heroBars);

  return (
    <Sheet
      open={open}
      wide
      onClose={onClose}
      aria-label="Ваша неделя в ИИ"
      className="za5-sheet-dlg za5-ton is-ok"
    >
      <div className="za5-sh-dh za5-sh-dh--week">
        <Button
          variant="quiet"
          size="sm"
          iconOnly
          icon="x"
          className="za5-sh-cls"
          aria-label="Закрыть"
          onClick={onClose}
        />
        <span className="za5-sh-eyebrow">Ваша неделя в ИИ</span>
        <h2 className="za5-sh-title za5-sh-title--week">{`${heroDays} дней\nбез утечек`}</h2>
        {rhythmModel && (
          <>
            <div className="za5-sh-week-stats">
              <span className="za5-sh-week-stat">
                <b>{formatAiHours(rhythmModel.estimatedAiHours)}</b>
                <span>с ИИ</span>
              </span>
              {!hideVpn ? (
                <span className="za5-sh-week-stat">
                  <b>{rhythmModel.windowInterceptedLeaks}</b>
                  <span>{pluralRu(rhythmModel.windowInterceptedLeaks, "обрыв поймали", "обрыва поймали", "обрывов поймали")}</span>
                </span>
              ) : (
                <span className="za5-sh-week-stat">
                  <b>{Math.max(0, summary?.active_days ?? 0)}</b>
                  <span>{pluralRu(Math.max(0, summary?.active_days ?? 0), "день активно", "дня активно", "дней активно")}</span>
                </span>
              )}
              {rhythmModel.products[0] && (
                <span className="za5-sh-week-stat">
                  <b>{rhythmModel.products[0].name}</b>
                  <span>чаще всего</span>
                </span>
              )}
            </div>
            <div className="za5-sh-week-bars" aria-hidden="true">
              {heroBars.map((hits, idx) => (
                <i
                  key={idx}
                  className={cx(hits > 0 && idx === rhythmModel.peakHour && "is-peak")}
                  style={{ height: `${Math.max(12, Math.round((hits / heroMaxHit) * 100))}%` }}
                />
              ))}
            </div>
          </>
        )}
        <div className="za5-sh-dog za5-sh-dog--week">
          <WatchdogMascot state="protected" mood="m-happy" variant="v51" guardian={isGuardian} decorative />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws za5-sh-paws--week">
          <WatchdogPaws mood="m-on" />
        </div>

        <div className="za5-sh-db">

        <div className="za-week-controls">
          <Segmented aria-label="Период" options={PERIOD_OPTIONS} value={period} onChange={handlePeriodChange} />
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

        {loading && !rhythmModel && (
          <div className="zs-skeleton-group" aria-busy="true">
            <Skeleton variant="block" height={120} />
            <Skeleton variant="block" height={140} />
          </div>
        )}

        {rhythmModel && (
          <>
            <div className="za-share__head" style={{ marginBottom: "12px" }}>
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
            </div>

          <div className="za-share__tools" aria-label="Баланс инструментов" style={{ marginBottom: "12px" }}>
            <p className="za-share__k">Баланс инструментов</p>
            {rhythmModel.products.map((item, idx) => (
              <button
                key={item.product}
                type="button"
                className="za-share__tool-row za-share__tool-btn"
                aria-pressed={activeProduct?.product === item.product}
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
            ))}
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
                      <span className="za-chipx">Отражено сбоев: {rhythmModel.windowInterceptedLeaks}</span>
                      <span className="za-chipx">
                        Без сбоев: {rhythmModel.leakFreeStreakDays} {pluralRu(rhythmModel.leakFreeStreakDays, "день", "дня", "дней")}
                      </span>
                    </>
                  )}
                </div>
              </div>
            )}
          </div>

          <div className="za-share__rhythm" style={{ marginBottom: "14px" }}>
            <div className="za-share__rhythm-head">
              <p className="za-share__k">
                {chartMode === "hours" ? "Ритм по часам" : "Ритм по дням недели"}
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
                const label = chartMode === "hours"
                  ? `${String(idx).padStart(2, "0")}:00 — ${formatRequestsCount(hits)}`
                  : `${WEEKDAY_LABELS[idx]} — ${formatRequestsCount(hits)}`;
                return (
                  <button
                    key={idx}
                    type="button"
                    className="za-bars__btn"
                    data-testid={chartMode === "hours" ? `week-bar-hour-${idx}` : `week-bar-day-${idx}`}
                    aria-label={label}
                    aria-pressed={idx === activeBarIdx}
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
            <div className={cx("za-bars__axis", chartMode === "weekdays" && "za-bars__axis--week")}>
              {chartMode === "hours"
                ? ["00", "06", "12", "18", "23"].map((h) => <span key={h}>{h}</span>)
                : WEEKDAY_LABELS.map((d) => <span key={d}>{d}</span>)}
            </div>
          </div>

          <FlexCardPreview
            model={rhythmModel}
            format={format}
            onFormatChange={setFormat}
            theme={theme}
            onThemeChange={setTheme}
            isGuardian={isGuardian}
            onToast={onToast}
            disabled={exporting}
            onCopyText={() => void runCopyText({ variant: "ai-rhythm", model: rhythmModel, format, theme })}
            copyTextLabel="Скопировать итоги текстом"
          />
        </>
      )}

      {betrayalsModel?.visible && (
        <div style={{ marginTop: "14px" }}>
          <VpnBetrayalsCard
            model={betrayalsModel}
            busy={exporting}
            onExportPng={() => void runBetrayalExport(resolveVpnBetrayalsFilename(hideVpn), "save")}
            onCopyImage={() => void runBetrayalExport(resolveVpnBetrayalsFilename(hideVpn), "copy")}
            onCopyText={() => void runCopyText({ variant: "vpn-betrayals", model: betrayalsModel, guardian: isGuardian, format, theme })}
          />
        </div>
      )}
        </div>
      </div>
    </Sheet>
  );
}
