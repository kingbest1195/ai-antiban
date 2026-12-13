import { useEffect, useState } from "react";
import { Badge, Banner, Button, Segmented, Sheet, Skeleton, Switch, cx } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { buildAiRhythmViewModel, buildVpnBetrayalsViewModel } from "../ai-dna/aiDnaModel";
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
const PERIOD_OPTIONS = [
  { value: "7" as WindowChoice, label: "7 дней" },
  { value: "30" as WindowChoice, label: "30 дней" },
];
const FORMAT_OPTIONS = [
  { value: "4:5" as ShareCardFormat, label: "4:5 (Threads / TG)" },
  { value: "16:9" as ShareCardFormat, label: "16:9 (X / Desktop)" },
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
  const maxHits = rhythmModel ? Math.max(1, ...rhythmModel.hourlyActivity) : 1;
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
        rhythmModel.products.map((item, idx) => (
          <div key={item.product} className="za-share__tool-row">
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
          </div>
        ))
      ) : (
        <p className="za-share__hint">Статистика по инструментам появится после первой сессии</p>
      )}
    </div>
  );

  const rhythmBlock = rhythmModel && (
    <div className="za-share__rhythm">
      <p className="za-share__k">
        Ритм по часам
        {rhythmModel.peakHour !== null ? ` · пик ${String(rhythmModel.peakHour).padStart(2, "0")}:00` : ""}
      </p>
      <div className="za-bars" aria-hidden="true">
        {rhythmModel.hourlyActivity.map((hits, hour) => (
          <i
            key={hour}
            className={cx(hour === rhythmModel.peakHour && hits > 0 && "on")}
            style={{ height: `${Math.max(10, Math.round((hits / maxHits) * 100))}%` }}
          />
        ))}
      </div>
      <div className="za-bars__axis">
        <span>00</span><span>06</span><span>12</span><span>18</span><span>23</span>
      </div>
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
          <span>Скрыть упоминания VPN/защиты</span>
          <Switch checked={hideVpn} aria-label="Скрыть упоминания VPN/защиты" onChange={handleToggleHideVpn} />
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
              Скачать PNG ({format})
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
              Подпись-вопрос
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
