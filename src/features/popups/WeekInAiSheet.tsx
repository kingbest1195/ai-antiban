import { useEffect, useState } from "react";
import { Badge, Banner, Button, Segmented, Sheet, Skeleton, Switch, cx } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { buildAiRhythmViewModel, buildVpnBetrayalsViewModel, formatProductName } from "../ai-dna/aiDnaModel";
import {
  copyShareCardImage,
  copyShareSummaryText,
  exportShareCardPng,
  renderShareCardBlob,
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

export interface WeekInAiSheetProps {
  open: boolean;
  onClose: () => void;
  onToast?: ShowToast;
  initialSummary?: AiRhythmSummary;
  initialHideVpn?: boolean;
  isGuardian?: boolean;
}

/** Лист «Твоя неделя в ИИ» DS v4: карточка статистики, локальный PNG без сети и VpnBetrayalsCard (§11.5 #13). */
export function WeekInAiSheet({
  open,
  onClose,
  onToast,
  initialSummary,
  initialHideVpn = false,
  isGuardian: isGuardianProp,
}: WeekInAiSheetProps) {
  const [period, setPeriod] = useState<WindowChoice>(
    initialSummary && initialSummary.window_days >= 20 ? "30" : "7",
  );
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
        setHideVpn(v33.ai_dna_hide_vpn);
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

  const runExportPng = async (payload: ShareCardPayload, filename: string) => {
    setExporting(true);
    setSavedNotice(null);
    try {
      const res = await exportShareCardPng(payload, filename);
      const notice = res.savedPath ? `Сохранено в ${res.savedPath}` : `Файл ${res.filename} готов.`;
      setSavedNotice(notice);
      onToast?.("Карточка 4:5 сохранена", notice, "success");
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
        onToast?.("Картинка скопирована", "Карточка 1080×1350 готова для вставки.", "success");
        return;
      }
      await copyShareSummaryText(payload);
      onToast?.("Скопирован текст карточки", "Сохраните файл кнопкой «Скачать PNG».", "info");
    } finally {
      setExporting(false);
    }
  };

  const runCopyText = async (payload: ShareCardPayload) => {
    const ok = await copyShareSummaryText(payload);
    onToast?.(ok ? "Текст скопирован" : "Не удалось скопировать", "", ok ? "success" : "warning");
  };

  return (
    <Sheet open={open} wide onClose={onClose} title="Твой ритм в ИИ">
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px", marginBottom: "12px" }}>
        <Segmented aria-label="Период" options={PERIOD_OPTIONS} value={period} onChange={handlePeriodChange} />
        <label style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontSize: "13px", color: "var(--ink-2)" }}>
          <span>Скрыть VPN/страну</span>
          <Switch checked={hideVpn} aria-label="Скрыть упоминание VPN/страны" onChange={handleToggleHideVpn} />
        </label>
      </div>

      {error && (
        <Banner tone="danger" icon="alert" title="Не удалось загрузить статистику">
          {error}
        </Banner>
      )}
      {savedNotice && (
        <Banner tone="ok" icon="check" title="Карточка 4:5 сохранена">
          {savedNotice}
        </Banner>
      )}

      {loading && !rhythmModel && (
        <div className="zs-skeleton-group" aria-busy="true">
          <Skeleton variant="block" height={120} />
          <Skeleton variant="block" height={140} />
        </div>
      )}

      {rhythmModel && (
        <div className="za-week">
          <div className="za-share" aria-label="Карточка для соцсетей">
            <div style={{ display: "flex", alignItems: "center", gap: "12px" }}>
              <WatchdogMascot state="protected" size={44} variant="v4" guardian={isGuardian} decorative />
              <div style={{ flex: 1, minWidth: 0 }}>
                <p className="za-share__k">{rhythmModel.windowLabel} · твой архетип</p>
                <p className="za-share__arch">{rhythmModel.archetype.title}</p>
              </div>
              {isGuardian && <Badge tone="warn">Страж Заставы</Badge>}
            </div>
            <p className="za-lead">{rhythmModel.archetype.tagline}</p>
            <div className="za-share__grid">
              {rhythmModel.metrics.map((metric) => (
                <div key={metric.id}>
                  <p className="za-share__k">{metric.label}</p>
                  <p className="za-share__v zs-mono">{metric.value}</p>
                </div>
              ))}
            </div>
            <div>
              <p className="za-share__k" style={{ marginBottom: "6px" }}>
                Когда сидишь в ИИ · пик в {String(rhythmModel.peakHour).padStart(2, "0")}:00
              </p>
              <div className="za-bars" aria-hidden="true">
                {rhythmModel.hourlyActivity.map((hits, hour) => (
                  <i
                    key={hour}
                    className={cx(hour === rhythmModel.peakHour && hits > 0 && "za-bar--peak")}
                    style={{ height: `${Math.max(12, Math.round((hits / maxHits) * 100))}%` }}
                  />
                ))}
              </div>
              <div className="za-bars__axis">
                <span>00</span><span>06</span><span>12</span><span>18</span><span>23</span>
              </div>
            </div>
            {summary && summary.product_totals.length > 0 && (
              <div style={{ display: "flex", flexDirection: "column", gap: "6px" }} aria-label="Доли нейросетей">
                <p className="za-share__k">Доля по нейросетям</p>
                {summary.product_totals.map((item) => (
                  <div key={item.product} style={{ display: "grid", gridTemplateColumns: "92px minmax(0, 1fr) 36px", alignItems: "center", gap: "8px" }}>
                    <span style={{ fontSize: "12px", color: "var(--ink-2)" }}>{formatProductName(item.product)}</span>
                    <div style={{ height: "6px", borderRadius: "999px", background: "var(--bg-3)", overflow: "hidden" }}>
                      <div style={{ width: `${Math.max(4, item.share_pct)}%`, height: "100%", borderRadius: "999px", background: "var(--brand)" }} />
                    </div>
                    <span className="zs-mono" style={{ fontSize: "12px", color: "var(--ink-2)", textAlign: "right" }}>{item.share_pct}%</span>
                  </div>
                ))}
              </div>
            )}
            <div className="za-share__foot">
              <span>Застава · бесплатная защита ИИ-аккаунтов</span>
              <span className="zs-mono" style={{ fontSize: "12px" }}>zastava.site</span>
            </div>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            <Button
              variant="primary"
              icon="download"
              disabled={exporting}
              onClick={() => void runExportPng({ variant: "ai-rhythm", model: rhythmModel, guardian: isGuardian }, `zastava-ai-rhythm-${rhythmModel.windowDays}d.png`)}
            >
              Скачать PNG (4:5)
            </Button>
            <Button
              icon="copy"
              disabled={exporting}
              onClick={() => void runCopyImage({ variant: "ai-rhythm", model: rhythmModel, guardian: isGuardian })}
            >
              Копировать картинку
            </Button>
            <Button
              variant="quiet"
              icon="copy"
              disabled={exporting}
              onClick={() => void runCopyText({ variant: "ai-rhythm", model: rhythmModel, guardian: isGuardian })}
            >
              Скопировать текст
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
              void runExportPng({ variant: "vpn-betrayals", model: betrayalsModel, guardian: isGuardian }, resolveVpnBetrayalsFilename(hideVpn))
            }
            onCopyImage={() => void runCopyImage({ variant: "vpn-betrayals", model: betrayalsModel, guardian: isGuardian })}
            onCopyText={() => void runCopyText({ variant: "vpn-betrayals", model: betrayalsModel, guardian: isGuardian })}
          />
        </div>
      )}
    </Sheet>
  );
}
