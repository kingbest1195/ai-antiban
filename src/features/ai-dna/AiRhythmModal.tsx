import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { Badge, Banner, Button, Icon, Modal, Segmented, Skeleton, Switch, cx } from "../../ui";
import type { ShowToast } from "../../shared/hooks";
import { getAiRhythmStats, getV33State, setAiDnaHideVpn } from "../../utils/api/aiDna";
import type { AiRhythmSummary } from "../../utils/api/aiDna";
import { WatchdogMascot } from "../mascot";
import { buildAiRhythmViewModel, buildVpnBetrayalsViewModel } from "./aiDnaModel";
import {
  copyShareCardImage,
  copyShareSummaryText,
  exportShareCardPng,
  renderShareCardBlob,
} from "./renderShareCard";
import type { ShareCardPayload } from "./renderShareCard";
import { VpnBetrayalsCard } from "./VpnBetrayalsCard";
import "./aiDna.css";

export interface AiRhythmModalProps {
  open: boolean;
  onClose: () => void;
  onToast?: ShowToast;
  /** Опциональный слот для ночного маскота (Wave 2C передаёт WatchdogMascot state="night"). */
  mascotSlot?: ReactNode;
  /** Начальные данные для синхронного рендера/тестов. */
  initialSummary?: AiRhythmSummary;
  initialHideVpn?: boolean;
}

type WindowChoice = "7" | "30";
const WINDOW_OPTIONS: { value: WindowChoice; label: string }[] = [
  { value: "7", label: "7 дней" },
  { value: "30", label: "30 дней" },
];

/** Выбирает имя PNG-файла второй карточки с учётом режима скрытия VPN. */
export function resolveVpnBetrayalsFilename(hideVpn: boolean): string {
  return hideVpn ? "zastava-saved-sessions.png" : "zastava-vpn-betrayals.png";
}

/** Модалка «Твоя неделя в ИИ / AI-ритм» и боевой карточки «Предательства моего VPN». */
export function AiRhythmModal({
  open,
  onClose,
  onToast,
  mascotSlot,
  initialSummary,
  initialHideVpn = false,
}: AiRhythmModalProps) {
  const [windowChoice, setWindowChoice] = useState<WindowChoice>(
    initialSummary && initialSummary.window_days >= 20 ? "30" : "7",
  );
  const [summary, setSummary] = useState<AiRhythmSummary | null>(initialSummary ?? null);
  const [hideVpn, setHideVpn] = useState<boolean>(initialHideVpn);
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
    Promise.all([getAiRhythmStats(Number(windowChoice)), getV33State()])
      .then(([nextSummary, v33]) => {
        if (!active) return;
        setSummary(nextSummary);
        setHideVpn(v33.ai_dna_hide_vpn);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [open, windowChoice, initialSummary]);

  const handleWindowChange = (next: WindowChoice) => {
    setWindowChoice(next);
    if (initialSummary) setSummary({ ...initialSummary, window_days: Number(next) });
  };

  const handleToggleHideVpn = async (next: boolean) => {
    const prev = hideVpn;
    setHideVpn(next);
    try {
      const updated = await setAiDnaHideVpn(next);
      setHideVpn(updated.ai_dna_hide_vpn);
    } catch (err) {
      setHideVpn(prev);
      onToast?.("Не удалось сохранить настройку", err instanceof Error ? err.message : String(err), "error");
    }
  };

  const rhythmModel = summary ? buildAiRhythmViewModel(summary, hideVpn) : null;
  const betrayalsModel = summary ? buildVpnBetrayalsViewModel(summary, hideVpn) : null;

  const runExportPng = async (payload: ShareCardPayload, filename: string) => {
    setExporting(true);
    setSavedNotice(null);
    try {
      const result = await exportShareCardPng(payload, filename);
      const notice = result.savedPath
        ? `Сохранено в ${result.savedPath}`
        : `Файл ${result.filename} готов к публикации.`;
      setSavedNotice(notice);
      onToast?.("Карточка 4:5 сохранена", notice, "success");
    } catch (err) {
      onToast?.("Не удалось сохранить PNG", err instanceof Error ? err.message : String(err), "error");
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
      const textCopied = await copyShareSummaryText(payload);
      onToast?.(
        textCopied ? "Скопирован текст карточки" : "Буфер обмена недоступен",
        "WebView ограничил копирование картинки — сохраните файл кнопкой «Скачать PNG (4:5)».",
        "info",
      );
    } catch (err) {
      onToast?.("Ошибка копирования", err instanceof Error ? err.message : String(err), "error");
    } finally {
      setExporting(false);
    }
  };

  const runCopyText = async (payload: ShareCardPayload) => {
    const ok = await copyShareSummaryText(payload);
    onToast?.(
      ok ? "Текст скопирован" : "Не удалось скопировать текст",
      ok ? "Краткая сводка готова для Threads или Telegram." : "Попробуйте сохранить PNG-карточку.",
      ok ? "success" : "warning",
    );
  };

  const maxHourHits = rhythmModel ? Math.max(1, ...rhythmModel.hourlyActivity) : 1;

  return (
    <Modal open={open} onClose={onClose} title="Твой ритм в ИИ" className="zs-aidna-modal" footer={<Button onClick={onClose}>Закрыть</Button>}>
      <div className="zs-aidna">
        <div className="zs-aidna__toolbar">
          <Segmented aria-label="Период статистики AI-ритма" options={WINDOW_OPTIONS} value={windowChoice} onChange={handleWindowChange} />
          {rhythmModel?.sessionBadge && <Badge tone="info" icon="pulse">{rhythmModel.sessionBadge}</Badge>}
        </div>

        <div className="zs-aidna__privacy">
          <div className="zs-aidna__privacy-copy">
            <span className="zs-aidna__privacy-title">Скрыть упоминание VPN/страны</span>
            <span className="zs-aidna__privacy-sub">Убирает упоминания VPN и страны с карточки — можно смело постить</span>
          </div>
          <Switch checked={hideVpn} onChange={handleToggleHideVpn} aria-label="Скрыть упоминание VPN/страны" />
        </div>

        {error && <Banner tone="danger" icon="alert" title="Не удалось загрузить ритм">{error}</Banner>}

        {savedNotice && <Banner tone="ok" icon="check" title="Карточка 4:5 сохранена">{savedNotice}</Banner>}

        {loading && !rhythmModel && (
          <div className="zs-skeleton-group" aria-busy="true">
            <Skeleton variant="block" height={120} />
            <Skeleton variant="block" height={140} />
          </div>
        )}

        {rhythmModel && (
          <section className="zs-aidna-card" aria-label={rhythmModel.title}>
            <div className="zs-aidna-card__head">
              <div className="zs-aidna-card__titles">
                <div className="zs-aidna-card__kicker"><Badge tone="ok" icon="pulse">{rhythmModel.windowLabel}</Badge></div>
                <h3 className="zs-aidna-card__title">{rhythmModel.title}</h3>
                <p className="zs-aidna-card__sub">{rhythmModel.subtitle}</p>
              </div>
              <div className="zs-aidna-mascot-wrap">
                {mascotSlot ?? <WatchdogMascot state="night" size={48} decorative />}
              </div>
            </div>

            <div className="zs-aidna-archetype">
              <span className="zs-aidna-archetype__label">Твой архетип</span>
              <h4 className="zs-aidna-archetype__name">{rhythmModel.archetype.title}</h4>
              <p className="zs-aidna-archetype__tag">{rhythmModel.archetype.tagline}</p>
            </div>

            <div className="zs-aidna-grid">
              {rhythmModel.metrics.map((metric, idx) => (
                <div key={metric.id} className={cx("zs-aidna-metric", idx >= 2 && "zs-aidna-metric--accent")}>
                  <span className="zs-aidna-metric__label">{metric.label}</span>
                  <span className="zs-aidna-metric__value">{metric.value}</span>
                  <span className="zs-aidna-metric__hint">{metric.hint}</span>
                </div>
              ))}
            </div>

            <div className="zs-aidna-hours" aria-label="Активность по часам суток">
              <div className="zs-aidna-hours__head"><span>00:00</span><span>Когда сидишь в ИИ</span><span>23:00</span></div>
              <div className="zs-aidna-hours__bars">
                {rhythmModel.hourlyActivity.map((hits, hour) => (
                  <span
                    key={hour}
                    className={cx("zs-aidna-hours__bar", hour === rhythmModel.peakHour && hits > 0 && "zs-aidna-hours__bar--peak")}
                    style={{ height: `${Math.max(12, Math.round((hits / maxHourHits) * 100))}%` }}
                  />
                ))}
              </div>
            </div>

            <div className="zs-aidna-calm"><Icon name="shield" size={14} /><span>{rhythmModel.calmProtectionLine}</span></div>

            <div className="zs-aidna-actions">
              <Button size="sm" variant="primary" icon="download" disabled={exporting} onClick={() => runExportPng({ variant: "ai-rhythm", model: rhythmModel }, `zastava-ai-rhythm-${rhythmModel.windowDays}d.png`)}>
                Скачать PNG (4:5)
              </Button>
              <Button size="sm" icon="copy" disabled={exporting} onClick={() => runCopyImage({ variant: "ai-rhythm", model: rhythmModel })}>
                Копировать картинку
              </Button>
              <Button size="sm" variant="quiet" icon="copy" disabled={exporting} onClick={() => runCopyText({ variant: "ai-rhythm", model: rhythmModel })}>
                Текст
              </Button>
            </div>
          </section>
        )}

        {betrayalsModel?.visible && (
          <VpnBetrayalsCard
            model={betrayalsModel}
            busy={exporting}
            onExportPng={() => runExportPng({ variant: "vpn-betrayals", model: betrayalsModel }, resolveVpnBetrayalsFilename(hideVpn))}
            onCopyImage={() => runCopyImage({ variant: "vpn-betrayals", model: betrayalsModel })}
            onCopyText={() => runCopyText({ variant: "vpn-betrayals", model: betrayalsModel })}
          />
        )}
      </div>
    </Modal>
  );
}
