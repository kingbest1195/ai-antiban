import { useEffect, useMemo, useRef, useState } from "react";
import { Badge, Banner, Button, Segmented, cx } from "../../ui";
import type { AiRhythmViewModel } from "../ai-dna/aiDnaModel";
import {
  copyOrSaveFlexCardPng,
  getFlexCardFallbackIconSvg,
  prepareSanitizedFlexContent,
  renderFlexCardBlob,
  renderFlexCardToCanvas,
} from "../ai-dna/renderFlexCard";
import {
  resolveShareCardPalette,
  saveOrDownloadShareCardPng,
  type ShareCardFormat,
  type ShareCardTheme,
} from "../ai-dna/shareCardPrimitives";
import { humanizeErrorText } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import "../overview/resetRadarUi.css";

const FLEX_FORMAT_OPTIONS = [
  { value: "4:5" as ShareCardFormat, label: "4:5 (Threads)" },
  { value: "16:9" as ShareCardFormat, label: "16:9" },
];

const FLEX_THEME_OPTIONS = [
  { value: "dark" as ShareCardTheme, label: "Тёмная" },
  { value: "light" as ShareCardTheme, label: "Светлая" },
];

export interface FlexCardPreviewProps {
  model: AiRhythmViewModel;
  format: ShareCardFormat;
  onFormatChange: (next: ShareCardFormat) => void;
  theme?: ShareCardTheme;
  onThemeChange?: (next: ShareCardTheme) => void;
  isGuardian?: boolean;
  onToast?: ShowToast;
  onCopyText?: () => void;
  copyTextLabel?: string;
  disabled?: boolean;
}

/** Превью Zero-Leak Flex Card с переключателями 4:5/16:9, Тёмная/Светлая и WKWebView-фоллбэком. */
export function FlexCardPreview({
  model,
  format,
  onFormatChange,
  theme: themeProp,
  onThemeChange,
  isGuardian = false,
  onToast,
  onCopyText,
  copyTextLabel = "Текст",
  disabled = false,
}: FlexCardPreviewProps) {
  const [innerTheme, setInnerTheme] = useState<ShareCardTheme>("dark");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  const theme = themeProp ?? innerTheme;
  const setTheme = (next: ShareCardTheme) => {
    setInnerTheme(next);
    onThemeChange?.(next);
  };

  const filename = useMemo(() => {
    const ratio = format === "16:9" ? "16x9" : "4x5";
    return `zastava-flex-${model.windowDays}d-${ratio}-${theme}.png`;
  }, [model.windowDays, format, theme]);

  const sanitized = useMemo(() => {
    try {
      return { data: prepareSanitizedFlexContent(model), err: null as string | null };
    } catch (err) {
      return { data: null, err: humanizeErrorText(err) };
    }
  }, [model]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || !sanitized.data) return;
    try {
      renderFlexCardToCanvas(
        canvas,
        { model, format, theme, guardian: isGuardian },
        resolveShareCardPalette(theme),
      );
      setError(null);
    } catch (err) {
      setError(humanizeErrorText(err));
    }
  }, [model, format, theme, isGuardian, sanitized.data]);

  const handleSave = async () => {
    setBusy(true); setNotice(null); setError(null);
    try {
      const blob = await renderFlexCardBlob({ model, format, theme, guardian: isGuardian });
      const res = await saveOrDownloadShareCardPng(blob, filename);
      const msg = res.savedPath ? `Сохранено в ${res.savedPath}` : `Файл ${res.filename} готов.`;
      setNotice(msg);
      onToast?.("PNG сохранён", msg, "success");
    } catch (err) {
      const msg = humanizeErrorText(err);
      setError(msg); onToast?.("Не удалось сохранить PNG", msg, "error");
    } finally { setBusy(false); }
  };

  const handleCopy = async () => {
    setBusy(true); setNotice(null); setError(null);
    try {
      const blob = await renderFlexCardBlob({ model, format, theme, guardian: isGuardian });
      const res = await copyOrSaveFlexCardPng(blob, filename);
      if (res.mode === "copied") {
        setNotice("Картинка скопирована в буфер обмена.");
        onToast?.("Картинка скопирована", "Можно сразу вставить в Threads или Telegram.", "success");
      } else {
        setNotice(res.savedPath ? `Картинка сохранена в файл — можно прикрепить (${res.savedPath}).` : "Картинка сохранена в файл — можно прикрепить.");
        onToast?.("Картинка сохранена в файл — можно прикрепить", res.savedPath ?? res.filename, "info");
      }
    } catch (err) {
      const msg = humanizeErrorText(err);
      setError(msg); onToast?.("Не удалось скопировать картинку", msg, "error");
    } finally { setBusy(false); }
  };

  const actionDisabled = disabled || busy || Boolean(sanitized.err);

  return (
    <section
      className={cx("za-week", format === "16:9" && "za-week--landscape")}
      aria-label="Публичная карточка Zero-Leak"
      data-testid="flex-card-preview"
      data-format={format}
      data-theme={theme}
    >
      <div className="za-week-controls">
        <div className="za-week-controls__seg">
          <Segmented
            aria-label="Формат карточки"
            options={FLEX_FORMAT_OPTIONS}
            value={format}
            onChange={onFormatChange}
          />
          <Segmented
            aria-label="Тема карточки"
            options={FLEX_THEME_OPTIONS}
            value={theme}
            onChange={setTheme}
          />
        </div>
        <Badge tone="ok" icon="shield">Без IP и личных данных</Badge>
      </div>

      {(error || sanitized.err) && (
        <Banner tone="danger" icon="alert" title="Экспорт заблокирован">
          {error ?? sanitized.err}
        </Banner>
      )}
      {notice && (
        <Banner tone="ok" icon="check" title="Готово">
          {notice}
        </Banner>
      )}

      {sanitized.data && (
        <div className={cx("za-share", format === "16:9" && "za-share--wide")} data-format={format} data-theme={theme}>
          <canvas
            ref={canvasRef}
            className="za-flex-canvas"
            aria-label={`Превью карточки ${format}, тема ${theme === "dark" ? "тёмная" : "светлая"}`}
          />
          {sanitized.data.products.length > 0 && (
            <div className="za-share__tool-stats" data-testid="flex-card-fallback-icons">
              {sanitized.data.products.map((item) => {
                const svg = getFlexCardFallbackIconSvg(item.product);
                return (
                  <span key={item.product} className="za-chipx" data-fallback-icon={item.product}>
                    {svg ? (
                      <span
                        aria-hidden="true"
                        style={{ display: "inline-flex", width: 14, height: 14, marginRight: 4, verticalAlign: "middle" }}
                        dangerouslySetInnerHTML={{ __html: svg }}
                      />
                    ) : null}
                    {item.safeName} {item.sharePct}%
                  </span>
                );
              })}
            </div>
          )}
        </div>
      )}

      <div className="za-week__actions">
        <Button variant="primary" icon="copy" disabled={actionDisabled} onClick={() => void handleCopy()}>
          Копировать картинку
        </Button>
        <Button icon="download" disabled={actionDisabled} onClick={() => void handleSave()}>
          Сохранить PNG ({format})
        </Button>
        {onCopyText && (
          <Button variant="quiet" icon="copy" disabled={disabled || busy} onClick={onCopyText}>
            {copyTextLabel}
          </Button>
        )}
      </div>
    </section>
  );
}
