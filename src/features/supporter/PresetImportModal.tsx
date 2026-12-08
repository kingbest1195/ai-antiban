import { useEffect, useState } from "react";
import { Badge, Banner, Button, Card, Modal } from "../../ui";
import { humanizeErrorText } from "../../shared/errors";
import { applyPresetDeepLink, previewPresetDeepLink, type SafePresetV1 } from "../../utils/api/supporter";
import "./supporter.css";

export interface PresetImportModalProps {
  deepLinkUrl: string | null;
  onClose: () => void;
  onApply?: (preset: SafePresetV1, rawUrl?: string) => Promise<unknown> | void;
  onPreview?: (preset: SafePresetV1 | null) => void;
}

export function PresetImportModal({ deepLinkUrl, onClose, onApply, onPreview }: PresetImportModalProps) {
  const [preset, setPreset] = useState<SafePresetV1 | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [applyError, setApplyError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [applying, setApplying] = useState(false);

  useEffect(() => {
    if (!deepLinkUrl) {
      setPreset(null);
      setError(null);
      setApplyError(null);
      onPreview?.(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    setApplyError(null);
    setPreset(null);
    onPreview?.(null);
    previewPresetDeepLink(deepLinkUrl)
      .then((parsed) => {
        if (active) {
          setPreset(parsed);
          onPreview?.(parsed);
        }
      })
      .catch((err) => {
        if (active) {
          setError(humanizeErrorText(err));
          onPreview?.(null);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [deepLinkUrl, onPreview]);

  if (!deepLinkUrl) return null;

  async function handleConfirm() {
    if (!preset || applying) return;
    setApplying(true);
    setApplyError(null);
    try {
      if (onApply) {
        await onApply(preset, deepLinkUrl ?? undefined);
      } else if (deepLinkUrl) {
        await applyPresetDeepLink(deepLinkUrl);
      }
      onClose();
    } catch (err) {
      setApplyError(humanizeErrorText(err));
    } finally {
      setApplying(false);
    }
  }

  return (
    <Modal
      open={Boolean(deepLinkUrl)}
      onClose={onClose}
      title="Импорт безопасного пресета"
      footer={
        <>
          <Button variant="quiet" onClick={onClose} disabled={applying}>
            Закрыть
          </Button>
          {preset && !error && (
            <Button variant="primary" onClick={handleConfirm} disabled={applying}>
              {applying ? "Применение…" : "Применить пресет"}
            </Button>
          )}
        </>
      }
    >
      <div className="zs-stack">
        {loading && (
          <p className="zs-modal-text">Проверяем содержимое ссылки по белому списку безопасности…</p>
        )}

        {error && (
          <Banner tone="danger" title="Пресет отклонён проверкой безопасности">
            {error}
          </Banner>
        )}

        {applyError && (
          <Banner tone="danger" title="Не удалось применить пресет">
            {applyError}
          </Banner>
        )}

        {preset && !error && (
          <>
            <Banner tone="ok" title="Безопасный пресет без секретов">
              Внутри только общие настройки маршрута. Пароли, локальные файлы и защита от утечек не затрагиваются и остаются включёнными.
            </Banner>

            <Card>
              <div className="zs-preset-grid">
                <div className="zs-preset-row">
                  <span className="zs-preset-row__label">Название</span>
                  <span className="zs-preset-row__value">{preset.name}</span>
                </div>
                {preset.label && (
                  <div className="zs-preset-row">
                    <span className="zs-preset-row__label">Подпись</span>
                    <span className="zs-preset-row__value">{preset.label}</span>
                  </div>
                )}
                {preset.preferred_country && (
                  <div className="zs-preset-row">
                    <span className="zs-preset-row__label">Рекомендуемая страна</span>
                    <Badge tone="info">{preset.preferred_country}</Badge>
                  </div>
                )}
                {typeof preset.ai_domains_only === "boolean" && (
                  <div className="zs-preset-row">
                    <span className="zs-preset-row__label">Режим трафика</span>
                    <span className="zs-preset-row__value">
                      {preset.ai_domains_only ? "Только домены ИИ" : "Общий маршрут"}
                    </span>
                  </div>
                )}
                {preset.sandbox_profile_hint && (
                  <div className="zs-preset-row">
                    <span className="zs-preset-row__label">Профиль браузера</span>
                    <Badge tone="neutral">{preset.sandbox_profile_hint}</Badge>
                  </div>
                )}
              </div>
            </Card>
          </>
        )}
      </div>
    </Modal>
  );
}
