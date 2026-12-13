import { useEffect, useState } from "react";
import { Badge, Banner, Button, Mono } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { humanizeErrorText } from "../../shared/errors";
import {
  applySetupBundle,
  extractSetupBundleCode,
  previewSetupBundle,
  rollbackLastSetupBundle,
  type SetupBundleApplyResult,
  type SetupBundlePreview,
} from "../../utils/api/setupBundle";
import "./popups.css";

export interface SetupBundlePreviewViewProps {
  codeOrLink: string;
  initialPreview?: SetupBundlePreview | null;
  onClose?: () => void;
  onConfirmSetupBundle?: (codeOrLink: string, pairGuard: boolean) => Promise<SetupBundleApplyResult | void>;
  onRollbackSetupBundle?: () => Promise<void>;
}

/** Модальный предпросмотр «Кода настройки» (`ZSTV-XXXX-XXXX` / `zastava://setup/...`) и откат. */
export function SetupBundlePreviewView({
  codeOrLink,
  initialPreview = null,
  onClose,
  onConfirmSetupBundle,
  onRollbackSetupBundle,
}: SetupBundlePreviewViewProps) {
  const [preview, setPreview] = useState<SetupBundlePreview | null>(initialPreview);
  const [loading, setLoading] = useState<boolean>(!initialPreview);
  const [error, setError] = useState<string | null>(null);
  const [pairGuard, setPairGuard] = useState<boolean>(true);
  const [busy, setBusy] = useState<boolean>(false);
  const [applied, setApplied] = useState<SetupBundleApplyResult | null>(null);
  const [rolledBackMsg, setRolledBackMsg] = useState<string | null>(null);

  useEffect(() => {
    if (initialPreview) {
      setPreview(initialPreview);
      setLoading(false);
      setError(null);
      return;
    }
    let active = true;
    setLoading(true);
    setError(null);
    setApplied(null);
    setRolledBackMsg(null);
    previewSetupBundle(codeOrLink)
      .then((res) => {
        if (active) setPreview(res);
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
  }, [codeOrLink, initialPreview]);

  const displayCode = preview?.code ?? extractSetupBundleCode(codeOrLink) ?? codeOrLink;
  const expiryLabel = preview?.expires_at
    ? new Date(preview.expires_at).toLocaleString("ru-RU", {
        day: "2-digit",
        month: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      })
    : null;

  const handleApply = async () => {
    if (busy || !preview) return;
    setBusy(true);
    setError(null);
    try {
      const shouldPair = preview.has_guard_pairing_code ? pairGuard : false;
      if (onConfirmSetupBundle) {
        const res = await onConfirmSetupBundle(codeOrLink, shouldPair);
        if (res) setApplied(res);
        onClose?.();
      } else {
        const res = await applySetupBundle(codeOrLink, shouldPair);
        setApplied(res);
      }
    } catch (err) {
      setError(humanizeErrorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      if (onRollbackSetupBundle) {
        await onRollbackSetupBundle();
        setRolledBackMsg("Настройки до применения кода восстановлены.");
      } else {
        const res = await rollbackLastSetupBundle();
        setRolledBackMsg(res.message);
      }
      setApplied(null);
    } catch (err) {
      setError(humanizeErrorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="zp-win zp-win--inline zp-pad" role="dialog" aria-label="Код настройки">
      <div className="zp-head">
        <WatchdogMascot state="protected" size={40} variant="v4" decorative />
        <div style={{ flex: 1, minWidth: 0 }}>
          <h2 className="zp-title">Код настройки</h2>
          <p className="zp-reason">Без паролей и доступа к компьютеру — вы просто вставляете один код</p>
        </div>
      </div>

      {loading && (
        <div className="zp-fact">
          <p className="zp-reason" style={{ margin: 0 }}>
            Проверяем код <Mono>{displayCode}</Mono> и готовим список изменений…
          </p>
        </div>
      )}

      {error && (
        <div style={{ marginTop: "12px" }}>
          <Banner tone="danger" icon="alert" title="Не удалось применить код настройки">
            {error}
          </Banner>
        </div>
      )}

      {rolledBackMsg && (
        <div style={{ marginTop: "12px" }}>
          <Banner tone="info" icon="check" title="Изменения отменены">
            {rolledBackMsg}
          </Banner>
        </div>
      )}

      {applied && !rolledBackMsg && (
        <div style={{ marginTop: "12px" }}>
          <Banner
            tone="ok"
            icon="check"
            title="Настройки применены"
            action={
              applied.can_rollback ? (
                <Button size="sm" variant="secondary" disabled={busy} onClick={() => void handleRollback()}>
                  Откатить изменения
                </Button>
              ) : undefined
            }
          >
            Все ваши прежние ключи и профили сохранены.
          </Banner>
        </div>
      )}

      {preview && !loading && !applied && !rolledBackMsg && (
        <div className="zp-fact" style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          <div className="zp-route">
            <Mono>{preview.code}</Mono>
            <Badge tone="ok" icon="check">
              Проверен
            </Badge>
            {expiryLabel && <span className="zp-reason" style={{ margin: 0 }}>до {expiryLabel}</span>}
          </div>

          {preview.routes_to_add.length > 0 && (
            <div>
              <span className="zs-t-label">Маршруты</span>
              <ul style={{ margin: "4px 0 0 16px", padding: 0 }}>
                {preview.routes_to_add.map((r) => (
                  <li key={r.name} className="zp-reason" style={{ margin: "2px 0" }}>
                    {r.summary_ru}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {preview.settings_to_change.length > 0 && (
            <div>
              <span className="zs-t-label">Сетевые настройки</span>
              <ul style={{ margin: "4px 0 0 16px", padding: 0 }}>
                {preview.settings_to_change.map((item) => (
                  <li key={item} className="zp-reason" style={{ margin: "2px 0" }}>
                    {item}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {preview.shields_to_enable.length > 0 && (
            <div>
              <span className="zs-t-label">Защита программ</span>
              <ul style={{ margin: "4px 0 0 16px", padding: 0 }}>
                {preview.shields_to_enable.map((item) => (
                  <li key={item} className="zp-reason" style={{ margin: "2px 0" }}>
                    {item}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {preview.clean_room_to_create && (
            <p className="zp-reason" style={{ margin: 0 }}>
              <b>Чистая комната:</b> {preview.clean_room_to_create}
            </p>
          )}

          {preview.has_guard_pairing_code && (
            <label
              style={{
                display: "flex",
                alignItems: "center",
                gap: "8px",
                marginTop: "4px",
                cursor: "pointer",
                fontSize: "13px",
              }}
            >
              <input
                type="checkbox"
                checked={pairGuard}
                onChange={(e) => setPairGuard(e.target.checked)}
                style={{ accentColor: "var(--brand)", width: "16px", height: "16px" }}
              />
              <span>Подключить уведомления в Telegram</span>
            </label>
          )}
        </div>
      )}

      <div className="zp-btns">
        <Button variant="quiet" disabled={busy} onClick={onClose}>
          {applied || rolledBackMsg ? "Закрыть" : "Не сейчас"}
        </Button>
        {preview && !loading && !applied && !rolledBackMsg && (
          <Button variant="primary" disabled={busy} onClick={() => void handleApply()}>
            {busy ? "Применяем…" : "Применить настройки"}
          </Button>
        )}
      </div>
    </section>
  );
}
