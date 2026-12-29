import { useEffect, useId, useRef, useState } from "react";
import { Banner, Button, Field, Icon, Modal, Mono, Spinner } from "../../ui";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
import { humanizeAppError } from "../../shared/errors";
import { writeClipboard } from "../../shared/lib/clipboard";
import type { ShowToast } from "../../shared/hooks";
import {
  saveDiagnosticBundle,
  sendBugReport,
  type SavedDiagnosticResult,
} from "../../utils/api/diagnostics";
import "./bugReport.css";
import "./trayPopover.css";

const MIN_DESC_LEN = 5;
const MAX_DESC_LEN = 2000;
const TELEGRAM_RE = /^@?[A-Za-z0-9_]{3,32}$/;

export interface BugReportV4ModalProps {
  open: boolean;
  onClose: () => void;
  onToast?: ShowToast;
}

/** Модалка отправки отчёта о проблеме и сохранения очищенной диагностики (DS v4). */
export function BugReportV4Modal({ open, onClose, onToast }: BugReportV4ModalProps) {
  const descId = useId();
  const [description, setDescription] = useState("");
  const [telegramHandle, setTelegramHandle] = useState("");
  const [descError, setDescError] = useState<string | null>(null);
  const [tgError, setTgError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"send" | "save" | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitRawDetail, setSubmitRawDetail] = useState<string | null>(null);
  const [copiedDetail, setCopiedDetail] = useState(false);
  const [sentMessage, setSentMessage] = useState<string | null>(null);
  const [savedFile, setSavedFile] = useState<SavedDiagnosticResult | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!open) return;
    setDescError(null);
    setTgError(null);
    setSubmitError(null);
    setSubmitRawDetail(null);
    setCopiedDetail(false);
  }, [open]);

  const validateForSend = (): boolean => {
    const trimmedDesc = description.trim();
    const trimmedTg = telegramHandle.trim();
    let ok = true;

    if (trimmedDesc.length < MIN_DESC_LEN) {
      setDescError(`Опишите проблему подробнее (минимум ${MIN_DESC_LEN} символов).`);
      ok = false;
    } else if (trimmedDesc.length > MAX_DESC_LEN) {
      setDescError(`Слишком длинное описание (максимум ${MAX_DESC_LEN} символов).`);
      ok = false;
    } else {
      setDescError(null);
    }

    if (trimmedTg.length > 0 && !TELEGRAM_RE.test(trimmedTg)) {
      setTgError("Укажите корректный ник в формате @username (3–32 символа).");
      ok = false;
    } else {
      setTgError(null);
    }
    return ok;
  };

  const handleSend = async () => {
    if (busy || !validateForSend()) return;
    setBusy("send");
    setSubmitError(null);
    setSubmitRawDetail(null);
    setCopiedDetail(false);
    setSentMessage(null);
    try {
      const res = await sendBugReport(
        description.trim(),
        telegramHandle.trim() || undefined,
      );
      setSentMessage(res.message);
      onToast?.("Отчёт отправлен", res.message, "success");
    } catch (err) {
      const h = humanizeAppError(err);
      setSubmitError(`${h.title}. ${h.description}`);
      setSubmitRawDetail(h.rawDetail);
    } finally {
      setBusy(null);
    }
  };

  const handleSaveFile = async () => {
    if (busy) return;
    setBusy("save");
    setSubmitError(null);
    setSubmitRawDetail(null);
    setCopiedDetail(false);
    try {
      const res = await saveDiagnosticBundle(
        description.trim() || undefined,
        telegramHandle.trim() || undefined,
      );
      setSavedFile(res);
      onToast?.("Файл диагностики сохранён", res.filename, "success");
    } catch (err) {
      const h = humanizeAppError(err);
      setSubmitError(`${h.title}. ${h.description}`);
      setSubmitRawDetail(h.rawDetail);
    } finally {
      setBusy(null);
    }
  };

  const handleCopyDetail = async () => {
    const text = submitRawDetail ?? submitError;
    if (!text) return;
    const ok = await writeClipboard(text);
    if (ok) {
      setCopiedDetail(true);
      onToast?.("Детали скопированы", "Можно вставить их в сообщение поддержке.", "success");
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => setCopiedDetail(false), 2400);
    } else {
      onToast?.("Не удалось скопировать", "Буфер обмена сейчас занят.", "error");
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Сообщить о проблеме"
      className="za5-sheet-dlg za5-ton"
      footer={
        <div className="zp-bug-foot">
          <Button
            variant="secondary"
            size="sm"
            icon="download"
            disabled={busy !== null}
            onClick={() => void handleSaveFile()}
          >
            {busy === "save" ? (
              <>
                <Spinner size={14} /> Сохраняем…
              </>
            ) : (
              "Сохранить файл для лички"
            )}
          </Button>
          <Button
            variant="primary"
            size="sm"
            disabled={busy !== null}
            onClick={() => void handleSend()}
          >
            {busy === "send" ? (
              <>
                <Spinner size={14} /> Отправляем…
              </>
            ) : (
              "Отправить в Telegram"
            )}
          </Button>
        </div>
      }
    >
      <div className="za5-sh-dh za5-sh-dh--sm">
        <Button
          variant="quiet"
          size="sm"
          iconOnly
          icon="x"
          className="za5-sh-cls"
          aria-label="Закрыть"
          onClick={onClose}
        />
        <h2 className="za5-sh-title za5-sh-title--sm">Нашли баг?</h2>
        <p className="za5-sh-sub">Прочитаем каждый отчёт. Ключей и IP в нём нет</p>
        <div className="za5-sh-dog za5-sh-dog--sm">
          <WatchdogMascot variant="v51" state="alert" mood="m-ask" decorative />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws za5-sh-paws--sm">
          <WatchdogPaws mood="m-on" />
        </div>

        <div className="za5-sh-db">

        <div className="zp-bug-form">
        <div className="zs-field">
          <div className="zp-bug-counter-row">
            <label className="zs-field__label" htmlFor={descId}>
              Что случилось?
            </label>
            <span className="zp-bug-counter">
              {description.trim().length} / {MAX_DESC_LEN}
            </span>
          </div>
          <textarea
            id={descId}
            className="zp-bug-textarea"
            rows={4}
            maxLength={MAX_DESC_LEN}
            placeholder="Например: после смены сети Claude завис на проверке или песочница не открыла страницу…"
            value={description}
            aria-invalid={descError ? true : undefined}
            onChange={(e) => {
              setDescription(e.target.value);
              if (descError) setDescError(null);
            }}
          />
          {descError && (
            <span className="zs-field__help zs-field__help--error">{descError}</span>
          )}
        </div>

        <Field
          label="Ваш Telegram для ответа (необязательно)"
          placeholder="@username"
          value={telegramHandle}
          error={tgError ?? undefined}
          onChange={(e) => {
            setTelegramHandle(e.target.value);
            if (tgError) setTgError(null);
          }}
        />

        <div className="zp-bug-privacy">
          <Icon name="shield" size={14} />
          <span>Соберём версию, маршруты и логи без ключей, паролей и реальных IP</span>
        </div>

        {submitError && (
          <Banner
            tone="danger"
            icon="alert"
            title="Не удалось выполнить"
            action={
              submitRawDetail ? (
                <Button
                  size="sm"
                  variant="secondary"
                  icon={copiedDetail ? "check" : "copy"}
                  onClick={() => void handleCopyDetail()}
                  data-testid="bug-report-copy-detail-btn"
                >
                  {copiedDetail ? "Скопировано" : "Скопировать детали"}
                </Button>
              ) : undefined
            }
          >
            {submitError}
          </Banner>
        )}

        {sentMessage && (
          <Banner tone="ok" icon="check" title="Отправлено">
            {sentMessage}
          </Banner>
        )}

        {savedFile && (
          <Banner tone="ok" icon="check" title="Файл диагностики сохранён">
            <Mono>{savedFile.path}</Mono>
          </Banner>
        )}
        </div>
        </div>
      </div>
    </Modal>
  );
}
