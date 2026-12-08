import { Banner, Button, Icon, cx } from "../../ui";
import { ErrorDetailsSpoiler, MAX_VISIBLE_TOASTS, selectVisibleToasts } from "../../shared/errors";
import type { ToastItem } from "../../shared/hooks";
import "./popups.css";

export interface ToastsOverlayProps {
  toasts: ToastItem[];
  onDismiss?: (id: string) => void;
  onClearAll?: () => void;
  /** Статичный режим для витрины Popups (вместо fixed/absolute угла). */
  inline?: boolean;
}

const TONE_CLASS: Record<ToastItem["tone"], string> = {
  ok: "zp-toast--ok",
  warn: "zp-toast--warn",
  danger: "zp-toast--err",
  info: "zp-toast--info",
  neutral: "zp-toast--info",
};

const TONE_ICON: Record<ToastItem["tone"], "check" | "info" | "alert"> = {
  ok: "check",
  warn: "alert",
  danger: "alert",
  info: "info",
  neutral: "info",
};

/** Стек тостов DS v4: максимум 3 видимых, склейка `×N`, кнопка «Закрыть все» при >= 2. */
export function ToastsOverlay({ toasts, onDismiss, onClearAll, inline = false }: ToastsOverlayProps) {
  const visible = selectVisibleToasts(toasts, MAX_VISIBLE_TOASTS);
  if (visible.length === 0) return null;

  return (
    <div className={cx("zp-toasts", inline && "zp-toasts--static")} aria-live="polite">
      {visible.length >= 2 && onClearAll && (
        <Button size="sm" variant="quiet" className="zp-toasts__clear" onClick={onClearAll}>
          Закрыть все
        </Button>
      )}
      {visible.map((toast, idx) => (
        <div key={toast.id} className={cx("zp-toast", TONE_CLASS[toast.tone], idx % 2 === 0 ? "zp-toast--a" : "zp-toast--b")}>
          <div className="zp-toast__row">
            <Icon name={TONE_ICON[toast.tone]} size={16} />
            <span className="zp-toast__t">{toast.title}</span>
            {toast.count && toast.count > 1 && <span className="zp-toast__n">×{toast.count}</span>}
            {toast.action && (
              <Button size="sm" variant="quiet" onClick={toast.action.onClick}>
                {toast.action.label}
              </Button>
            )}
            {onDismiss && (
              <Button
                variant="quiet"
                size="sm"
                iconOnly
                icon="x"
                aria-label="Закрыть"
                onClick={() => onDismiss(toast.id)}
              />
            )}
          </div>
          {toast.description && <p className="zp-toast__s">{toast.description}</p>}
          <span className="zp-toast__bar" aria-hidden="true" />
        </div>
      ))}
    </div>
  );
}

export interface ErrorLevelsViewProps {
  hideIpMode?: boolean;
  onRetry?: () => void;
}

/** Иерархия ошибок DS v4 (уровни 0–3 + Single-Surface Rule + ErrorDetailsSpoiler). */
export function ErrorLevelsView({ hideIpMode = false, onRetry }: ErrorLevelsViewProps) {
  return (
    <section className="zp-win zp-win--inline zp-win--wide zp-pad" aria-label="Уровни ошибок">
      <div className="zp-levels">
        <div className="zp-rule">
          <Icon name="shield" size={16} />
          <span>
            <b>Одна поверхность за раз.</b> Никогда окно + красный баннер + красный тост одновременно. Сырые ошибки — только под спойлером «Детали для поддержки».
          </span>
        </div>

        <div className="zp-level">
          <p className="zs-overline">Уровень 0 · сбой короче 4 секунд</p>
          <span className="zp-strip">
            <span className="za-dot za-dot--warn za-dot--live" aria-hidden="true" />
            Переподключаемся…
          </span>
          <p className="zp-note">Только строка у статуса. Ни окон, ни звуков.</p>
        </div>

        <div className="zp-level">
          <p className="zs-overline">Уровень 1 · справились сами</p>
          <div className="zp-toast zp-toast--info" style={{ position: "relative", maxWidth: "380px" }}>
            <div className="zp-toast__row">
              <Icon name="refresh" size={16} />
              <span className="zp-toast__t">Соединение восстановлено за 6 с</span>
            </div>
          </div>
        </div>

        <div className="zp-level">
          <p className="zs-overline">Уровень 2 · нужна одна кнопка</p>
          <Banner
            tone="warn"
            icon="alert"
            title="Не получается проверить адрес"
            action={
              onRetry ? (
                <Button size="sm" onClick={onRetry}>
                  Проверить ещё раз
                </Button>
              ) : undefined
            }
          >
            <p>Запросы к ИИ на паузе, обычные сайты работают. Обычно помогает переподключить VPN.</p>
            <ErrorDetailsSpoiler
              rawDetail={"entry DNS lookup timed out after 3000ms\nprobe ipinfo: Connection refused"}
              hideIpMode={hideIpMode}
              title="Не получается проверить адрес"
            />
          </Banner>
        </div>

        <div className="zp-level">
          <p className="zs-overline">Уровень 3 · риск для аккаунта</p>
          <p className="zp-note">
            Отдельное окно поверх всех окон — «Застава остановила Claude». Баннер и тост в этот момент не показываем.
          </p>
        </div>
      </div>
    </section>
  );
}
