import { useEffect } from "react";
import type { GuardRecoveredPayload } from "../../types";
import { formatIp } from "../../shared/lib/format";
import { formatCountryWithCode } from "../../shared/lib/country";
import { Badge, Button } from "../../ui";
import { WatchdogMascot } from "../mascot";

export const RECOVERY_TOAST_AUTO_CLOSE_MS = 4000;

export interface RecoveryToastViewProps {
  payload: GuardRecoveredPayload;
  hideIpMode: boolean;
  onDismiss: () => void;
}

/** Краткая зелёная карточка восстановления доверенного VPN (автозакрытие через 4с, клик или Esc). */
export function RecoveryToastView({ payload, hideIpMode, onDismiss }: RecoveryToastViewProps) {
  useEffect(() => {
    const timer = window.setTimeout(onDismiss, RECOVERY_TOAST_AUTO_CLOSE_MS);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onDismiss();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("keydown", onKey);
    };
  }, [onDismiss]);

  const ipLabel = formatIp(payload.ip, hideIpMode);
  const countryLabel = formatCountryWithCode(payload.country);

  return (
    <div
      className="zs-dialog zs-recovery-card za-pop"
      role="status"
      aria-live="polite"
      onClick={onDismiss}
    >
      <div className="zs-dialog__head">
        <span className="zs-dialog__mascot">
          <WatchdogMascot state="protected" reactions={["happy"]} size={40} variant="v4" decorative />
        </span>
        <div className="zs-recovery-card__body">
          <div className="zs-recovery-card__title-row">
            <h2 className="zs-dialog__title">VPN вернулся — можно работать</h2>
            <Badge tone="ok">{payload.pinned ? "Закреплён" : "Доверен"}</Badge>
          </div>
          <p className="zs-dialog__text">
            {countryLabel ? `${countryLabel} · ` : ""}
            <span className="zs-mono">{ipLabel}</span>
          </p>
        </div>
        <Button
          variant="quiet"
          size="sm"
          iconOnly
          icon="x"
          aria-label="Закрыть уведомление"
          onClick={(e) => {
            e.stopPropagation();
            onDismiss();
          }}
        />
      </div>
    </div>
  );
}
