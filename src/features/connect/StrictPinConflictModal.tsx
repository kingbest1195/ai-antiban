import type { StrictPinConflict } from "../../types/tunnel";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp } from "../../shared/lib/format";
import { Button, Icon, Modal } from "../../ui";

export interface StrictPinConflictModalProps {
  conflict: StrictPinConflict | null;
  hideIpMode?: boolean;
  busy?: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

/** Модалка 1-клик переключения строгого закрепления IP (Decision A2). */
export function StrictPinConflictModal({
  conflict,
  hideIpMode = false,
  busy = false,
  onCancel,
  onConfirm,
}: StrictPinConflictModalProps) {
  if (!conflict) {
    return null;
  }

  const pinnedCountry = conflict.pinned_country
    ? formatCountryWithCode(conflict.pinned_country) || conflict.pinned_country
    : "не определена";
  const pinnedIp = formatIp(conflict.pinned_ip, hideIpMode);
  const targetExitIp = conflict.target_exit_ip
    ? formatIp(conflict.target_exit_ip, hideIpMode)
    : null;

  return (
    <Modal
      open={Boolean(conflict)}
      onClose={busy ? () => {} : onCancel}
      title="Обновить закреплённый IP?"
      closeOnBackdrop={!busy}
      footer={
        <div className="zc-pin-modal__actions" data-testid="strict-pin-modal-actions">
          <Button
            variant="secondary"
            disabled={busy}
            onClick={onCancel}
            data-testid="strict-pin-cancel-btn"
          >
            Отмена
          </Button>
          <Button
            variant="primary"
            disabled={busy}
            onClick={onConfirm}
            data-testid="strict-pin-confirm-btn"
          >
            {busy ? "Обновляем…" : "Обновить и подключить"}
          </Button>
        </div>
      }
    >
      <div className="zc-pin-modal" data-testid="strict-pin-conflict-modal">
        <p className="zc-pin-modal__text">
          Обновить закреплённый IP для защиты аккаунта? Сейчас закреплён{" "}
          <span className="zs-mono">{pinnedIp}</span> ({pinnedCountry}), вы выбрали{" "}
          <strong>{conflict.target_name}</strong>. Автоматические переключения без вашего
          участия останутся заблокированы.
        </p>

        <div className="zs-route-diff">
          <div className="zs-route-diff__cols">
            <div className="zs-route-diff__col">
              <span className="zs-route-diff__label">Сейчас закреплён</span>
              <span className="zs-route-diff__country">{pinnedCountry}</span>
              <span className="zs-mono">{pinnedIp}</span>
            </div>
            <Icon name="arrow" size={16} className="zs-route-diff__arrow" />
            <div className="zs-route-diff__col">
              <span className="zs-route-diff__label">Выбранный сервер</span>
              <span className="zs-route-diff__country">{conflict.target_name}</span>
              {targetExitIp && <span className="zs-mono">{targetExitIp}</span>}
            </div>
          </div>
        </div>
      </div>
    </Modal>
  );
}
