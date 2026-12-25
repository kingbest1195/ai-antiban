import {
  COOLDOWN_OVERRIDE_COPY,
  type CooldownOverrideInfo,
} from "../errors/cooldownOverride";
import { Button, Modal } from "../../ui";

export interface CooldownOverrideModalProps {
  prompt: CooldownOverrideInfo | null;
  busy?: boolean;
  onWait: () => void;
  onConfirmOverride: () => void;
}

/** DS v4 модалка подтверждения обхода 4-часового cooldown после смены IP. */
export function CooldownOverrideModal({
  prompt,
  busy = false,
  onWait,
  onConfirmOverride,
}: CooldownOverrideModalProps) {
  if (!prompt) {
    return null;
  }

  return (
    <Modal
      open={Boolean(prompt)}
      onClose={busy ? () => {} : onWait}
      title={COOLDOWN_OVERRIDE_COPY.title}
      closeOnBackdrop={!busy}
      className="zs-modal--wide"
      footer={
        <>
          <Button
            variant="danger"
            disabled={busy}
            onClick={onConfirmOverride}
            data-testid="cooldown-override-confirm-btn"
          >
            {busy ? COOLDOWN_OVERRIDE_COPY.confirmingButton : COOLDOWN_OVERRIDE_COPY.confirmButton}
          </Button>
          <Button
            variant="primary"
            disabled={busy}
            onClick={onWait}
            data-testid="cooldown-override-wait-btn"
          >
            {COOLDOWN_OVERRIDE_COPY.waitButton}
          </Button>
        </>
      }
    >
      <p className="zs-modal-text" data-testid="cooldown-override-body">
        {COOLDOWN_OVERRIDE_COPY.body(prompt.remainingSecs)}
      </p>
    </Modal>
  );
}
