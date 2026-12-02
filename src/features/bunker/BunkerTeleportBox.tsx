import { Button, Select } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { TeleportTarget } from "../../types";

export interface BunkerTeleportBoxProps {
  target: TeleportTarget;
  teleporting: boolean;
  copiedPrompt: boolean;
  onChangeTarget: (target: TeleportTarget) => void;
  onTeleport: () => void;
}

/** Блок Context Teleport и генерации `RESTORE_PROMPT.md` без отправки данных в сеть. */
export function BunkerTeleportBox({
  target,
  teleporting,
  copiedPrompt,
  onChangeTarget,
  onTeleport,
}: BunkerTeleportBoxProps) {
  return (
    <div className="zs-bunker__prompt-box zs-bunker__block">
      <p className="zs-bunker__prompt-title">{copy.actions.promptBoxTitle}</p>
      <p className="zs-bunker__prompt-sub">{copy.actions.copyPromptSub}</p>
      <Select
        label={copy.actions.teleport.formatLabel}
        value={target}
        options={[...copy.actions.teleport.options]}
        onChange={(e) => onChangeTarget(e.target.value as TeleportTarget)}
      />
      <Button
        size="sm"
        variant="secondary"
        icon={copiedPrompt ? "check" : "copy"}
        className="zs-bunker__prompt-btn"
        disabled={teleporting}
        onClick={onTeleport}
      >
        {teleporting
          ? copy.actions.teleport.exportingBtn
          : copiedPrompt
            ? copy.actions.teleport.doneBtn
            : copy.actions.teleport.exportBtn}
      </Button>
    </div>
  );
}
