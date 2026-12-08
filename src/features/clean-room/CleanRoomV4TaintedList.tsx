import { Button, ExpandRow, Mono, Rows } from "../../ui";
import { cleanRoom as copy } from "../../shared/copy/ru/cleanRoom";
import { formatIp } from "../../shared/lib/format";

export interface CleanRoomV4TaintedListProps {
  taintedEntries: readonly string[];
  hideIpMode: boolean;
  open: boolean;
  busyId: string | null;
  onToggle: () => void;
  onUntaint: (ip: string, displayIp: string) => void;
}

/** Раскрывающийся список помеченных IP (`Tainted IPs`) с разблокировкой. */
export function CleanRoomV4TaintedList({
  taintedEntries,
  hideIpMode,
  open,
  busyId,
  onToggle,
  onUntaint,
}: CleanRoomV4TaintedListProps) {
  if (taintedEntries.length === 0) return null;

  return (
    <Rows className="zs-settings__rows">
      <ExpandRow
        icon="alert"
        tone="warn"
        title={copy.sandbox.profileCard.taintedIpsTitle(taintedEntries.length)}
        sub={copy.sandbox.profileCard.taintedIpsHint}
        open={open}
        onToggle={onToggle}
      >
        <ul className="cr-tainted-list">
          {taintedEntries.map((ip) => {
            const displayIp = formatIp(ip, hideIpMode);
            return (
              <li key={ip} className="cr-tainted-row">
                <Mono>{displayIp}</Mono>
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyId !== null}
                  onClick={() => onUntaint(ip, displayIp)}
                >
                  {busyId === `__untaint__:${ip}` ? copy.audit.untaintingBtn : copy.audit.untaintBtn}
                </Button>
              </li>
            );
          })}
        </ul>
      </ExpandRow>
    </Rows>
  );
}
