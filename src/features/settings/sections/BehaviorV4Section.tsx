import type { InterceptionBehavior } from "../../../types";
import { Collapse, Row, Rows, Segmented, Switch } from "../../../ui";
import type { SegmentedOption } from "../../../ui";
import { settings as copy } from "../../../shared/copy/ru";
import { useExplainProps, useShellV4Explain } from "../../shell-v4";
import type { WindowCornerIndex } from "../useSettingsV4State";

const BEHAVIOR_EXPLAIN_KEYS: Partial<Record<InterceptionBehavior, "dropSilent" | "drop">> = {
  auto_lock_silent: "dropSilent",
  auto_allow_trusted: "drop",
};

const BEHAVIOR_OPTIONS: SegmentedOption<InterceptionBehavior>[] = (
  ["ask_popup", "auto_lock_silent", "auto_allow_trusted"] as const
).map((value) => ({
  value,
  label: copy.behavior.options[value],
  explainKey: BEHAVIOR_EXPLAIN_KEYS[value],
}));

const CORNER_OPTIONS: SegmentedOption<WindowCornerIndex>[] = [
  { value: "0", label: "Справа сверху" },
  { value: "1", label: "Слева сверху" },
  { value: "2", label: "Справа снизу" },
  { value: "3", label: "Слева снизу" },
];

export interface BehaviorV4SectionProps {
  behavior: InterceptionBehavior;
  windowCorner: WindowCornerIndex;
  strictPinningEnabled: boolean;
  strictPinningBusy: boolean;
  hasAnyPinnedIp: boolean;
  onBehaviorChange: (next: InterceptionBehavior) => void;
  onWindowCornerChange: (next: WindowCornerIndex) => void;
  onToggleStrictPinning: () => void;
}

/** Секция «Если VPN отключился» в стиле DS v4: поведение, 4 угла окна уведомлений, строгое закрепление. */
export function BehaviorV4Section({
  behavior,
  windowCorner,
  strictPinningEnabled,
  strictPinningBusy,
  hasAnyPinnedIp,
  onBehaviorChange,
  onWindowCornerChange,
  onToggleStrictPinning,
}: BehaviorV4SectionProps) {
  const shellExplain = useShellV4Explain();
  const pinExplain = useExplainProps("pin");

  return (
    <section className="za-settings-group">
      <h2 className="zs-overline">{copy.behavior.section}</h2>
      <div className="zs-card">
        <Segmented
          aria-label={copy.behavior.label}
          options={BEHAVIOR_OPTIONS}
          value={behavior}
          onChange={onBehaviorChange}
          getExplainProps={shellExplain?.getExplainProps}
        />
        <p className="za-lead" style={{ marginTop: "var(--space-2)" }} aria-live="polite">
          {copy.behavior.hints[behavior]}
        </p>

        <Collapse open={behavior === "ask_popup"}>
          <div style={{ marginTop: "var(--space-3)" }}>
            <p className="zs-row__sub" style={{ marginBottom: "var(--space-2)" }}>
              Где показать окно уведомлений
            </p>
            <Segmented<WindowCornerIndex>
              aria-label="Угол окна уведомлений"
              className="zs-settings__corner-seg"
              options={CORNER_OPTIONS}
              value={windowCorner}
              onChange={onWindowCornerChange}
            />
          </div>
        </Collapse>

        <div className="zs-settings__subsection">
          <Rows>
            <Row
              icon="lock"
              title={copy.strictPinning.title}
              sub={copy.strictPinning.sub}
              trail={
                <div {...pinExplain}>
                  <Switch
                    checked={strictPinningEnabled}
                    disabled={strictPinningBusy}
                    onChange={onToggleStrictPinning}
                    aria-label={copy.strictPinning.label}
                  />
                </div>
              }
            />
          </Rows>
        </div>
        {strictPinningEnabled && !hasAnyPinnedIp && (
          <p className="zs-settings__hint" role="status">
            {copy.strictPinning.unpinnedNote}
          </p>
        )}
      </div>
    </section>
  );
}
