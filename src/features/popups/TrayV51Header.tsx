import { Badge, Flag, Icon, cx } from "../../ui";
import { WatchdogMascot } from "../mascot";
import type { MascotMoodV51 } from "../shell-v4/types";

export interface TrayV51HeaderProps {
  statusKind: "off" | "alert" | "ok";
  title: string;
  subtitle: string;
  countryCode?: string | null;
  mascotState: "protected" | "alert" | "sleep";
  guardian: boolean;
  paused: boolean;
  isOn: boolean;
  busy: boolean;
  resetRadarCount?: number;
  onToggleProtection: (next: boolean) => void;
}

function resolveTrayMood(statusKind: "off" | "alert" | "ok"): MascotMoodV51 {
  if (statusKind === "off") return "m-off";
  if (statusKind === "alert") return "m-bad";
  return "m-on";
}

/** Цветная верхняя шапка DS v5.1 поповера трея (`source/pop.html`, `53-Tray.png`, `54-TrayOff.png`). */
export function TrayV51Header({
  statusKind,
  title,
  subtitle,
  countryCode,
  mascotState,
  guardian,
  paused,
  isOn,
  busy,
  resetRadarCount = 0,
  onToggleProtection,
}: TrayV51HeaderProps) {
  const mood = resolveTrayMood(statusKind);
  const dotClass =
    statusKind === "ok"
      ? "za-dot za-dot--ok za-dot--live"
      : statusKind === "alert"
        ? "za-dot za-dot--danger"
        : "za-dot za-dot--warn";

  return (
    <div className="za5-tr-dh" data-testid="tray-v51-header">
      <div className="za5-tr-copy">
        <div className="za5-tr-title-row">
          <h1 className="za5-tr-title">{title}</h1>
          <span className={dotClass} aria-hidden="true" data-testid="tray-head-dot" />
        </div>
        <div className="za5-tr-sub">
          {countryCode && <Flag code={countryCode} size={15} className="za5-tr-flag" />}
          <span>{subtitle}</span>
        </div>
        {resetRadarCount > 0 && (
          <div className="za5-tr-radar" data-testid="tray-reset-radar-badge">
            <Badge tone="warn" icon="zap">
              Внеочередной сброс: {resetRadarCount}
            </Badge>
          </div>
        )}
      </div>

      <button
        type="button"
        className={cx("za5-tr-bsw", isOn && "is-r")}
        role="switch"
        aria-checked={isOn}
        aria-label="Защита"
        disabled={busy}
        title="Включить или выключить общую защиту"
        onClick={() => onToggleProtection(!isOn)}
      >
        <span className="za5-tr-knob" aria-hidden="true">
          <Icon name="power" size={18} />
        </span>
        <span className="za5-tr-lbl">{isOn ? "Включена" : "Включить"}</span>
      </button>

      <div className="za5-tr-dog">
        <WatchdogMascot
          variant="v51"
          state={mascotState}
          mood={mood}
          guardian={guardian}
          paused={paused}
          decorative
        />
      </div>
    </div>
  );
}
