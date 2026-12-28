import { Button } from "../../ui";
import { WatchdogMascot } from "../mascot";
import type { MascotMoodV51 } from "../shell-v4/types";

export type AlertToneV51 = "is-bad" | "is-wrn" | "is-ok" | "";

export interface AlertV51HeaderProps {
  title: string;
  subtitle: string;
  mood: MascotMoodV51;
  closeLabel?: string;
  onClose?: () => void;
  testId?: string;
}

/** Цветная верхняя шапка DS v5.1 диалога обрыва / оплаты (`source/pop.html`). */
export function AlertV51Header({
  title,
  subtitle,
  mood,
  closeLabel = "Закрыть окно",
  onClose,
  testId = "alert-v51-header",
}: AlertV51HeaderProps) {
  return (
    <div className="za5-dh" data-testid={testId}>
      {onClose && (
        <Button
          variant="quiet"
          size="sm"
          iconOnly
          icon="x"
          className="za5-dlg-cls"
          aria-label={closeLabel}
          onClick={onClose}
        />
      )}
      <h1 className="za5-d2">{title}</h1>
      <p className="za5-dh-sub">{subtitle}</p>
      <div className="za5-ddg">
        <WatchdogMascot variant="v51" state={mood === "m-scan" ? "scanning" : "alert"} mood={mood} decorative />
      </div>
    </div>
  );
}
