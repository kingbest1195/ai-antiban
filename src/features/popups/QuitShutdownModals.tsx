import { useEffect, useState } from "react";
import { Banner, Button, Icon } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { onShutdownProgress } from "../../utils/api/events";
import { confirmAppShutdown, hideMainToTray } from "../../utils/api/trayPopover";
import type { ShutdownProgressPayload } from "../../types";
import "./popups.css";

export interface QuitModalProps {
  /** Пояс синхронизирован — предупредим о возврате при выходе. */
  tzSynced?: boolean;
  homeTzLabel?: string | null;
  busy?: boolean;
  /** Свернуть в трей / Отмена. */
  onCancel?: () => Promise<void> | void;
  /** Подтвердить выход и отключение защиты. */
  onConfirmQuit?: () => Promise<void> | void;
}

/** Окно подтверждения выхода (`CloseRequested` / Cmd+Q / «Выйти» в трее). */
export function QuitModal({
  tzSynced = false,
  homeTzLabel,
  busy = false,
  onCancel,
  onConfirmQuit,
}: QuitModalProps) {
  const handleMinimize = async () => {
    if (onCancel) await onCancel();
    else await hideMainToTray();
  };

  const handleQuit = async () => {
    if (onConfirmQuit) await onConfirmQuit();
    else await confirmAppShutdown();
  };

  return (
    <section className="zp-win zp-win--inline zp-pad" role="alertdialog" aria-label="Выйти и отключить защиту?">
      <div className="zp-head">
        <WatchdogMascot state="alert" reactions={["warn"]} size={40} variant="v4" decorative />
        <div style={{ flex: 1, minWidth: 0 }}>
          <h2 className="zp-title">Выйти и отключить защиту?</h2>
          <p className="zp-reason">
            Запросы к ИИ пойдут напрямую с вашего адреса. Системный прокси уберём, интернет останется.
          </p>
        </div>
      </div>

      {tzSynced && (
        <div style={{ marginTop: "14px" }}>
          <Banner tone="info" icon="info" title={`Часовой пояс вернём на ${homeTzLabel || "исходный"}`} />
        </div>
      )}

      <div className="zp-btns">
        <Button variant="primary" disabled={busy} onClick={() => void handleMinimize()}>
          Свернуть в трей
        </Button>
        <Button variant="danger" disabled={busy} onClick={() => void handleQuit()}>
          Выйти
        </Button>
      </div>
    </section>
  );
}

export interface ShutdownStep {
  id: string;
  label: string;
  done: boolean;
}

export interface ShutdownModalProps {
  initialSteps?: ShutdownStep[];
  homeTzLabel?: string | null;
  /** Вызывается при завершении отката. */
  onComplete?: () => void;
}

const DEFAULT_STEPS = (homeTzLabel?: string | null): ShutdownStep[] => [
  { id: "sysproxy", label: "Системный прокси убран", done: false },
  { id: "terminal", label: "Строки в настройках терминала и редакторов убраны", done: false },
  { id: "timezone", label: `Часовой пояс — снова ${homeTzLabel || "исходный"}`, done: false },
  { id: "silence", label: "Тишина Claude осталась включённой — её выключают отдельно", done: true },
];

/** Окно живого прогресса отката настроек перед выходом (`app://shutdown-progress`). */
export function ShutdownModal({ initialSteps, homeTzLabel, onComplete }: ShutdownModalProps) {
  const [steps, setSteps] = useState<ShutdownStep[]>(() => initialSteps ?? DEFAULT_STEPS(homeTzLabel));
  const [statusNote, setStatusNote] = useState("Интернет не пропадёт. Обычно это пара секунд.");

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    void onShutdownProgress((payload: ShutdownProgressPayload) => {
      if (!active) return;
      const lbl = (payload.label || "").toLowerCase();
      setSteps((prev) =>
        prev.map((item, idx) => {
          if (payload.done || idx < payload.step) return { ...item, done: true };
          if (item.id === "sysproxy" && (lbl.includes("прокси") || lbl.includes("proxy"))) return { ...item, done: true };
          if (item.id === "terminal" && (lbl.includes("терминал") || lbl.includes("cli"))) return { ...item, done: true };
          if (item.id === "timezone" && (lbl.includes("пояс") || lbl.includes("time"))) return { ...item, done: true };
          return item;
        }),
      );
      if (payload.label) setStatusNote(payload.label);
      if (payload.done) {
        void confirmAppShutdown().finally(() => {
          if (active) onComplete?.();
        });
      }
    }).then((fn) => {
      if (active) unlisten = fn;
      else fn();
    });

    return () => {
      active = false;
      unlisten?.();
    };
  }, [onComplete]);

  return (
    <section className="zp-win zp-win--inline zp-win--narrow zp-win--center zp-pad" role="status" aria-label="Застава выключается">
      <WatchdogMascot state="sleep" size={56} variant="v4" decorative />
      <h2 className="zp-title" style={{ marginTop: "10px", padding: 0 }}>
        Возвращаю настройки на место
      </h2>
      <ul className="zp-rel">
        {steps.map((step) => (
          <li key={step.id}>
            <Icon name={step.done ? "check" : "info"} size={14} />
            <span>{step.label}</span>
          </li>
        ))}
      </ul>
      <p className="zp-note" style={{ marginTop: "12px" }}>
        {statusNote}
      </p>
    </section>
  );
}
