import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { Banner, Button, Icon } from "../../ui";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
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

/** Окно подтверждения выхода (`CloseRequested` / Cmd+Q / «Выйти» в трее) в стиле DS v5.1. */
export function QuitModal({
  tzSynced = false,
  homeTzLabel,
  busy = false,
  onCancel,
  onConfirmQuit,
}: QuitModalProps) {
  const panelRef = useRef<HTMLElement>(null);

  useEffect(() => {
    panelRef.current?.focus();
  }, []);

  const handleMinimize = async () => {
    if (busy) return;
    if (onCancel) await onCancel();
    else await hideMainToTray();
  };

  const handleQuit = async () => {
    if (busy) return;
    if (onConfirmQuit) await onConfirmQuit();
    else await confirmAppShutdown();
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    if (e.key === "Escape" && !busy) {
      e.stopPropagation();
      void handleMinimize();
    }
  };

  return (
    <section
      ref={panelRef}
      tabIndex={-1}
      className="za5-sheet-dlg za5-ton is-wrn zp-quit-sheet"
      role="alertdialog"
      aria-modal="true"
      aria-label="Выйти и отключить защиту?"
      onKeyDown={handleKeyDown}
    >
      <div className="za5-sh-dh za5-sh-dh--sm">
        <Button
          variant="quiet"
          size="sm"
          iconOnly
          icon="x"
          className="za5-sh-cls"
          aria-label="Закрыть"
          disabled={busy}
          onClick={() => void handleMinimize()}
        />
        <h2 className="za5-sh-title za5-sh-title--sm">Выйти и отключить защиту?</h2>
        <p className="za5-sh-sub">
          Запросы к ИИ пойдут напрямую. Прокси уберём, интернет останется
        </p>
        <div className="za5-sh-dog za5-sh-dog--sm">
          <WatchdogMascot variant="v51" state="alert" mood="m-ask" decorative />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws za5-sh-paws--sm">
          <WatchdogPaws mood="m-on" />
        </div>

        <div className="za5-sh-db">
          <p className="zp-quit-copy">
            Если свернуть Заставу в трей, защита продолжит работать в фоне и защищать запросы к ИИ.
          </p>

          {tzSynced && (
            <Banner
              tone="info"
              icon="info"
              title={`Часовой пояс вернём на ${homeTzLabel || "исходный"}`}
            />
          )}

          <div className="zp-quit-foot">
            <Button variant="primary" disabled={busy} onClick={() => void handleMinimize()}>
              Свернуть в трей
            </Button>
            <Button variant="danger" disabled={busy} onClick={() => void handleQuit()}>
              Выйти
            </Button>
          </div>
        </div>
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

/** Окно живого прогресса отката настроек перед выходом (`app://shutdown-progress`) в стиле DS v5.1. */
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

  const doneCount = steps.filter((s) => s.done).length;
  const pct = steps.length > 0 ? Math.round((doneCount / steps.length) * 100) : 0;

  return (
    <section
      className="za5-sheet-dlg za5-ton zp-quit-sheet zp-quit-sheet--narrow"
      role="status"
      aria-label="Застава выключается"
    >
      <div className="za5-sh-dh za5-sh-dh--sm">
        <h2 className="za5-sh-title za5-sh-title--sm">Возвращаю настройки на место</h2>
        <p className="za5-sh-sub">Откатываем изменения перед выходом. Интернет останется</p>
        <div className="za5-sh-dog za5-sh-dog--sm">
          <WatchdogMascot variant="v51" state="sleep" mood="m-off" decorative />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws za5-sh-paws--sm">
          <WatchdogPaws mood="m-off" />
        </div>

        <div className="za5-sh-db">
          <div className="za5-sh-list">
            {steps.map((step) => (
              <div key={step.id} className="za5-sh-row">
                <span className={step.done ? "za5-sh-ic za5-sh-ic--ok" : "za5-sh-ic"} aria-hidden="true">
                  <Icon name={step.done ? "check" : "info"} size={16} />
                </span>
                <div className="za5-sh-row-b">
                  <span>{step.label}</span>
                </div>
              </div>
            ))}
          </div>

          <div className="zp-prog" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
            <i style={{ width: `${pct}%` }} />
          </div>

          <p className="zp-quit-note">{statusNote}</p>
        </div>
      </div>
    </section>
  );
}
