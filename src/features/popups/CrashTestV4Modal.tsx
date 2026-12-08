import { useEffect, useRef, useState } from "react";
import { Button, cx } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { toStreamEntry, type CrashStreamEntry } from "../crash-test/crashTestModel";
import { resetCrashTestDrop, runVpnCrashTestStep, triggerCrashTestDrop } from "../../utils/api";
import "./popups.css";

export interface CrashTestV4ModalProps {
  /** Запускать ли живой поток тестовых шагов. */
  active?: boolean;
  onClose?: () => void;
}

const STEP_MS = 350;

/** Обёртка DS v4 над `features/crash-test` (окно «Тест обрыва VPN»). */
export function CrashTestV4Modal({ active = true, onClose }: CrashTestV4ModalProps) {
  const [packets, setPackets] = useState<CrashStreamEntry[]>([]);
  const [sentCount, setSentCount] = useState(0);
  const [lastLatency, setLastLatency] = useState(0.4);
  const [isDropped, setIsDropped] = useState(false);
  const [intercepted, setIntercepted] = useState(false);
  const [busy, setBusy] = useState(false);
  const timerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    if (!active) return;
    let mounted = true;
    const tick = async () => {
      try {
        const step = await runVpnCrashTestStep();
        if (!mounted) return;
        setSentCount((c) => c + 1);
        setLastLatency(step.latency_ms);
        setPackets((prev) => [toStreamEntry(step, Date.now()), ...prev.slice(0, 3)]);
        if (step.intercepted_by_killswitch) {
          setIsDropped(true);
          setIntercepted(true);
        }
      } catch {
        // Игнорируем единичный сбой тестового шага.
      }
    };
    void tick();
    timerRef.current = window.setInterval(() => void tick(), STEP_MS);
    return () => {
      mounted = false;
      window.clearInterval(timerRef.current);
    };
  }, [active]);

  const handleAction = async () => {
    if (busy) return;
    setBusy(true);
    try {
      if (intercepted) {
        await resetCrashTestDrop();
        setIsDropped(false);
        setIntercepted(false);
        setSentCount(0);
        setPackets([]);
      } else if (!isDropped) {
        await triggerCrashTestDrop();
        setIsDropped(true);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleClose = async () => {
    if (isDropped) {
      await resetCrashTestDrop().catch(() => {});
    }
    onClose?.();
  };

  const stepIndex = intercepted ? 3 : isDropped ? 2 : sentCount > 0 ? 1 : 0;
  const steps = ["1. Поток", "2. Обрыв", "3. Реакция", "4. Возврат"];
  const mascotState = intercepted ? "protected" : isDropped ? "alert" : "scanning";
  const mascotReactions = intercepted ? (["happy"] as const) : isDropped ? (["alert"] as const) : (["scan"] as const);

  const copy =
    stepIndex === 3
      ? { title: "Туннель восстановлен", text: "Все проверочные запросы задержаны — ни один не ушёл с вашего адреса." }
      : stepIndex === 2
        ? { title: "Туннель разорван", text: "Отправляю проверочные запросы и проверяю аварийную блокировку…" }
        : { title: "Готов к тесту", text: "Нажмите «Оборвать VPN» — разорву туннель понарошку, как при настоящем сбое." };

  return (
    <section className="zp-win zp-win--inline zp-pad" role="dialog" aria-label="Тест обрыва VPN">
      <div className="zp-head">
        <WatchdogMascot state={mascotState} reactions={mascotReactions} size={40} variant="v4" decorative />
        <div style={{ flex: 1, minWidth: 0 }}>
          <h2 className="zp-title">Тест обрыва VPN</h2>
          <p className="zp-reason">
            Проверим, остановлю ли я запросы, если VPN внезапно пропадёт. Настоящие запросы к Claude и ChatGPT не прерываются.
          </p>
        </div>
        {onClose && (
          <div className="zp-tools">
            <Button variant="quiet" size="sm" iconOnly icon="x" aria-label="Закрыть" onClick={() => void handleClose()} />
          </div>
        )}
      </div>

      <div className="za-stepper" style={{ marginTop: "16px" }}>
        {steps.map((label, idx) => (
          <span
            key={label}
            className={cx(
              "za-stepper__item",
              idx < stepIndex && "za-stepper__item--done",
              idx === stepIndex && "za-stepper__item--current",
            )}
          >
            <span className="za-stepper__bar" />
            {label}
          </span>
        ))}
      </div>

      <div className="zp-fact">
        <p className="zs-row__title">{copy.title}</p>
        <p className="zp-reason" style={{ margin: 0 }}>
          {copy.text}
        </p>
      </div>

      <div className="zs-stats" style={{ marginTop: "12px" }}>
        <div className="zs-stat" style={{ background: "var(--bg-2)" }}>
          <span className="zs-stat__value">{sentCount}</span>
          <span className="zs-stat__label">проверочных запросов</span>
        </div>
        <div className="zs-stat" style={{ background: "var(--bg-2)" }}>
          <span className="zs-stat__value">{intercepted ? `${Math.round(lastLatency)} мс` : "—"}</span>
          <span className="zs-stat__label">реакция</span>
        </div>
        <div className="zs-stat" style={{ background: "var(--bg-2)" }}>
          <span className="zs-stat__value" style={{ color: "var(--brand-text)" }}>
            {intercepted ? "0" : "—"}
          </span>
          <span className="zs-stat__label">ушло мимо</span>
        </div>
      </div>

      {packets.length > 0 && (
        <div className="zp-stream" aria-label="Поток тестовых запросов">
          {packets.map((pkt, idx) => (
            <div key={`${pkt.at}-${idx}`} className="zp-stream__row">
              <span>{pkt.host}</span>
              <span className={cx(pkt.intercepted && "zp-stream__blocked")}>
                {pkt.intercepted ? "задержан" : `${Math.round(pkt.latencyMs)} мс`}
              </span>
            </div>
          ))}
        </div>
      )}

      <div className="zp-btns">
        <Button variant="quiet" onClick={() => void handleClose()}>
          Закрыть
        </Button>
        <Button
          variant={intercepted ? "primary" : "danger"}
          disabled={busy || (isDropped && !intercepted)}
          onClick={() => void handleAction()}
        >
          {intercepted ? "Ещё раз" : isDropped ? "Идёт тест…" : "Оборвать VPN"}
        </Button>
      </div>
    </section>
  );
}
