import { useEffect, useState } from "react";
import { Badge, Banner, Button, Card, Field, Sheet, cx } from "../../ui";
import { humanizeErrorText } from "../../shared/errors";
import { WatchdogMascot } from "../mascot";
import { openExternal } from "../../utils/opener";
import { activateSupporterKey, clearSupporterKey, type SupporterState } from "../../utils/api/supporter";
import {
  GIFT_72H_BOT_URL,
  GOAL1_FETCH_TIMEOUT_MS,
  GOAL1_STATUS_URL,
  SUPPORT_GOAL1_BOT_URL,
  parseGoal1Status,
  type Goal1Status,
} from "../supporter/SupporterModal";
import "./popups.css";

const DONATION_TIERS = [
  { amount: 190, label: "190 ₽", note: "Кофе" },
  { amount: 490, label: "490 ₽", note: "Страж" },
  { amount: 990, label: "990 ₽", note: "Страж + 3 дня" },
  { amount: 2490, label: "2 490 ₽", note: "Покровитель" },
] as const;

export interface SupportSheetProps {
  open: boolean;
  onClose: () => void;
  supporter: SupporterState | null;
  onSupporterChange?: (next: SupporterState | null) => void;
  initialGoal1?: Goal1Status | null;
}

/** Лист «Поддержать» DS v4 (§11.5 #14: Цель #1, донаты, «Отвязать ключ Стража», подпись о бесплатности). */
export function SupportSheet({
  open,
  onClose,
  supporter,
  onSupporterChange,
  initialGoal1 = null,
}: SupportSheetProps) {
  const [selectedAmount, setSelectedAmount] = useState<number>(490);
  const [customAmount, setCustomAmount] = useState<string>("");
  const [goldPreview, setGoldPreview] = useState<boolean>(false);
  const [keyInput, setKeyInput] = useState<string>("");
  const [goal1, setGoal1] = useState<Goal1Status | null>(initialGoal1);
  const [busy, setBusy] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open || initialGoal1 || typeof fetch !== "function") return;
    let active = true;
    const ctrl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = setTimeout(() => ctrl?.abort(), GOAL1_FETCH_TIMEOUT_MS);
    void fetch(GOAL1_STATUS_URL, { cache: "no-store", ...(ctrl ? { signal: ctrl.signal } : {}) })
      .then((r) => (r.ok ? r.json() : null))
      .then((json: unknown) => {
        if (!active) return;
        const parsed = parseGoal1Status(json);
        if (parsed) setGoal1(parsed);
      })
      .catch(() => {})
      .finally(() => clearTimeout(timer));
    return () => {
      active = false;
      clearTimeout(timer);
      ctrl?.abort();
    };
  }, [open, initialGoal1]);

  const isGuardian = Boolean(supporter);
  const activeRub = customAmount.trim() ? Number(customAmount.trim()) || selectedAmount : selectedAmount;

  const handleActivate = async () => {
    const trimmed = keyInput.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    setError(null);
    try {
      const next = await activateSupporterKey(trimmed);
      onSupporterChange?.(next);
      setKeyInput("");
    } catch (err) {
      setError(humanizeErrorText(err));
    } finally {
      setBusy(false);
    }
  };

  const handleClear = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await clearSupporterKey();
      onSupporterChange?.(null);
    } catch (err) {
      setError(humanizeErrorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Sheet open={open} onClose={onClose} title="Застава всегда бесплатна">
      <p className="za-lead">
        Вся защита открыта без подписок — Застава бесплатна и денег за неё не берут. Донаты идут на сертификат разработчика Apple — 10 000 ₽ в год, — чтобы Mac не пугал надписью «неизвестный разработчик».
      </p>

      <div style={{ marginTop: "14px" }}>
        <Card>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px" }}>
          <span className="zs-row__title">Цель #1: сертификат Apple</span>
          <Badge tone={isGuardian ? "warn" : "info"}>
            {isGuardian ? "Страж Заставы" : goal1 ? `${Math.round(goal1.percent)}%` : "10 000 ₽"}
          </Badge>
        </div>
        {goal1 ? (
          <div style={{ marginTop: "8px" }}>
            <p className="zs-row__sub">
              Собрано {Math.round(goal1.raised_rub).toLocaleString("ru-RU")} ₽ из{" "}
              {Math.round(goal1.target_rub).toLocaleString("ru-RU")} ₽
              {goal1.guardians_count > 0 ? ` · Стражей: ${Math.round(goal1.guardians_count)}` : ""}
            </p>
            <div
              className="zp-prog"
              role="progressbar"
              aria-label="Прогресс Цели #1"
              aria-valuenow={Math.min(100, Math.max(0, Math.round(goal1.percent)))}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <i style={{ width: `${Math.min(100, Math.max(0, goal1.percent))}%` }} />
            </div>
          </div>
        ) : (
          <p className="zs-row__sub" style={{ marginTop: "4px" }}>
            От 490 ₽ бот сразу пришлёт ключ к золотому щиту Стража.
          </p>
        )}
        </Card>
      </div>

      <div className="zs-card" style={{ background: "var(--bg-2)", marginTop: "12px", display: "flex", gap: "14px", alignItems: "center" }}>
        <button
          type="button"
          className="za-iconbtn"
          style={{ width: "56px", height: "56px" }}
          aria-label="Примерить золотой щит"
          onClick={() => setGoldPreview((v) => !v)}
        >
          <WatchdogMascot state="protected" size={48} guardian={isGuardian || goldPreview} variant="v4" decorative />
        </button>
        <div style={{ flex: 1 }}>
          <p className="zs-row__title">Золотой плащ Стража</p>
          <p className="zs-row__sub">От 490 ₽ — бот сразу пришлёт ключ. Нажмите на маскота, чтобы примерить.</p>
        </div>
      </div>

      <div className="zp-sup-tiers" role="group" aria-label="Сумма поддержки">
        {DONATION_TIERS.map((tier) => (
          <button
            key={tier.amount}
            type="button"
            className={cx("zp-sup-tier", !customAmount && selectedAmount === tier.amount && "zp-sup-tier--active")}
            onClick={() => {
              setSelectedAmount(tier.amount);
              setCustomAmount("");
            }}
          >
            <b>{tier.label}</b>
            <span>{tier.note}</span>
          </button>
        ))}
      </div>

      <div className="zp-sup-custom">
        <Field
          label="Своя сумма (от 100 ₽)"
          value={customAmount}
          placeholder="Например, 750"
          onChange={(e) => setCustomAmount(e.target.value)}
        />
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "8px", marginTop: "14px" }}>
        <Button variant="primary" block onClick={() => void openExternal(SUPPORT_GOAL1_BOT_URL)}>
          Поддержать в Telegram ({activeRub} ₽)
        </Button>
        <Button block icon="key" onClick={() => void openExternal(GIFT_72H_BOT_URL)}>
          Подарить другу Прокси для ИИ
        </Button>
      </div>

      {error && (
        <div style={{ marginTop: "12px" }}>
          <Banner tone="danger" icon="alert" title="Не удалось активировать ключ">
            {error}
          </Banner>
        </div>
      )}

      {isGuardian ? (
        <div className="za-addrow" style={{ marginTop: "14px", alignItems: "center", justifyContent: "space-between" }}>
          <span className="zs-row__sub">Ключ Стража активирован на этом устройстве</span>
          <Button variant="danger" size="sm" disabled={busy} onClick={() => void handleClear()}>
            Отвязать ключ Стража
          </Button>
        </div>
      ) : (
        <div style={{ marginTop: "14px" }}>
          <Field
            label="Ключ Стража"
            value={keyInput}
            placeholder="Уже есть ключ? zastava://supporter/…"
            onChange={(e) => setKeyInput(e.target.value)}
            action={
              <Button disabled={busy || !keyInput.trim()} onClick={() => void handleActivate()}>
                Активировать
              </Button>
            }
          />
        </div>
      )}

      <p className="zp-sup-free">
        Застава бесплатна и денег за неё не берут — вся защита от утечек и блокировок работает без ограничений.
      </p>
    </Sheet>
  );
}
