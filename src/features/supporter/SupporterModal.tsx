import { useEffect, useState } from "react";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { humanizeErrorText } from "../../shared/errors";
import { Badge, Banner, Button, Card, Field, Modal } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { openExternal } from "../../utils/opener";
import {
  activateSupporterKey,
  clearSupporterKey,
  type SupporterState,
} from "../../utils/api/supporter";
import "./supporter.css";

export const SUPPORT_GOAL1_BOT_URL = "https://t.me/zastava_app_bot?start=support_goal1";
export const GIFT_72H_BOT_URL = "https://t.me/zastava_app_bot?start=gift_create";
export const GOAL1_STATUS_URL = "https://zastava.site/status/goal1.json";
export const GOAL1_FETCH_TIMEOUT_MS = 3000;

export interface Goal1Status {
  goal_id: string;
  target_rub: number;
  raised_rub: number;
  guardians_count: number;
  percent: number;
  updated_at_utc: string;
}

export function parseGoal1Status(raw: unknown): Goal1Status | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r.goal_id !== "string" ||
    !r.goal_id.trim() ||
    typeof r.target_rub !== "number" ||
    !Number.isFinite(r.target_rub) ||
    r.target_rub <= 0 ||
    typeof r.raised_rub !== "number" ||
    !Number.isFinite(r.raised_rub) ||
    r.raised_rub < 0 ||
    typeof r.guardians_count !== "number" ||
    !Number.isFinite(r.guardians_count) ||
    r.guardians_count < 0 ||
    typeof r.percent !== "number" ||
    !Number.isFinite(r.percent) ||
    r.percent < 0 ||
    typeof r.updated_at_utc !== "string" ||
    !r.updated_at_utc.trim()
  ) {
    return null;
  }
  return {
    goal_id: r.goal_id.trim(),
    target_rub: r.target_rub,
    raised_rub: r.raised_rub,
    guardians_count: r.guardians_count,
    percent: r.percent,
    updated_at_utc: r.updated_at_utc.trim(),
  };
}

function formatRub(amount: number): string {
  return `${Math.round(amount).toLocaleString("ru-RU")} ₽`;
}

export interface SupporterModalProps {
  open: boolean;
  onClose: () => void;
  supporter: SupporterState | null;
  onSupporterChange?: (next: SupporterState | null) => void;
  onNotify?: (title: string, text: string, tone?: "info" | "success" | "error") => void;
  initialKeyUrl?: string;
}

function formatActivationDate(unixSeconds: number): string {
  if (!unixSeconds) return "";
  try {
    return new Date(unixSeconds * 1000).toLocaleDateString("ru-RU");
  } catch {
    return "";
  }
}

export function SupporterModal({
  open,
  onClose,
  supporter,
  onSupporterChange,
  onNotify,
  initialKeyUrl = "",
}: SupporterModalProps) {
  const [keyInput, setKeyInput] = useState(initialKeyUrl);
  const [busy, setBusy] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [unconfiguredNotice, setUnconfiguredNotice] = useState(false);
  const [goal1, setGoal1] = useState<Goal1Status | null>(null);

  useEffect(() => {
    if (open && initialKeyUrl) {
      setKeyInput(initialKeyUrl);
    } else if (!open) {
      setKeyInput("");
      setStatusError(null);
      setUnconfiguredNotice(false);
    }
  }, [open, initialKeyUrl]);

  useEffect(() => {
    if (!open || typeof fetch !== "function") return;
    let active = true;
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = setTimeout(() => {
      controller?.abort();
    }, GOAL1_FETCH_TIMEOUT_MS);

    void fetch(GOAL1_STATUS_URL, {
      cache: "no-store",
      ...(controller ? { signal: controller.signal } : {}),
    })
      .then((resp) => (resp.ok ? resp.json() : null))
      .then((json: unknown) => {
        if (!active) return;
        const parsed = parseGoal1Status(json);
        if (parsed) {
          setGoal1(parsed);
        }
      })
      .catch(() => {
        // Тихий fallback без ошибок и тостов при офлайне/таймауте.
      })
      .finally(() => {
        clearTimeout(timer);
      });

    return () => {
      active = false;
      clearTimeout(timer);
      controller?.abort();
    };
  }, [open]);

  if (!open) return null;

  const isGuardian = Boolean(supporter);

  async function handleActivate() {
    const trimmed = keyInput.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    setStatusError(null);
    setUnconfiguredNotice(false);
    try {
      const next = await activateSupporterKey(trimmed);
      onSupporterChange?.(next);
      setKeyInput("");
      onNotify?.("Ключ активирован", "Спасибо за поддержку! Включён золотой щит Стража Заставы.", "success");
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (message.includes("PUBKEY_NOT_CONFIGURED")) {
        setUnconfiguredNotice(true);
      } else {
        setStatusError(message || "Не удалось проверить ключ Стража.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleClear() {
    if (busy) return;
    setBusy(true);
    setStatusError(null);
    try {
      await clearSupporterKey();
      onSupporterChange?.(null);
      onNotify?.("Ключ отвязан", "Статус Стража Заставы снят с этого устройства.", "info");
    } catch (err) {
      setStatusError(humanizeErrorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Поддержать проект ❤️"
      footer={<Button onClick={onClose}>Закрыть</Button>}
    >
      <div className="zs-stack">
        <div className="zs-supporter-hero">
          <WatchdogMascot state="protected" size={48} guardian={isGuardian} decorative />
          <div className="zs-supporter-hero__body">
            <div className="zs-supporter-hero__title">
              <span className="zs-t-heading">Застава всегда бесплатна</span>
              {isGuardian && <Badge tone="warn">Страж Заставы</Badge>}
            </div>
            <p className="zs-t-caption" style={{ color: "var(--ink-2)", margin: 0 }}>
              Вся защита от вылетов и блокировок открыта для всех без подписок и ограничений.
            </p>
          </div>
        </div>

        <Card>
          <div className="zs-supporter-goal">
            <div className="zs-supporter-hero__title">
              <span className="zs-t-heading">Цель #1: сертификат разработчика Apple</span>
              <span className="zs-t-data">
                {goal1 ? `${formatRub(goal1.target_rub)} в год` : "10 000 ₽ в год"}
              </span>
            </div>
            <p className="zs-t-caption" style={{ color: "var(--ink-2)", margin: 0 }}>
              Донаты собираем на сертификат разработчика Apple (10 000 ₽ в год), чтобы Mac не пугал надписью «неизвестный разработчик» при первом запуске.
            </p>
            {goal1 ? (
              <div className="zs-supporter-goal__progress">
                <div className="zs-supporter-goal__meta">
                  <span>
                    Собрано {formatRub(goal1.raised_rub)} из {formatRub(goal1.target_rub)} ({Math.round(goal1.percent)}%)
                  </span>
                  {goal1.guardians_count > 0 && (
                    <span>Стражей: {Math.round(goal1.guardians_count)}</span>
                  )}
                </div>
                <div
                  className="zs-progress__track"
                  role="progressbar"
                  aria-label="Прогресс Цели #1"
                  aria-valuenow={Math.min(100, Math.max(0, Math.round(goal1.percent)))}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <div
                    className="zs-progress__bar"
                    style={{ width: `${Math.min(100, Math.max(0, goal1.percent))}%` }}
                  />
                </div>
              </div>
            ) : (
              <p className="zs-t-caption" style={{ color: "var(--ink-2)", margin: 0 }}>
                Живой прогресс-бар сбора — в Telegram-боте, а при поддержке от 490 ₽ бот сразу выдаёт ключ к золотому щиту для маскота.
              </p>
            )}
            <div className="zs-supporter-tiers" aria-label="Комплименты за поддержку">
              {V4_TARIFFS_COPY.supporterTiers.map((tier) => (
                <div key={tier.amount} className="zs-supporter-tier">
                  <div className="zs-supporter-tier__head">
                    <b>{tier.label}</b>
                    <span>{tier.title}</span>
                  </div>
                  <p className="zs-supporter-tier__reward">{tier.reward}</p>
                </div>
              ))}
            </div>
            <p className="zs-t-caption" style={{ color: "var(--ink-3)", margin: 0 }}>
              Вся защита в программе бесплатна навсегда — бонусы дарим как честный комплимент за поддержку.
            </p>
            <div className="zs-supporter-actions">
              <Button variant="primary" onClick={() => openExternal(SUPPORT_GOAL1_BOT_URL)}>
                Открыть сбор в Telegram
              </Button>
              <Button variant="quiet" onClick={() => openExternal(GIFT_72H_BOT_URL)}>
                {V4_TARIFFS_COPY.giftForFriend.title}
              </Button>
            </div>
            <div className="zs-supporter-gift">
              <p className="zs-t-caption" style={{ color: "var(--ink-2)", margin: 0 }}>
                {V4_TARIFFS_COPY.giftForFriend.summary}
              </p>
            </div>
          </div>
        </Card>

        {isGuardian && supporter ? (
          <Card>
            <div className="zs-supporter-goal">
              <div className="zs-supporter-hero__title">
                <Badge tone="warn">Страж Заставы активен</Badge>
                <Button variant="quiet" size="sm" onClick={handleClear} disabled={busy}>
                  Отвязать ключ
                </Button>
              </div>
              <p className="zs-t-caption" style={{ color: "var(--ink-2)", margin: 0 }}>
                Включён золотой щит маскота и благодарность за вклад в Цель #1
                {supporter.activated_at ? ` (активирован ${formatActivationDate(supporter.activated_at)})` : ""}.
              </p>
            </div>
          </Card>
        ) : (
          <Card>
            <div className="zs-supporter-form">
              <span className="zs-t-heading">Уже есть ключ Стража?</span>
              <div className="zs-supporter-form__row">
                <div className="zs-supporter-form__field">
                  <Field
                    label="Ссылка вида zastava://supporter/..."
                    placeholder="zastava://supporter/..."
                    value={keyInput}
                    onChange={(e) => setKeyInput(e.target.value)}
                  />
                </div>
                <Button variant="secondary" onClick={handleActivate} disabled={busy || !keyInput.trim()}>
                  {busy ? "Проверка…" : "Активировать"}
                </Button>
              </div>
            </div>
          </Card>
        )}

        {unconfiguredNotice && (
          <Banner tone="info" title="Офлайн-проверка ключа пока не подключена">
            В этой тестовой сборке ещё не установлен релизный ключ подписи Стража. Офлайн-активация станет доступна сразу после публикации релиза.
          </Banner>
        )}

        {statusError && (
          <Banner tone="danger" title="Не удалось активировать ключ">
            {statusError}
          </Banner>
        )}
      </div>
    </Modal>
  );
}
