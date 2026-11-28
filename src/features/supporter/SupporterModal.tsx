import { useEffect, useState } from "react";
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

  useEffect(() => {
    if (open && initialKeyUrl) {
      setKeyInput(initialKeyUrl);
    } else if (!open) {
      setKeyInput("");
      setStatusError(null);
      setUnconfiguredNotice(false);
    }
  }, [open, initialKeyUrl]);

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
      setStatusError(err instanceof Error ? err.message : String(err));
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
              <span className="zs-t-data">10 000 ₽ в год</span>
            </div>
            <p className="zs-t-caption" style={{ color: "var(--ink-2)", margin: 0 }}>
              Донаты собираем на сертификат разработчика Apple (10 000 ₽ в год), чтобы Mac не пугал надписью «неизвестный разработчик» при первом запуске.
            </p>
            <p className="zs-t-caption" style={{ color: "var(--ink-2)", margin: 0 }}>
              Живой прогресс-бар сбора — в Telegram-боте, а при поддержке от 490 ₽ бот сразу выдаёт ключ к золотому щиту для маскота.
            </p>
            <div className="zs-supporter-actions">
              <Button variant="primary" onClick={() => openExternal(SUPPORT_GOAL1_BOT_URL)}>
                Открыть сбор в Telegram
              </Button>
              <Button variant="quiet" onClick={() => openExternal(GIFT_72H_BOT_URL)}>
                Подарить другу 3 дня VPN для ИИ
              </Button>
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
