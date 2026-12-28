import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import type { ShowToast } from "../../shared/hooks";
import { Badge, Banner, Button, Icon, Row, Rows, Sheet } from "../../ui";
import type { IconName } from "../../ui";
import type { GuardBridgeStatus } from "../../utils/api";
import { openExternal } from "../../utils/opener";
import { WatchdogMascot } from "./WatchdogMascot";
import { WatchdogPaws } from "./WatchdogV51Svg";
import { useGuardBridge } from "./useGuardBridge";
import "../popups/trayPopover.css";

/** Неразрывные пробелы внутри цены, чтобы «₽» не отрывался от суммы при переносе строки. */
function keepTogether(text: string): string {
  return text.replace(/ /g, "\u00a0");
}

export interface TelegramGuardModalProps {
  open: boolean;
  onClose: () => void;
  guardian?: boolean;
  initialStatus?: GuardBridgeStatus;
  onToast?: ShowToast;
  onStateUpdated?: () => Promise<unknown> | void;
}

const MODAL_ROWS: ReadonlyArray<{
  icon: IconName;
  title: string;
  sub: string;
}> = [
  {
    icon: "shield",
    title: "Уведомления при сбое",
    sub: "Напишет в Telegram, если оборвётся VPN или сработает блокировка.",
  },
  {
    icon: "radio",
    title: "Пульт с телефона",
    sub: "Маршруты по ИИ, рестарт программ, бэкап в Бункер и трекер прогрева 72ч.",
  },
  {
    icon: "zap",
    title: "Дойдёт даже без VPN",
    sub: "Сигнал идёт напрямую, пока есть интернет.",
  },
];

/** Дружелюбная модалка маскота «Ты ушёл, а я на связи» для добровольного подключения Telegram. */
export function TelegramGuardModal({
  open,
  onClose,
  guardian = false,
  initialStatus,
  onToast,
  onStateUpdated,
}: TelegramGuardModalProps) {
  const {
    status,
    code,
    setCode,
    cleanCode,
    busy,
    error,
    clearError,
    handlePair,
    handleDisconnect,
  } = useGuardBridge({
    initialStatus,
    onToast,
    onStateUpdated,
  });

  const handleOpenBot = () => {
    void openExternal(V4_TARIFFS_COPY.deepLinks.zastavaPro);
  };

  return (
    <Sheet
      open={open}
      onClose={onClose}
      aria-label="Ты ушёл, а я на связи в Telegram"
      className="za-tg-modal za5-sheet-dlg za5-ton"
    >
      <div className="za5-sh-dh za5-sh-dh--sm">
        <Button
          variant="quiet"
          size="sm"
          iconOnly
          icon="x"
          className="za5-sh-cls"
          aria-label="Закрыть"
          onClick={onClose}
        />
        <div className="za5-sh-title-row">
          <h2 className="za5-sh-title za5-sh-title--sm">
            {status.connected ? "На связи в Telegram" : "Ты ушёл, а я на связи"}
          </h2>
          <Badge tone={status.connected ? "ok" : "neutral"}>
            {status.connected ? status.device_label : "Выключено"}
          </Badge>
        </div>
        <p className="za5-sh-sub">
          {status.connected
            ? `Устройство «${status.device_label}» подключено к ${V4_TARIFFS_COPY.botHandle}. Если что-то пойдёт не так, я сразу напишу.`
            : "Подключите рацию с ботом — буду присылать тревоги и кнопки спасения прямо в Telegram."}
        </p>
        <div className="za5-sh-dog za5-sh-dog--sm">
          <WatchdogMascot
            variant="v51"
            state={status.connected ? "protected" : "night"}
            mood={status.connected ? "m-happy" : "m-talk"}
            guardian={guardian}
            decorative
          />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws za5-sh-paws--sm">
          <WatchdogPaws mood="m-on" />
        </div>

        <div className="za5-sh-db">

        <div className="za-tg-modal__list">
        <Rows>
          {MODAL_ROWS.map((item) => (
            <Row key={item.title} icon={item.icon} title={item.title} sub={item.sub} />
          ))}
        </Rows>
      </div>

      {status.connected ? (
        <div className="za-tg-modal__connected">
          <div className="za-tg-modal__device">
            <span className="zs-row__icon zs-row__icon--ok">
              <Icon name="radio" />
            </span>
            <div className="zs-row__body">
              <p className="zs-row__title">Устройство «{status.device_label}» на связи</p>
              <p className="zs-row__sub">
                Бот {V4_TARIFFS_COPY.botHandle} покажет статус, сменит маршрут по ИИ, перезапустит программу или сделает бэкап.
              </p>
            </div>
          </div>
          <div className="za-tg-modal__actions">
            <Button size="sm" variant="secondary" onClick={handleOpenBot}>
              Открыть бота {V4_TARIFFS_COPY.botHandle}
            </Button>
            <Button
              size="sm"
              variant="quiet"
              disabled={busy}
              onClick={() => void handleDisconnect()}
            >
              {busy ? "Отключаем…" : "Отключить"}
            </Button>
          </div>
        </div>
      ) : (
        <form
          className="za-tg-modal__form"
          onSubmit={(e) => {
            e.preventDefault();
            void handlePair();
          }}
        >
          <input
            type="text"
            className="zs-input za-tg-modal__input"
            value={code}
            onChange={(e) => {
              setCode(e.target.value);
              if (error) clearError();
            }}
            placeholder="Код из бота (6 символов)"
            aria-label="6-значный код из Telegram-бота"
            maxLength={12}
            disabled={busy}
          />
          <Button
            type="submit"
            variant="primary"
            disabled={busy || cleanCode.length !== 6}
          >
            {busy ? "Подключаем…" : "Подключить"}
          </Button>
          <Button type="button" variant="secondary" onClick={handleOpenBot}>
            Открыть бота
          </Button>
        </form>
      )}

      {error && (
        <Banner tone="warn" role="alert" title="Не удалось подключить">
          {error}
        </Banner>
      )}

      <p className="za-tg-modal__footnote">
        В приложении бесплатно (выключено по умолчанию) · {V4_TARIFFS_COPY.zastavaPro.title}:{" "}
        {keepTogether(V4_TARIFFS_COPY.zastavaPro.price)} ({keepTogether(V4_TARIFFS_COPY.zastavaPro.priceQuarter)}), тест 3 дня в боте, до 3 ПК — или бесплатно в «Личном домашнем IP (без соседей)».
      </p>
        </div>
      </div>
    </Sheet>
  );
}
