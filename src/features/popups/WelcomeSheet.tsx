import { useState } from "react";
import { Button, Icon, Sheet } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { completeOnboardingV3 } from "../../utils/api/state";
import { V4_TARIFFS_COPY, type V4SectionKey } from "../../shared/copy/ru/v4ShellCopy";
import { openExternal } from "../../utils/opener";
import { requestConnectKeyFocus } from "../supporter/useV33DeepLinks";
import "./popups.css";
import "./welcome.css";

export interface WelcomeScenario {
  id: string;
  section: V4SectionKey;
  icon: "shield" | "globe" | "key" | "zap";
  title: string;
  text: string;
  externalUrl?: string;
}

const WELCOME_SCENARIOS: WelcomeScenario[] = [
  {
    id: "protect-existing",
    section: "apps",
    icon: "shield",
    title: "Защитить уже работающий Claude или Antigravity",
    text: "Проверим программы, включим тишину телеметрии и подстрахуем VPN от обрыва",
  },
  {
    id: "clean-room",
    section: "cleanroom",
    icon: "globe",
    title: "Создать новый аккаунт без следов и банов",
    text: "Отдельная чистая комната браузера, проверка карты и 72-часовой прогрев",
  },
  {
    id: "connect-key",
    section: "connect",
    icon: "key",
    title: "Подключить свой VPN или ключ Прокси для ИИ",
    text: "Добавьте ключ из Telegram-бота (10–12 стран на выбор) или подключите свой VPN за 1 минуту",
  },
  {
    id: "setup-code",
    section: "connect",
    icon: "key",
    title: "У меня есть код настройки",
    text: "Введите код ZSTV-XXXX-XXXX — применим готовые маршруты и защиту без паролей и доступа к компьютеру",
  },
  {
    id: "turnkey-setup",
    section: "connect",
    icon: "zap",
    title: "Настроить под ключ с мастером (4 990 ₽)",
    text: "45 минут созвон под ваши задачи + личный домашний IP (без соседей) и уведомления в Telegram на месяц + один код настройки без паролей и доступа к экрану",
    externalUrl: V4_TARIFFS_COPY.deepLinks.conciergeSetup,
  },
];

const TRAY_COLOR_LEGEND = [
  { tone: "ok", color: "Зелёный", label: "защита активна" },
  { tone: "warn", color: "Жёлтый", label: "нужна проверка" },
  { tone: "danger", color: "Красный", label: "VPN отключился / ИИ остановлен" },
  { tone: "off", color: "Серый", label: "защита выключена" },
] as const;

export interface WelcomeSheetProps {
  open: boolean;
  onClose: () => void;
  /** Переход к выбранному разделу после сохранения `onboarding_v3_done`. */
  onSelectSection?: (section: V4SectionKey) => void;
  /** Колбэк после сохранения `onboarding_v3_done`. */
  onCompleted?: () => void;
  /** Закрывает окно и запускает короткий интерактивный тур по интерфейсу v4 с «Обзора». */
  onStartTour?: () => void;
  /** Вызывается при выборе «Осмотрюсь сам», чтобы не показывать тур поверх «Обзора» сразу. */
  onExploreSelf?: () => void;
}

/** Приветственный экран «Добро пожаловать» с 4 сценариями, памяткой по трею и кнопкой тура v4. */
export function WelcomeSheet({
  open,
  onClose,
  onSelectSection,
  onCompleted,
  onStartTour,
  onExploreSelf,
}: WelcomeSheetProps) {
  const [saving, setSaving] = useState(false);

  const finish = async (options: {
    section?: V4SectionKey;
    startTour?: boolean;
    exploreSelf?: boolean;
    focusSetupCode?: boolean;
  } = {}) => {
    if (saving) return;
    setSaving(true);
    try {
      await completeOnboardingV3();
      onCompleted?.();
      if (options.startTour) {
        onSelectSection?.("overview");
        onClose();
        onStartTour?.();
      } else {
        if (options.exploreSelf) onExploreSelf?.();
        if (options.section) onSelectSection?.(options.section);
        onClose();
        if (options.focusSetupCode) {
          setTimeout(() => requestConnectKeyFocus(), 40);
        }
      }
    } finally {
      setSaving(false);
    }
  };

  return (
    <Sheet
      open={open}
      onClose={() => void finish({ exploreSelf: true })}
      aria-label="Добро пожаловать"
      className="za-welcome"
    >
      <div className="za-welcome__head">
        <WatchdogMascot state="protected" size={56} variant="v4" decorative />
        <div>
          <h2 className="za-hero__title">Привет, я Застава</h2>
          <p className="za-lead">
            Защищаю ваши ИИ-аккаунты поверх любого VPN и не даю запросам уйти без прикрытия. С чего начнём?
          </p>
        </div>
      </div>

      <div className="za-welcome__scroll">
        <div className="za-welcome__scenarios">
          {WELCOME_SCENARIOS.map((scn) => (
            <button
              key={scn.id}
              type="button"
              className="za-scn"
              disabled={saving}
              onClick={() => {
                if (scn.externalUrl) {
                  void openExternal(scn.externalUrl);
                }
                void finish({ section: scn.section, focusSetupCode: scn.id === "setup-code" });
              }}
            >
              <span className="zs-row__icon">
                <Icon name={scn.icon} size={18} />
              </span>
              <span className="za-welcome__scn-body">
                <span className="zs-row__title za-welcome__scn-title">{scn.title}</span>
                <span className="zs-row__sub za-welcome__scn-sub">{scn.text}</span>
              </span>
              <Icon name="chev" size={16} />
            </button>
          ))}
        </div>

        <div className="za-welcome__tray" aria-label="4 цвета значка в трее">
          <p className="za-welcome__tray-title">4 цвета значка в трее</p>
          <ul className="za-welcome__tray-grid">
            {TRAY_COLOR_LEGEND.map((item) => (
              <li key={item.tone} className="za-welcome__tray-item">
                <span className={`za-welcome__dot za-welcome__dot--${item.tone}`} aria-hidden="true" />
                <span>
                  <b>{item.color}</b> — {item.label}
                </span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      <div className="za-welcome__actions">
        <Button
          variant="primary"
          disabled={saving}
          onClick={() => void finish({ startTour: true })}
        >
          Короткий тур по интерфейсу
        </Button>
        <Button
          variant="quiet"
          size="sm"
          disabled={saving}
          onClick={() => void finish({ exploreSelf: true })}
        >
          Осмотрюсь сам
        </Button>
      </div>
    </Sheet>
  );
}
