import { useState } from "react";
import { Button, Icon, Sheet } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { completeOnboardingV3 } from "../../utils/api/state";
import type { V4SectionKey } from "../../shared/copy/ru/v4ShellCopy";
import { requestConnectKeyFocus } from "../supporter/useV33DeepLinks";
import "./popups.css";
import "./welcome.css";

export interface WelcomeScenario {
  id: "connect-key" | "own-vpn" | "get-zastava-vpn";
  section: V4SectionKey;
  icon: "shield" | "globe" | "key" | "zap";
  title: string;
  text: string;
}

const WELCOME_SCENARIOS: WelcomeScenario[] = [
  {
    id: "connect-key",
    section: "connect",
    icon: "key",
    title: "У меня есть ключ или подписка",
    text: "Вставьте ссылку из VPN-бота, VLESS или прокси — отдельный Happ больше не нужен",
  },
  {
    id: "own-vpn",
    section: "overview",
    icon: "shield",
    title: "Я работаю через свой VPN",
    text: "Happ, Amnezia или Outline — Застава подстрахует от обрывов и смены IP",
  },
  {
    id: "get-zastava-vpn",
    section: "connect",
    icon: "zap",
    title: "Получить VPN Заставы · 5 дней бесплатно",
    text: "Готовый чистый сервер для ИИ без настройки",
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
  /** Включает режим работы поверх своего VPN при выборе второго пути. */
  onUseOwnVpn?: () => Promise<void> | void;
  /** Закрывает окно и запускает короткий интерактивный тур по интерфейсу v4 с «Обзора». */
  onStartTour?: () => void;
  /** Вызывается при выборе «Закрыть, разберусь сам», чтобы не показывать тур поверх «Обзора» сразу. */
  onExploreSelf?: () => void;
}

/** Приветственный экран «Добро пожаловать» с 3 понятными путями, памяткой по трею и кнопкой тура v4. */
export function WelcomeSheet({
  open,
  onClose,
  onSelectSection,
  onCompleted,
  onUseOwnVpn,
  onStartTour,
  onExploreSelf,
}: WelcomeSheetProps) {
  const [saving, setSaving] = useState(false);

  const finish = async (options: {
    section?: V4SectionKey;
    startTour?: boolean;
    exploreSelf?: boolean;
    focusSetupCode?: boolean;
    useOwnVpn?: boolean;
  } = {}) => {
    if (saving) return;
    setSaving(true);
    try {
      await completeOnboardingV3();
      if (options.useOwnVpn) {
        await onUseOwnVpn?.();
      }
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
            Защищаю ваши ИИ-аккаунты поверх любого VPN и не даю запросам уйти без прикрытия. Как вы хотите подключиться?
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
                void finish({
                  section: scn.section,
                  focusSetupCode: scn.id === "connect-key",
                  useOwnVpn: scn.id === "own-vpn",
                });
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
          variant="secondary"
          disabled={saving}
          onClick={() => void finish({ startTour: true })}
        >
          Пройти короткий тур по Заставе
        </Button>
        <Button
          variant="quiet"
          size="sm"
          disabled={saving}
          onClick={() => void finish({ exploreSelf: true })}
        >
          Закрыть, разберусь сам
        </Button>
      </div>
    </Sheet>
  );
}
