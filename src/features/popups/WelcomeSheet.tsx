import { useState } from "react";
import { Button, Icon, Sheet } from "../../ui";
import { WatchdogMascot } from "../mascot";
import { completeOnboardingV3 } from "../../utils/api/state";
import type { V4SectionKey } from "../../shared/copy/ru/v4ShellCopy";
import "./popups.css";

export interface WelcomeScenario {
  id: string;
  section: V4SectionKey;
  icon: "shield" | "globe" | "key";
  title: string;
  text: string;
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
    text: "Отдельная чистая комната браузера, проверка карты и 96-часовой прогрев",
  },
  {
    id: "connect-key",
    section: "connect",
    icon: "key",
    title: "Подключить свой VPN или ключ Прокси для ИИ",
    text: "Добавьте ключ из Telegram-бота или выберите системный VPN за 1 минуту",
  },
];

export interface WelcomeSheetProps {
  open: boolean;
  onClose: () => void;
  /** Переход к выбранному разделу после сохранения `onboarding_v3_done`. */
  onSelectSection?: (section: V4SectionKey) => void;
  /** Колбэк после сохранения `onboarding_v3_done`. */
  onCompleted?: () => void;
}

/** Упрощённый 3-карточный старт «Добро пожаловать» поверх Обзора (заменяет micro-tour и старый онбординг). */
export function WelcomeSheet({
  open,
  onClose,
  onSelectSection,
  onCompleted,
}: WelcomeSheetProps) {
  const [saving, setSaving] = useState(false);

  const finish = async (section?: V4SectionKey) => {
    if (saving) return;
    setSaving(true);
    try {
      await completeOnboardingV3();
      onCompleted?.();
      if (section) onSelectSection?.(section);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  return (
    <Sheet open={open} onClose={() => void finish()} aria-label="Добро пожаловать" className="za-welcome">
      <div style={{ display: "flex", gap: "14px", alignItems: "center" }}>
        <WatchdogMascot state="protected" size={56} variant="v4" decorative />
        <div>
          <h2 className="za-hero__title">Привет, я Застава</h2>
          <p className="za-lead">Охраняю ваши ИИ-аккаунты поверх любого VPN. С чего начнём?</p>
        </div>
      </div>

      {WELCOME_SCENARIOS.map((scn) => (
        <button
          key={scn.id}
          type="button"
          className="za-scn"
          disabled={saving}
          onClick={() => void finish(scn.section)}
        >
          <span className="zs-row__icon">
            <Icon name={scn.icon} size={18} />
          </span>
          <span style={{ flex: 1, minWidth: 0 }}>
            <span className="zs-row__title" style={{ display: "block" }}>
              {scn.title}
            </span>
            <span className="zs-row__sub" style={{ display: "block" }}>
              {scn.text}
            </span>
          </span>
          <Icon name="chev" size={16} />
        </button>
      ))}

      <Button
        variant="quiet"
        size="sm"
        disabled={saving}
        style={{ alignSelf: "center" }}
        onClick={() => void finish()}
      >
        Осмотрюсь сам
      </Button>
    </Sheet>
  );
}
