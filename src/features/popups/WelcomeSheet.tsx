import { useState } from "react";
import { Button, Icon, Sheet } from "../../ui";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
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
    text: "VLESS, ссылка из бота или прокси. Отдельный Happ не нужен",
  },
  {
    id: "own-vpn",
    section: "overview",
    icon: "shield",
    title: "Я работаю через свой VPN",
    text: "Happ, Amnezia или Outline. Застава подстрахует",
  },
  {
    id: "get-zastava-vpn",
    section: "connect",
    icon: "zap",
    title: "Прокси для ИИ, 5 дней бесплатно",
    text: "5 дней и 2 ГБ чистого прокси без карты",
  },
];

export interface WelcomeSheetProps {
  open: boolean;
  onClose: () => void;
  onSelectSection?: (section: V4SectionKey) => void;
  onCompleted?: () => void;
  onUseOwnVpn?: () => Promise<void> | void;
  onStartTour?: () => void;
  onExploreSelf?: () => void;
}

/** Приветственный диалог DS v5.1 (`42-Welcome.png`). */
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
      if (options.useOwnVpn) await onUseOwnVpn?.();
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
      center
      onClose={() => void finish({ exploreSelf: true })}
      aria-label="Добро пожаловать"
      className="za-welcome za5-sheet-dlg za5-ton is-ok"
    >
      <div className="za5-sh-dh za5-sh-dh--ok">
        <Button
          variant="quiet"
          size="sm"
          iconOnly
          icon="x"
          className="za5-sh-cls"
          aria-label="Закрыть"
          onClick={() => void finish({ exploreSelf: true })}
        />
        <h2 className="za5-sh-title">{"Если связь рвётся,\nваш IP скрыт"}</h2>
        <p className="za5-sh-sub">Застава ведёт ИИ через один сервер. Обрыв? Запросы подождут</p>
        <div className="za5-sh-dog">
          <WatchdogMascot variant="v51" state="protected" mood="m-on" decorative />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws">
          <WatchdogPaws mood="m-on" />
        </div>

        <div className="za5-sh-db">

        <b className="zs-t-heading">Как подключимся?</b>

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

        <div className="za-welcome__actions">
          <Button variant="quiet" size="sm" disabled={saving} onClick={() => void finish({ exploreSelf: true })}>
            Разберусь сам
          </Button>
          <Button variant="secondary" disabled={saving} onClick={() => void finish({ startTour: true })}>
            Короткий тур
          </Button>
        </div>
        </div>
      </div>
    </Sheet>
  );
}
