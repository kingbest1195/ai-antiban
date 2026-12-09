import { useEffect, useState } from "react";
import { Banner, Button, Icon, cx } from "../../ui";
import { humanizeErrorText } from "../../shared/errors";
import { WatchdogMascot } from "../mascot";
import { checkForUpdates, installUpdate } from "../../utils/api/updater";
import { openExternal } from "../../utils/opener";
import type { AppStateData, UpdateCheckResult } from "../../types";
import "./popups.css";

export interface UpdateModalProps {
  initialUpdate?: UpdateCheckResult | null;
  initialStage?: "idle" | "downloading" | "ready";
  initialProgress?: number;
  onClose?: () => void;
}

/** Окно обновления и загрузки релиза (DS v4 + `utils/api/updater.ts`). */
export function UpdateModal({
  initialUpdate,
  initialStage = "idle",
  initialProgress = 0,
  onClose,
}: UpdateModalProps) {
  const [info, setInfo] = useState<UpdateCheckResult | null>(initialUpdate ?? null);
  const [stage, setStage] = useState<"idle" | "downloading" | "ready">(initialStage);
  const [progress, setProgress] = useState(initialProgress);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialUpdate) return;
    let active = true;
    void checkForUpdates()
      .then((res) => {
        if (active) setInfo(res);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [initialUpdate]);

  const busy = stage === "downloading";
  const currentVer = info?.current_version ?? "4.0.1";
  const latestVer = info?.latest_version ?? "4.0.2";
  const notesLines = (info?.release_notes ?? "")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .slice(0, 4);

  const handleStart = async () => {
    if (busy) return;
    setError(null);
    setStage("downloading");
    setProgress(35);
    try {
      const res = await installUpdate();
      setProgress(100);
      setStage("ready");
      if (!res.success && res.message) {
        setError(res.message);
        setStage("idle");
      }
    } catch (err) {
      setError(humanizeErrorText(err));
      setStage("idle");
    }
  };

  return (
    <section className="zp-win zp-win--inline zp-pad" role="dialog" aria-label="Обновление">
      <div className="zp-head">
        <WatchdogMascot state={busy ? "scanning" : "protected"} reactions={busy ? ["scan"] : ["happy"]} size={40} variant="v4" decorative />
        <div style={{ flex: 1, minWidth: 0 }}>
          <h2 className="zp-title">
            {stage === "ready"
              ? "Готово — перезапускаем"
              : busy
                ? `Скачиваем Заставу ${latestVer}`
                : `Вышла Застава ${latestVer}`}
          </h2>
          <p className="zp-reason">
            {stage === "ready"
              ? `Застава ${latestVer} · защита на паузе на 3 секунды`
              : busy
                ? "Можно продолжать работать"
                : `У вас ${currentVer} · пара минут`}
          </p>
        </div>
        {onClose && (
          <div className="zp-tools">
            <Button variant="quiet" size="sm" iconOnly icon="x" aria-label="Закрыть" onClick={onClose} />
          </div>
        )}
      </div>

      {notesLines.length > 0 && (
        <ul className="zp-rel">
          {notesLines.map((line) => (
            <li key={line}>
              <Icon name="check" size={14} />
              <span>{line}</span>
            </li>
          ))}
        </ul>
      )}

      {(busy || stage === "ready") && (
        <>
          <div
            className="zp-prog"
            role="progressbar"
            aria-valuenow={progress}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <i style={{ width: `${Math.min(100, Math.max(0, progress))}%` }} />
          </div>
          <p className="zp-note" style={{ marginTop: "6px" }}>
            {stage === "ready" ? "Загружено · проверили подпись" : `Загрузка… ${progress}%`}
          </p>
        </>
      )}

      {error && (
        <div style={{ marginTop: "12px" }}>
          <Banner tone="danger" icon="alert" title="Не удалось обновить">
            {error}
          </Banner>
        </div>
      )}

      <div style={{ marginTop: "14px" }}>
        <Banner tone="info" icon="shield" title="Защита не прерывается">
          Пока Застава перезапускается, запросы к ИИ ждут на паузе — около 3 секунд.
        </Banner>
      </div>

      <div className="zp-btns">
        <Button variant="quiet" disabled={busy} onClick={onClose}>
          Позже
        </Button>
        <Button variant="primary" disabled={busy} onClick={() => void handleStart()}>
          {stage === "ready" ? "Перезапустить сейчас" : busy ? "Скачиваем…" : "Обновить и перезапустить"}
        </Button>
      </div>

      <div className="zp-foot">
        <span>Подписано разработчиком · загрузка с GitHub</span>
        {info?.release_url && (
          <Button size="sm" variant="quiet" onClick={() => void openExternal(info.release_url)}>
            Все изменения
          </Button>
        )}
      </div>
    </section>
  );
}

const WHATS_NEW_CARDS = [
  { icon: "globe" as const, title: "Широкое окно", text: "Разделы по задачам слева, цветная точка — где нужно внимание" },
  { icon: "pulse" as const, title: "Проверки сами", text: "14 проверок при старте и смене сети — итог на значке маскота" },
  { icon: "shield" as const, title: "Тишина Claude", text: "Отчёты и аналитика выключаются одной кнопкой, Remote Control работает" },
  { icon: "info" as const, title: "Поиск ⌘K", text: "Наберите «сайт», «бэкап» или «часовой пояс» — и сразу туда" },
];

export interface WhatsNewModalProps {
  onClose?: () => void;
}

/** Окно «Что нового в Заставе 4.0» (после обновления). */
export function WhatsNewModal({ onClose }: WhatsNewModalProps) {
  const [mapOpen, setMapOpen] = useState(false);

  return (
    <section className="zp-win zp-win--inline zp-win--wide zp-pad" role="dialog" aria-label="Что нового в Заставе 4.0">
      <div className="zp-head">
        <WatchdogMascot state="protected" size={40} variant="v4" decorative />
        <div style={{ flex: 1 }}>
          <h2 className="zp-title" style={{ fontSize: "20px", lineHeight: "26px" }}>
            Застава 4.0 — та же защита, новое окно
          </h2>
          <p className="zp-reason">Всё, что было, на месте. Просто стало понятнее.</p>
        </div>
      </div>

      <div className="zp-new">
        {WHATS_NEW_CARDS.map((card) => (
          <div key={card.title} className="zp-new__card">
            <span className="za-offer__icon">
              <Icon name={card.icon} size={16} />
            </span>
            <p className="zs-row__title" style={{ fontWeight: 600 }}>
              {card.title}
            </p>
            <p className="zp-note">{card.text}</p>
          </div>
        ))}
      </div>

      <button
        className="zp-details__btn"
        type="button"
        style={{ marginTop: "14px" }}
        aria-expanded={mapOpen}
        onClick={() => setMapOpen((v) => !v)}
      >
        <Icon name="chev" size={14} />
        Где теперь то, что было в 3.4
      </button>

      <div className={cx("za-collapse", mapOpen && "za-collapse--open")}>
        <div>
          <div className="zp-map">
            <span>Нейросети и защита</span>
            <Icon name="arrow" size={14} />
            <span>Программы и сервисы</span>
            <span>VPN и ключи</span>
            <Icon name="arrow" size={14} />
            <span>Подключение</span>
            <span>Аккаунты, Бункер и SOS</span>
            <Icon name="arrow" size={14} />
            <span>Claude · Аккаунты · Бункер · Помощь</span>
            <span>Проверки и гайды</span>
            <Icon name="arrow" size={14} />
            <span>Проверки · Гайды</span>
            <span>Меню ⋮ и Настройки</span>
            <Icon name="arrow" size={14} />
            <span>Настройки внизу слева</span>
          </div>
        </div>
      </div>

      <div className="zp-btns" style={{ marginTop: "18px" }}>
        <Button variant="primary" onClick={onClose}>
          Понятно, поехали
        </Button>
      </div>
    </section>
  );
}

/** Показывать ли upgrade-гайд «Что нового»: только мигрантам, ещё не видевшим sheet. */
export function shouldShowWhatsNew(state: AppStateData | null | undefined): boolean {
  if (!state) return false;
  return !state.whats_new_v3_seen && Boolean(state.onboarding_v3_done);
}
