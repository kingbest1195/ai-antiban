import { useEffect, useState } from "react";
import { Banner, Button, Icon, cx } from "../../ui";
import { humanizeErrorText } from "../../shared/errors";
import { WatchdogMascot } from "../mascot";
import { checkForUpdates, installUpdate } from "../../utils/api/updater";
import { openExternal } from "../../utils/opener";
import type { AppStateData, UpdateCheckResult } from "../../types";
import { ReleaseNotesView } from "./ReleaseNotesView";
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
  const [checking, setChecking] = useState<boolean>(!initialUpdate);
  const [stage, setStage] = useState<"idle" | "downloading" | "ready">(initialStage);
  const [progress, setProgress] = useState(initialProgress);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (initialUpdate) {
      setInfo(initialUpdate);
      setChecking(false);
      return;
    }
    let active = true;
    setChecking(true);
    setError(null);
    void checkForUpdates()
      .then((res) => {
        if (active) setInfo(res);
      })
      .catch((err) => {
        if (active) setError(humanizeErrorText(err));
      })
      .finally(() => {
        if (active) setChecking(false);
      });
    return () => {
      active = false;
    };
  }, [initialUpdate]);

  const busy = stage === "downloading";
  const hasUpdate = Boolean(info?.update_available);
  const isUpToDate = Boolean(info && !info.update_available);
  const currentVer = info?.current_version;
  const latestVer = info?.latest_version;
  const releaseNotesText = hasUpdate ? (info?.release_notes ?? "").trim() : "";

  const handleRecheck = async () => {
    if (checking || busy) return;
    setChecking(true);
    setError(null);
    try {
      const res = await checkForUpdates();
      setInfo(res);
    } catch (err) {
      setError(humanizeErrorText(err));
    } finally {
      setChecking(false);
    }
  };

  const handleStart = async () => {
    if (busy || !hasUpdate) return;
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

  const titleText =
    error && !checking && !hasUpdate
      ? "Не удалось проверить обновления"
      : !info
        ? checking
          ? "Проверяем обновления…"
          : "Не удалось проверить обновления"
        : isUpToDate
          ? `Установлена актуальная версия v${currentVer}`
          : stage === "ready"
            ? "Готово — перезапускаем"
            : busy
              ? `Скачиваем Заставу ${latestVer}`
              : `Вышла Застава ${latestVer}`;

  const reasonText =
    error && !checking && !hasUpdate
      ? "Проверьте интернет или VPN и попробуйте снова"
      : !info
        ? checking
          ? "Сверяем текущую версию с релизом на GitHub"
          : "Проверьте интернет или VPN и попробуйте снова"
        : isUpToDate
          ? "Вы используете последний стабильный релиз"
          : stage === "ready"
            ? `Застава ${latestVer} · защита на паузе на 3 секунды`
            : busy
              ? "Можно продолжать работать"
              : `У вас ${currentVer} · пара минут`;

  return (
    <section className="zp-win zp-win--inline zp-pad" role="dialog" aria-label="Обновление">
      <div className="zp-head">
        <WatchdogMascot state={busy || checking ? "scanning" : "protected"} reactions={busy || checking ? ["scan"] : ["happy"]} size={40} variant="v4" decorative />
        <div style={{ flex: 1, minWidth: 0 }}>
          <h2 className="zp-title">{titleText}</h2>
          <p className="zp-reason">{reasonText}</p>
        </div>
        {onClose && (
          <div className="zp-tools">
            <Button variant="quiet" size="sm" iconOnly icon="x" aria-label="Закрыть" onClick={onClose} />
          </div>
        )}
      </div>

      {releaseNotesText.length > 0 && <ReleaseNotesView notes={releaseNotesText} />}

      {hasUpdate && (busy || stage === "ready") && (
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
          <Banner tone="danger" icon="alert" title={hasUpdate ? "Не удалось обновить" : "Ошибка проверки обновлений"}>
            {error}
          </Banner>
        </div>
      )}

      {hasUpdate && (
        <div style={{ marginTop: "14px" }}>
          <Banner tone="info" icon="shield" title="Защита не прерывается">
            Пока Застава перезапускается, запросы к ИИ ждут на паузе — около 3 секунд.
          </Banner>
        </div>
      )}

      <div className="zp-btns">
        {hasUpdate ? (
          <>
            <Button variant="quiet" disabled={busy} onClick={onClose}>
              Позже
            </Button>
            <Button variant="primary" disabled={busy} onClick={() => void handleStart()}>
              {stage === "ready" ? "Перезапустить сейчас" : busy ? "Скачиваем…" : "Обновить и перезапустить"}
            </Button>
          </>
        ) : (
          <>
            {onClose && (
              <Button variant="quiet" disabled={checking} onClick={onClose}>
                Закрыть
              </Button>
            )}
            <Button variant="secondary" disabled={checking} onClick={() => void handleRecheck()}>
              {checking ? "Проверяем…" : "Проверить снова"}
            </Button>
          </>
        )}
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
