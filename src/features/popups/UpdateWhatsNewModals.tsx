import { useEffect, useState } from "react";
import { Banner, Button, Icon, cx } from "../../ui";
import { humanizeErrorText } from "../../shared/errors";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
import { checkForUpdates, installUpdate } from "../../utils/api/updater";
import { openExternal } from "../../utils/opener";
import type { AppStateData, UpdateCheckResult } from "../../types";
import { ReleaseNotesView } from "./ReleaseNotesView";
import "./popups.css";
import "./trayPopover.css";

export interface UpdateModalProps {
  initialUpdate?: UpdateCheckResult | null;
  initialStage?: "idle" | "downloading" | "ready";
  initialProgress?: number;
  onClose?: () => void;
}

/** Окно обновления и загрузки релиза DS v5.1 (`source/sheets.html`). */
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
    if (initialUpdate) { setInfo(initialUpdate); setChecking(false); return; }
    let active = true;
    setChecking(true);
    setError(null);
    void checkForUpdates()
      .then((res) => { if (active) setInfo(res); })
      .catch((err) => { if (active) setError(humanizeErrorText(err)); })
      .finally(() => { if (active) setChecking(false); });
    return () => { active = false; };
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
    try { setInfo(await checkForUpdates()); }
    catch (err) { setError(humanizeErrorText(err)); }
    finally { setChecking(false); }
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
      if (!res.success && res.message) { setError(res.message); setStage("idle"); }
    } catch (err) {
      setError(humanizeErrorText(err));
      setStage("idle");
    }
  };

  const titleText =
    error && !checking && !hasUpdate
      ? "Не удалось проверить обновления"
      : !info
        ? checking ? "Проверяем обновления…" : "Не удалось проверить обновления"
        : isUpToDate
          ? `Установлена актуальная версия v${currentVer}`
          : stage === "ready"
            ? "Готово, перезапускаем"
            : busy ? `Скачиваем Заставу ${latestVer}` : `Вышла Застава ${latestVer}`;

  const reasonText =
    error && !checking && !hasUpdate
      ? "Проверьте интернет или VPN и попробуйте снова"
      : !info
        ? checking ? "Сверяем текущую версию с релизом на GitHub" : "Проверьте интернет или VPN и попробуйте снова"
        : isUpToDate
          ? "Вы используете последний стабильный релиз"
          : stage === "ready"
            ? `Застава ${latestVer}. Запросы к ИИ подождут около 3 секунд и не уйдут в обход`
            : busy ? "Можно продолжать работать" : `У вас ${currentVer}. Обновление займёт пару минут`;

  return (
    <section className={cx("zp-win zp-win--inline za5-sheet-dlg za5-ton", hasUpdate ? "is-ok" : "")} role="dialog" aria-label="Обновление">
      <div className="za5-sh-dh za5-sh-dh--sm">
        {onClose && (
          <Button variant="quiet" size="sm" iconOnly icon="x" className="za5-sh-cls" aria-label="Закрыть" onClick={onClose} />
        )}
        <h2 className="za5-sh-title za5-sh-title--sm">{titleText}</h2>
        <p className="za5-sh-sub">{reasonText}</p>
        <div className="za5-sh-dog">
          <WatchdogMascot
            variant="v51"
            state={busy || checking ? "scanning" : "protected"}
            mood={busy || checking ? "m-scan" : "m-happy"}
            decorative
          />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws">
          <WatchdogPaws mood="m-on" />
        </div>

        <div className="za5-sh-db">

        {releaseNotesText.length > 0 && <ReleaseNotesView notes={releaseNotesText} />}

        {hasUpdate && (busy || stage === "ready") && (
          <>
            <div className="zp-prog" role="progressbar" aria-valuenow={progress} aria-valuemin={0} aria-valuemax={100}>
              <i style={{ width: `${Math.min(100, Math.max(0, progress))}%` }} />
            </div>
            <p className="zp-note">{stage === "ready" ? "Загружено, проверили подпись" : `Загрузка… ${progress}%`}</p>
          </>
        )}

        {error && (
          <Banner tone="danger" icon="alert" title={hasUpdate ? "Не удалось обновить" : "Ошибка проверки обновлений"}>
            {error}
          </Banner>
        )}

        {hasUpdate && (
          <p className="zp-reason">
            Пока Застава перезапускается, запросы к ИИ подождут около 3 секунд и не уйдут в обход.
          </p>
        )}

        <div className="zp-btns">
          {hasUpdate ? (
            <>
              <Button variant="quiet" disabled={busy} onClick={onClose}>Позже</Button>
              <Button variant="primary" disabled={busy} onClick={() => void handleStart()}>
                {stage === "ready" ? "Перезапустить сейчас" : busy ? "Скачиваем…" : "Обновить и перезапустить"}
              </Button>
            </>
          ) : (
            <>
              {onClose && <Button variant="quiet" disabled={checking} onClick={onClose}>Закрыть</Button>}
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
        </div>
      </div>
    </section>
  );
}

const WHATS_NEW_ROWS = [
  { icon: "check" as const, ok: true, title: "Цвет окна отвечает: можно ли работать", text: "Зелёный: да. Жёлтый: подождите. Красный: ИИ на паузе" },
  { icon: "arrow" as const, ok: false, title: "Видно, как идут запросы", text: "Через сервер к ИИ, а банки и сайты .ru напрямую" },
  { icon: "globe" as const, ok: false, title: "Карта вместо таблицы", text: "Где вас видят ИИ прямо сейчас" },
  { icon: "pulse" as const, ok: false, title: "Лимиты читаются с одного взгляда", text: "Закрашено то, что ещё можно потратить" },
];

export interface WhatsNewModalProps {
  onClose?: () => void;
}

/** Окно «Что нового в Заставе 5.1» (`57-PopNews.png`). */
export function WhatsNewModal({ onClose }: WhatsNewModalProps) {
  const [mapOpen, setMapOpen] = useState(false);

  return (
    <section className="zp-win zp-win--inline zp-win--wide za5-sheet-dlg za5-ton is-ok" role="dialog" aria-label="Что нового в Заставе 5.1">
      <div className="za5-sh-dh za5-sh-dh--ok">
        <span className="za5-sh-eyebrow">Застава 5.1</span>
        <h2 className="za5-sh-title">{"Та же защита,\nновый вид"}</h2>
        <p className="za5-sh-sub">Все функции на месте. Стало понятнее, что происходит</p>
        <div className="za5-sh-dog">
          <WatchdogMascot variant="v51" state="protected" mood="m-happy" decorative />
        </div>
      </div>

      <div className="za5-sh-db-wrap">
        <div className="za5-sh-paws">
          <WatchdogPaws mood="m-on" />
        </div>

        <div className="za5-sh-db">

        <div className="za5-sh-list">
          {WHATS_NEW_ROWS.map((row) => (
            <div key={row.title} className="za5-sh-row">
              <span className={cx("za5-sh-ic", row.ok && "za5-sh-ic--ok")}>
                <Icon name={row.icon} size={17} />
              </span>
              <span className="za5-sh-row-b">
                <b>{row.title}</b>
                <span>{row.text}</span>
              </span>
            </div>
          ))}
        </div>

        <button className="zp-details__btn" type="button" aria-expanded={mapOpen} onClick={() => setMapOpen((v) => !v)}>
          <Icon name="chev" size={14} />
          Все изменения
        </button>

        <div className={cx("za-collapse", mapOpen && "za-collapse--open")}>
          <div>
            <div className="zp-map">
              <span>Нейросети и защита</span><Icon name="arrow" size={14} /><span>Программы</span>
              <span>VPN и ключи</span><Icon name="arrow" size={14} /><span>Подключение</span>
              <span>Отчёты и аналитика</span><Icon name="arrow" size={14} /><span>Claude · Antigravity</span>
              <span>Проверки и гайды</span><Icon name="arrow" size={14} /><span>Проверки · Гайды</span>
            </div>
          </div>
        </div>

        <div className="zp-btns">
          <Button variant="primary" onClick={onClose}>Смотреть</Button>
        </div>
        </div>
      </div>
    </section>
  );
}

/** Показывать ли upgrade-гайд «Что нового»: только мигрантам, ещё не видевшим sheet. */
export function shouldShowWhatsNew(state: AppStateData | null | undefined): boolean {
  if (!state) return false;
  return !state.whats_new_v3_seen && Boolean(state.onboarding_v3_done);
}
