import { useCallback, useEffect, useRef, useState } from "react";
import type { ReactElement } from "react";
import { Badge, Button, Icon, Segmented, type SegmentedOption } from "../../ui";
import { WatchdogMascot, WatchdogPaws } from "../mascot";
import type { ShowToast } from "../../shared/hooks/useToasts";
import { humanizeErrorText } from "../../shared/errors";
import { openExternal } from "../../utils/opener";
import {
  exportPairBackupFile,
  getPairLanStatus,
  preparePairQr,
  startPairLanSession,
  stopPairLanSession,
  type PairLanSessionDto,
  type PairLanSessionStatus,
  type PairQrPayloadDto,
} from "../../utils/api/pair";
import "./pairIphoneModal.css";

export type PairTab = "qr" | "lan" | "file";

export interface PairIphoneModalProps {
  open: boolean;
  onClose: () => void;
  appStoreUrl?: string;
  minIosVersion?: string;
  onToast?: ShowToast;
}

const DEFAULT_BACKUP_PATH = "zastava-iphone-backup.zstvbackup";
const ANIM_FRAME_INTERVAL_MS = 220;
const LAN_POLL_INTERVAL_MS = 1500;
const PAIR_TABS: SegmentedOption<PairTab>[] = [
  { value: "qr", label: "QR" },
  { value: "lan", label: "По Wi-Fi" },
  { value: "file", label: "Файл" },
];

export const encodeSvgDataUri = (svg: string): string =>
  `data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}`;

export const formatLanPin = (pin: string): string => {
  const digits = pin.replace(/\s+/g, "");
  return digits.length === 6 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits;
};

export function validatePairPassphrase(pass: string, confirm: string): string | null {
  if (pass.trim().length < 8) return "Парольная фраза должна содержать не менее 8 символов.";
  if (pass !== confirm) return "Парольные фразы не совпадают.";
  return null;
}

const LAN_STATUS_META: Record<PairLanSessionStatus, { text: string; tone: "ok" | "warn" | "danger" | "neutral" }> = {
  idle: { text: "Готово к запуску", tone: "neutral" },
  waiting: { text: "Ждём подключения iPhone", tone: "neutral" },
  completed: { text: "Передано на iPhone", tone: "ok" },
  expired: { text: "Код истёк — обновите", tone: "warn" },
  exhausted: { text: "Попытки закончились", tone: "danger" },
  cancelled: { text: "Сессия остановлена", tone: "neutral" },
};

export function PairIphoneModal({
  open,
  onClose,
  appStoreUrl,
  minIosVersion = "17",
  onToast,
}: PairIphoneModalProps): ReactElement | null {
  const [tab, setTab] = useState<PairTab>("qr");
  // Секреты строго выключены по умолчанию.
  const [includeApiKeys, setIncludeApiKeys] = useState(false);
  const [includeGuardCode, setIncludeGuardCode] = useState(false);

  const [qrPayload, setQrPayload] = useState<PairQrPayloadDto | null>(null);
  const [qrLoading, setQrLoading] = useState(false);
  const [qrError, setQrError] = useState<string | null>(null);
  const [frameIndex, setFrameIndex] = useState(0);
  const [isPlaying, setIsPlaying] = useState(true);

  const [lanSession, setLanSession] = useState<PairLanSessionDto | null>(null);
  const [lanStatus, setLanStatus] = useState<PairLanSessionStatus>("idle");
  const [lanLeft, setLanLeft] = useState(120);
  const [lanLoading, setLanLoading] = useState(false);
  const [lanError, setLanError] = useState<string | null>(null);
  const lanActiveRef = useRef(false);

  const [backupPath, setBackupPath] = useState(DEFAULT_BACKUP_PATH);
  const [passphrase, setPassphrase] = useState("");
  const [passConfirm, setPassConfirm] = useState("");
  const [fileBusy, setFileBusy] = useState(false);
  const [fileError, setFileError] = useState<string | null>(null);
  const [savedPath, setSavedPath] = useState<string | null>(null);

  const stopLanIfActive = useCallback(() => {
    if (!lanActiveRef.current) return;
    lanActiveRef.current = false;
    void stopPairLanSession().catch(() => {});
  }, []);

  const loadQr = useCallback(async () => {
    setQrLoading(true);
    setQrError(null);
    try {
      const data = await preparePairQr({ include_api_keys: includeApiKeys, include_guard_pairing_code: includeGuardCode });
      setQrPayload(data);
      setFrameIndex(0);
      setIsPlaying(data.mode === "animated");
    } catch (err) {
      setQrError(humanizeErrorText(err));
    } finally {
      setQrLoading(false);
    }
  }, [includeApiKeys, includeGuardCode]);

  const startLan = useCallback(async () => {
    setLanLoading(true);
    setLanError(null);
    try {
      const session = await startPairLanSession({ include_api_keys: includeApiKeys, include_guard_pairing_code: includeGuardCode });
      lanActiveRef.current = true;
      setLanSession(session);
      setLanStatus("waiting");
      setLanLeft(session.ttl_seconds || 120);
    } catch (err) {
      setLanError(humanizeErrorText(err));
      setLanStatus("idle");
    } finally {
      setLanLoading(false);
    }
  }, [includeApiKeys, includeGuardCode]);

  useEffect(() => { if (open && tab === "qr") void loadQr(); }, [open, tab, loadQr]);
  useEffect(() => {
    if (!open || tab !== "lan") { stopLanIfActive(); return; }
    void startLan();
    return () => { stopLanIfActive(); };
  }, [open, tab, startLan, stopLanIfActive]);
  useEffect(() => () => { stopLanIfActive(); }, [stopLanIfActive]);

  const totalFrames = qrPayload?.frame_svgs?.length ? qrPayload.frame_svgs.length : 1;
  const isAnimated = Boolean(qrPayload && qrPayload.mode === "animated" && totalFrames > 1);

  useEffect(() => {
    if (!open || tab !== "qr" || !isAnimated || !isPlaying) return;
    const id = window.setInterval(() => setFrameIndex((i) => (i + 1) % totalFrames), ANIM_FRAME_INTERVAL_MS);
    return () => window.clearInterval(id);
  }, [open, tab, isAnimated, isPlaying, totalFrames]);

  useEffect(() => {
    if (!open || tab !== "lan" || !lanSession || lanStatus !== "waiting") return;
    const tick = window.setInterval(() => {
      const next = Math.max(0, lanSession.expires_at_utc - Math.floor(Date.now() / 1000));
      setLanLeft(next);
      if (next === 0) setLanStatus("expired");
    }, 1000);
    const poll = window.setInterval(() => {
      void getPairLanStatus()
        .then((st) => {
          setLanStatus(st.status);
          if (st.status === "completed") {
            lanActiveRef.current = false;
            onToast?.("Перенесено на iPhone", "Серверы и чистые комнаты переданы по Wi-Fi.", "success");
          } else if (!st.active) lanActiveRef.current = false;
        })
        .catch(() => {});
    }, LAN_POLL_INTERVAL_MS);
    return () => { window.clearInterval(tick); window.clearInterval(poll); };
  }, [open, tab, lanSession, lanStatus, onToast]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { e.preventDefault(); onClose(); } };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  const handleExportFile = async () => {
    const err = validatePairPassphrase(passphrase, passConfirm);
    if (err) { setFileError(err); return; }
    setFileBusy(true);
    setFileError(null);
    setSavedPath(null);
    try {
      const res = await exportPairBackupFile(backupPath.trim() || DEFAULT_BACKUP_PATH, passphrase, {
        include_api_keys: includeApiKeys,
        include_guard_pairing_code: includeGuardCode,
      });
      setSavedPath(res.path);
      onToast?.("Файл сохранён", res.path, "success");
    } catch (e) {
      setFileError(humanizeErrorText(e));
    } finally {
      setFileBusy(false);
    }
  };

  if (!open) return null;
  const activeQrSvg = qrPayload ? (isAnimated ? qrPayload.frame_svgs[frameIndex % totalFrames] : qrPayload.qr_svg) : null;
  const lanMeta = LAN_STATUS_META[lanStatus];

  return (
    <div className="za5-pair-scrim" onClick={onClose}>
      <section className="za5-pair-dlg za5-ton is-ok" role="dialog" aria-modal="true" aria-label="Перенести на iPhone" onClick={(e) => e.stopPropagation()}>
        <div className="za5-pair-dh">
          <button type="button" className="za5-pair-cls" aria-label="Закрыть" onClick={onClose}><Icon name="x" size={16} /></button>
          <h2 className="za5-pair-title">Перенести на iPhone</h2>
          <p className="za5-pair-sub">Серверы и чистые комнаты без облака. iOS {minIosVersion}+</p>
          <div className="za5-pair-dog"><WatchdogMascot variant="v51" state="protected" mood="m-happy" decorative /></div>
        </div>

        <div className="za5-pair-db">
          <div className="za5-pair-paws"><WatchdogPaws mood="m-on" /></div>
          <Segmented<PairTab> aria-label="Способ переноса на iPhone" options={PAIR_TABS} value={tab} onChange={setTab} />

          {tab === "qr" && (
            <div className="za5-pair-panel" data-testid="pair-tab-qr">
              {qrError ? (
                <><p className="za5-pair-err">{qrError}</p><Button size="sm" onClick={() => void loadQr()}>Повторить</Button></>
              ) : (
                <div className="za5-pair-qr-row">
                  <div className="za5-pair-qr-box">
                    {activeQrSvg && !qrLoading
                      ? <img className="za5-pair-qr-img" src={encodeSvgDataUri(activeQrSvg)} alt="QR-код для переноса на iPhone" />
                      : <span className="za5-pair-note">Готовим QR…</span>}
                  </div>
                  <div className="za5-pair-meta">
                    <p className="za5-pair-desc">{isAnimated ? "Наведите камеру Заставы на iPhone — коды сменяются по кругу." : "Наведите камеру Заставы на iPhone на этот код."}</p>
                    {isAnimated && (
                      <>
                        <div className="za5-pair-prog" role="progressbar" aria-label="Прогресс кадров" aria-valuemin={1} aria-valuemax={totalFrames} aria-valuenow={frameIndex + 1}>
                          <i style={{ width: `${Math.round(((frameIndex + 1) / totalFrames) * 100)}%` }} />
                        </div>
                        <span className="za5-pair-note" data-testid="pair-qr-frame-counter">Кадр {frameIndex + 1} / {totalFrames}</span>
                        <div className="za5-pair-controls">
                          <Button size="sm" onClick={() => setIsPlaying((p) => !p)}>{isPlaying ? "Пауза" : "Старт"}</Button>
                          <Button size="sm" variant="quiet" onClick={() => { setIsPlaying(false); setFrameIndex((i) => (i - 1 + totalFrames) % totalFrames); }}>Назад</Button>
                          <Button size="sm" variant="quiet" onClick={() => { setIsPlaying(false); setFrameIndex((i) => (i + 1) % totalFrames); }}>Вперёд</Button>
                        </div>
                      </>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === "lan" && (
            <div className="za5-pair-panel" data-testid="pair-tab-lan">
              {lanError ? <p className="za5-pair-err">{lanError}</p> : (
                <div className="za5-pair-qr-row">
                  <div className="za5-pair-qr-box">
                    {lanSession?.qr_svg && !lanLoading
                      ? <img className="za5-pair-qr-img" src={encodeSvgDataUri(lanSession.qr_svg)} alt="QR-код локальной сессии Wi-Fi" />
                      : <span className="za5-pair-note">Запускаем…</span>}
                  </div>
                  <div className="za5-pair-meta">
                    <span className="za5-pair-note">PIN-код (только на экране компьютера)</span>
                    <strong className="za5-pair-pin" data-testid="pair-lan-pin">{lanSession ? formatLanPin(lanSession.pin) : "— —"}</strong>
                    <div className="za5-pair-controls">
                      <Badge tone={lanMeta.tone}>{lanMeta.text}</Badge>
                      <span className="za5-pair-note" data-testid="pair-lan-ttl">{lanLeft} с</span>
                    </div>
                    <Button size="sm" disabled={lanLoading} onClick={() => void startLan()}>Обновить код</Button>
                  </div>
                </div>
              )}
            </div>
          )}

          {tab === "file" && (
            <div className="za5-pair-panel" data-testid="pair-tab-file">
              <div className="za5-pair-field">
                <label className="za5-pair-label" htmlFor="pair-pass">Парольная фраза (минимум 8 символов)</label>
                <input id="pair-pass" type="password" className="za5-pair-input" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} placeholder="Минимум 8 символов" />
              </div>
              <div className="za5-pair-field">
                <label className="za5-pair-label" htmlFor="pair-pass-confirm">Повторите фразу</label>
                <input id="pair-pass-confirm" type="password" className="za5-pair-input" value={passConfirm} onChange={(e) => setPassConfirm(e.target.value)} placeholder="Повторите пароль" />
              </div>
              <div className="za5-pair-field">
                <label className="za5-pair-label" htmlFor="pair-path">Имя файла</label>
                <input id="pair-path" type="text" className="za5-pair-input" value={backupPath} onChange={(e) => setBackupPath(e.target.value)} />
              </div>
              {fileError && <p className="za5-pair-err" role="alert" data-testid="pair-file-error">{fileError}</p>}
              {savedPath && <p className="za5-pair-ok" data-testid="pair-file-saved">Сохранено: {savedPath}. Передайте через AirDrop, «Файлы» или Telegram Избранное.</p>}
              <Button variant="primary" size="sm" disabled={fileBusy} onClick={() => void handleExportFile()}>{fileBusy ? "Сохраняем…" : "Сохранить .zstvbackup"}</Button>
            </div>
          )}

          <div className="za5-pair-opts">
            <label className="za5-pair-check">
              <input type="checkbox" checked={includeApiKeys} onChange={(e) => setIncludeApiKeys(e.target.checked)} data-testid="pair-opt-api-keys" />
              <span>Передать API-ключи DeepSeek / OpenRouter</span>
            </label>
            <label className="za5-pair-check">
              <input type="checkbox" checked={includeGuardCode} onChange={(e) => setIncludeGuardCode(e.target.checked)} data-testid="pair-opt-guard-code" />
              <span>Передать код сопряжения уведомлений</span>
            </label>
            <p className="za5-pair-note">Cookies браузера и пароли Чистой комнаты никогда не передаются</p>
          </div>

          <div className="za5-pair-foot">
            {appStoreUrl ? <Button size="sm" variant="quiet" onClick={() => void openExternal(appStoreUrl)}>Открыть Заставу в App Store</Button> : <span />}
            <Button size="sm" onClick={onClose}>Закрыть</Button>
          </div>
        </div>
      </section>
    </div>
  );
}
