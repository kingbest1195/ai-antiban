import { useCallback, useEffect, useMemo, useRef, useState, type RefObject } from "react";
import { Badge, Banner, Button, Icon, Skeleton, cx } from "../../ui";
import type { ExplainTargetProps } from "../mascot";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ShowToast } from "../../shared/hooks";
import { useDocumentVisible } from "../../shared/hooks/useDocumentVisible";
import { humanizeErrorText } from "../../shared/errors";
import { getGuardBridgeStatus, type GuardBridgeStatus } from "../../utils/api/guardBridge";
import {
  QUOTA_MODE_EVENT,
  QUOTA_MODE_STORAGE_KEY,
  getQuotaCockpitSnapshot,
  readQuotaDisplayMode,
  triggerQuotaReserveRunway,
  writeQuotaDisplayMode,
  type QuotaCockpitSnapshot,
  type QuotaDisplayMode,
  type ReserveRunwayResult,
} from "../../utils/api/quotaCockpit";
import {
  buildQuotaCockpitViewModel,
  type QuotaBadgeTone,
} from "./quotaCockpitModel";
import "./overviewQuota.css";

export interface QuotaCockpitV4CardProps {
  initialSnapshot?: QuotaCockpitSnapshot | null;
  initialGuardStatus?: GuardBridgeStatus | null;
  initialMode?: QuotaDisplayMode;
  cardRef?: RefObject<HTMLElement | null>;
  onToast?: ShowToast;
  onOpenSettings?: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

function explainAttrs(
  key: ExplainKey,
  getExplainProps?: (k: ExplainKey) => ExplainTargetProps,
): ExplainTargetProps | { "data-explain": ExplainKey } {
  return getExplainProps ? getExplainProps(key) : { "data-explain": key };
}

function badgeIcon(tone: QuotaBadgeTone): "check" | "alert" | undefined {
  if (tone === "warn" || tone === "danger") return "alert";
  if (tone === "ok") return "check";
  return undefined;
}

/** Карточка «Лимиты» DS v5.1 с 66px clip-path шкалами `.za5-lim` и раскрытием деталей. */
export function QuotaCockpitV4Card({
  initialSnapshot = null,
  initialGuardStatus = null,
  initialMode,
  cardRef,
  onToast,
  onOpenSettings,
  getExplainProps,
}: QuotaCockpitV4CardProps) {
  const [snapshot, setSnapshot] = useState<QuotaCockpitSnapshot | null>(initialSnapshot);
  const [guardStatus, setGuardStatus] = useState<GuardBridgeStatus | null>(initialGuardStatus);
  const [mode, setMode] = useState<QuotaDisplayMode>(() => initialMode ?? readQuotaDisplayMode());
  const [loading, setLoading] = useState(!initialSnapshot);
  const [refreshing, setRefreshing] = useState(false);
  const [switchingRunway, setSwitchingRunway] = useState(false);
  const [autoTeleport, setAutoTeleport] = useState(true);
  const [runwayResult, setRunwayResult] = useState<ReserveRunwayResult | null>(null);
  const [errorText, setErrorText] = useState<string | null>(null);
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});
  const [expandedCache, setExpandedCache] = useState<Record<string, boolean>>({});
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const hasLoadedRef = useRef(Boolean(initialSnapshot));
  const snapshotRef = useRef(snapshot);
  snapshotRef.current = snapshot;
  const onToastRef = useRef(onToast);
  onToastRef.current = onToast;
  const localInFlightRef = useRef(false);
  const syncNowSec = useCallback(() => setNowSec(Math.floor(Date.now() / 1000)), []);
  const isVisible = useDocumentVisible({ onResume: syncNowSec });

  const loadCockpit = useCallback(async (includeNetwork: boolean) => {
    if (!includeNetwork && localInFlightRef.current) return;
    if (includeNetwork) setRefreshing(true);
    else {
      localInFlightRef.current = true;
      setLoading((prev) => prev && !snapshotRef.current);
    }
    try {
      const [snap, guard] = await Promise.all([
        getQuotaCockpitSnapshot(includeNetwork),
        getGuardBridgeStatus().catch(() => null),
      ]);
      hasLoadedRef.current = true;
      setSnapshot(snap);
      if (guard) setGuardStatus(guard);
      setErrorText(null);
    } catch (err) {
      const msg = humanizeErrorText(err);
      setErrorText(msg);
      if (includeNetwork) {
        onToastRef.current?.("Не удалось обновить пульт квот", msg, "error");
      }
    } finally {
      if (!includeNetwork) localInFlightRef.current = false;
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    if (initialSnapshot || hasLoadedRef.current) return;
    hasLoadedRef.current = true;
    void loadCockpit(false);
  }, [initialSnapshot, loadCockpit]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onRefreshLocal = () => {
      void loadCockpit(false);
    };
    const onVisibilityChange = () => {
      if (typeof document !== "undefined" && document.visibilityState === "visible") {
        setNowSec(Math.floor(Date.now() / 1000));
        void loadCockpit(false);
      }
    };
    const intervalId = isVisible ? window.setInterval(onRefreshLocal, 60_000) : null;
    window.addEventListener?.("focus", onRefreshLocal);
    if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    return () => {
      if (intervalId !== null) window.clearInterval(intervalId);
      window.removeEventListener?.("focus", onRefreshLocal);
      if (typeof document !== "undefined" && typeof document.removeEventListener === "function") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
    };
  }, [isVisible, loadCockpit]);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.addEventListener !== "function") return;
    const onProChanged = () => void loadCockpit(false);
    const onModeEvent = (ev: Event) => {
      const next = (ev as CustomEvent<{ mode?: QuotaDisplayMode }>).detail?.mode;
      if (next === "used" || next === "remaining") setMode(next);
    };
    const onStorage = (ev: StorageEvent) => {
      if (ev.key === QUOTA_MODE_STORAGE_KEY && (ev.newValue === "used" || ev.newValue === "remaining")) {
        setMode(ev.newValue);
      }
    };
    window.addEventListener("zastava:pro-status-changed", onProChanged);
    window.addEventListener(QUOTA_MODE_EVENT, onModeEvent);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener("zastava:pro-status-changed", onProChanged);
      window.removeEventListener(QUOTA_MODE_EVENT, onModeEvent);
      window.removeEventListener("storage", onStorage);
    };
  }, [loadCockpit]);

  const view = useMemo(
    () => (snapshot ? buildQuotaCockpitViewModel(snapshot, nowSec, mode) : null),
    [snapshot, nowSec, mode],
  );

  useEffect(() => {
    if (!isVisible || !view?.hasNextResetTimer) return;
    setNowSec(Math.floor(Date.now() / 1000));
    const id = window.setInterval(() => setNowSec(Math.floor(Date.now() / 1000)), 30_000);
    return () => window.clearInterval(id);
  }, [isVisible, view?.hasNextResetTimer]);

  const toggleDisplayMode = () => {
    const next: QuotaDisplayMode = mode === "used" ? "remaining" : "used";
    setMode(next);
    writeQuotaDisplayMode(next);
  };

  const handleReserveRunway = async () => {
    if (switchingRunway) return;
    setSwitchingRunway(true);
    try {
      const res = await triggerQuotaReserveRunway(null, autoTeleport);
      setRunwayResult(res);
      onToast?.(
        "Запасной аккаунт активирован",
        `Комната переключена на «${res.switchedRoomLabel}».`,
        "success",
      );
      void loadCockpit(false);
    } catch (err) {
      onToast?.("Не удалось переключить комнату", humanizeErrorText(err), "error");
    } finally {
      setSwitchingRunway(false);
    }
  };

  return (
    <section ref={cardRef} className="za5-sec" aria-label="Лимиты" data-testid="quota-cockpit-card">
      <div className="za5-sh">
        <h2 className="za5-t1">Лимиты</h2>
        <div className="za-quota__head-actions">
          <button
            type="button"
            className="za5-lnk"
            data-testid="quota-mode-toggle"
            aria-pressed={mode === "used"}
            aria-label="Переключить отображение: Использовано или Осталось"
            onClick={toggleDisplayMode}
            {...explainAttrs("quotaDisplayMode", getExplainProps)}
          >
            <span>{mode === "used" ? "Использовано" : "Осталось"}</span>
            <span className="za-quota__mode-arrows" aria-hidden="true">⇅</span>
          </button>
          {snapshot?.proAllowed && <Badge tone="ok">Pro</Badge>}
          <Button
            variant="quiet"
            size="sm"
            iconOnly
            icon="refresh"
            aria-label="Обновить квоты и балансы"
            disabled={refreshing || Boolean(snapshot?.networkPaused)}
            onClick={() => void loadCockpit(true)}
            {...explainAttrs("quotaRefresh", getExplainProps)}
          />
        </div>
      </div>

      {view?.networkPaused && (
        <div className="za-quota__pause-wrap">
          <span className="za-quota__pause-chip" data-testid="quota-network-paused">
            Сеть на паузе · только локально
          </span>
        </div>
      )}

      {loading && !snapshot ? (
        <div className="za5-pn"><Skeleton variant="text" lines={3} /></div>
      ) : errorText && !snapshot ? (
        <Banner tone="warn" icon="alert" title="Не удалось загрузить квоты">{errorText}</Banner>
      ) : snapshot && view ? (
        <>
          {view.items.length > 0 ? (
            <ul className="za-quota__list">
              {view.items.map((item) => {
                const isExpanded = Boolean(expandedRows[item.id]);
                const primary = item.windows[0];
                const secondary = item.windows[1];
                const remPct = primary ? Math.max(0, Math.min(100, 100 - primary.usedPct)) : 100;
                const isWrn = Boolean(primary && (remPct < 25 || primary.tone !== "brand"));
                const cut = primary ? Math.max(0, Math.min(100, 100 - primary.displayPct)) : 100;
                const isBalanceRow = item.id === "deepseek" || item.id === "openrouter";
                const metaLeft = item.resetSummary ?? primary?.resetLabel ?? primary?.shortLabel ?? "";
                const metaRight = secondary
                  ? `${secondary.shortLabel} ${secondary.displayPct}%${item.windows.length > 2 ? ` · +${item.windows.length - 2}` : ""}`
                  : item.statusBadge ?? "";

                return (
                  <li key={item.id} className={cx("za-quota__item", !primary && "za-quota__item--plain")} data-quota-tool={item.id}>
                    {primary ? (
                      <button
                        type="button"
                        className="za-quota__lim-btn"
                        data-testid={`quota-row-toggle-${item.id}`}
                        aria-expanded={isExpanded}
                        onClick={() => setExpandedRows((prev) => ({ ...prev, [item.id]: !prev[item.id] }))}
                        {...explainAttrs("quotaProviderRow", getExplainProps)}
                      >
                        <div className={cx("za5-lim", isWrn && "is-wrn")}>
                          <span className="za5-ly">
                            <span className="za5-num">{primary.displayPct}%</span>
                            <span className="za-quota__lim-label">
                              {item.name}
                              {item.planLabel && <span className="za-quota__plan"> · {item.planLabel}</span>}
                            </span>
                          </span>
                          <span className="za5-ly is-f" aria-hidden="true" style={{ clipPath: `inset(0 ${cut}% 0 0)` }}>
                            <span className="za5-num">{primary.displayPct}%</span>
                            <span className="za-quota__lim-label">
                              {item.name}
                              {item.planLabel && <span className="za-quota__plan-fill"> · {item.planLabel}</span>}
                            </span>
                          </span>
                        </div>
                        <span className="za5-x za-quota__lim-meta">
                          <span>{metaLeft}</span>
                          <span className="za-quota__right-meta">
                            {metaRight && <span>{metaRight}</span>}
                            <Icon name="chev" size={13} className={cx("za-quota__chev", isExpanded && "za-quota__chev--open")} />
                          </span>
                        </span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="za-quota__row-plain"
                        data-testid={`quota-row-toggle-${item.id}`}
                        aria-expanded={isExpanded}
                        onClick={() => setExpandedRows((prev) => ({ ...prev, [item.id]: !prev[item.id] }))}
                        {...explainAttrs("quotaProviderRow", getExplainProps)}
                      >
                        <span className="za-quota__plain-body">
                          <span className="za-quota__title-group">
                            <span className="za-quota__name">{item.name}</span>
                            {item.planLabel && <span className="za-quota__plan">· {item.planLabel}</span>}
                          </span>
                          {item.fallbackLine && <span className="za-quota__detail">{item.fallbackLine}</span>}
                        </span>
                        <span className="za-quota__right-meta">
                          {item.statusBadge ? (
                            isBalanceRow ? (
                              <b className="za5-num za-quota__bal">{item.statusBadge}</b>
                            ) : (
                              <Badge tone={item.badgeTone} icon={badgeIcon(item.badgeTone)}>{item.statusBadge}</Badge>
                            )
                          ) : item.resetSummary ? (
                            <span className="za-quota__reset">{item.resetSummary}</span>
                          ) : null}
                          <Icon name="chev" size={14} className={cx("za-quota__chev", isExpanded && "za-quota__chev--open")} />
                        </span>
                      </button>
                    )}

                    {isExpanded && (
                      <div className="za-quota__drawer" data-testid={`quota-drawer-${item.id}`}>
                        {item.windows.map((w) => {
                          const wCut = Math.max(0, Math.min(100, 100 - w.displayPct));
                          const wRem = Math.max(0, Math.min(100, 100 - w.usedPct));
                          const wWrn = wRem < 25 || w.tone !== "brand";
                          return (
                            <div key={`${w.id}-wide`} className="za-quota__wide-item">
                              <div
                                className={cx("za5-lim za5-lim--sm", wWrn && "is-wrn")}
                                role="progressbar"
                                aria-label={`${item.name} ${w.detailLabel}`}
                                aria-valuemin={0}
                                aria-valuemax={100}
                                aria-valuenow={w.displayPct}
                              >
                                <span className="za5-ly">
                                  <span className="za5-num">{w.displayPct}%</span>
                                  <span className="za-quota__lim-label">{w.detailLabel}</span>
                                </span>
                                <span className="za5-ly is-f" aria-hidden="true" style={{ clipPath: `inset(0 ${wCut}% 0 0)` }}>
                                  <span className="za5-num">{w.displayPct}%</span>
                                  <span className="za-quota__lim-label">{w.detailLabel}</span>
                                </span>
                              </div>
                              <div className="za-quota__wide-head">
                                <span className="za-quota__wide-reset">
                                  {w.resetLabel ?? (mode === "used" ? "потрачено" : "осталось")}
                                </span>
                                <strong className="za-quota__wide-pct">
                                  {w.displayPct}% {mode === "used" ? "потрачено" : "осталось"}
                                </strong>
                              </div>
                            </div>
                          );
                        })}

                        {item.secondaryLine && (
                          <div className="za-quota__sub-row">
                            <p className="za-quota__sub">{item.secondaryLine}</p>
                            {item.expandedDetail && (
                              <button
                                type="button"
                                className="za-quota__more"
                                aria-expanded={Boolean(expandedCache[item.id])}
                                onClick={() => setExpandedCache((prev) => ({ ...prev, [item.id]: !prev[item.id] }))}
                              >
                                {expandedCache[item.id] ? "Скрыть кэш" : "Кэш и оценка по API"}
                              </button>
                            )}
                            {item.supportsManualProbe && (
                              <Button
                                size="sm"
                                variant="quiet"
                                disabled={refreshing || view.networkPaused}
                                onClick={() => void loadCockpit(true)}
                              >
                                Проверить шлюз
                              </Button>
                            )}
                          </div>
                        )}

                        {item.expandedDetail && expandedCache[item.id] && (
                          <p className="za-quota__sub" data-testid={`quota-expanded-${item.id}`}>
                            {item.expandedDetail}
                          </p>
                        )}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : (
            <p className="za5-s">Локальные ИИ-инструменты пока не обнаружены.</p>
          )}

          {view.notFoundTools.length > 0 && (
            <p className="za-quota__missing" data-testid="quota-not-found">
              Не найдено на этом ПК: {view.notFoundTools.join(", ")}
            </p>
          )}

          {snapshot.proAllowed ? (
            <div className="za-quota__pro-bar" data-testid="quota-pro-controls">
              <div className="za-quota__pro-actions">
                <div className="za-quota__runway-stack">
                  <Button
                    size="sm"
                    variant="secondary"
                    className="za-quota__runway-btn"
                    disabled={switchingRunway}
                    onClick={() => void handleReserveRunway()}
                    {...explainAttrs("quotaReserveRunway", getExplainProps)}
                  >
                    {switchingRunway ? "Переключаем…" : "Запасная комната"}
                  </Button>
                  <p className="za-quota__runway-hint">
                    Откроет другой чистый профиль браузера, если лимит текущего аккаунта закончился
                  </p>
                </div>
                <label className="za-quota__check" {...explainAttrs("quotaAutoTeleport", getExplainProps)}>
                  <input type="checkbox" checked={autoTeleport} onChange={(e) => setAutoTeleport(e.target.checked)} />
                  <span>Перенести правила и контекст</span>
                </label>
              </div>
              <div className="za-quota__tg">
                <span>
                  ТГ-уведомления:{" "}
                  {guardStatus?.connected ? `подключены (${guardStatus.device_label})` : "не подключены"}
                </span>
                {!guardStatus?.connected && onOpenSettings && (
                  <Button size="sm" variant="quiet" onClick={onOpenSettings} {...explainAttrs("telegramGuard", getExplainProps)}>
                    Настроить
                  </Button>
                )}
              </div>
              {runwayResult && (
                <Banner tone="ok" icon="check" title={`Активна комната: ${runwayResult.switchedRoomLabel}`}>
                  {runwayResult.teleportResult ? "Контекст правил перенесён автоматически." : "Переключение выполнено без переноса правил."}
                </Banner>
              )}
            </div>
          ) : (
            <p className="za-quota__free-note" data-testid="quota-free-note">
              Авто-смена комнаты и ТГ-алерты о сбросе — в Pro
            </p>
          )}
        </>
      ) : null}
    </section>
  );
}
