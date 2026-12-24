import { useEffect, useState } from "react";
import { Button, Icon, Switch, cx } from "../../ui";
import { WatchdogMascot } from "../mascot";
import type { CoreTunnelMode, TunnelStatusDto } from "../../types/tunnel";
import { getQuotaCockpitSnapshot, type QuotaCockpitSnapshot } from "../../utils/api/quotaCockpit";
import { hideTrayPopover, showMainWindow, type TrayPopoverState } from "../../utils/api/trayPopover";
import {
  getTunnelStatus,
  setTunnelMode,
  startTunnel,
  stopTunnel,
  subscribeTunnelEvents,
} from "../../utils/api/tunnel";
import {
  TRAY_CLOSE_HINT,
  TRAY_QUIT_LABEL,
  buildTrayQuotaItems,
  resolveTrayConnectionMeta,
  resolveTrayStatusMeta,
} from "./trayPopoverModel";
import { TrayConnectionCard } from "./TrayConnectionCard";
import { TrayQuotaWidget } from "./TrayQuotaWidget";
import { TraySandboxRow } from "./TraySandboxRow";
import { useTrayPopoverController } from "./useTrayPopoverController";
import type { TunnelOsPlatform } from "../tunnel/TunnelModeSelector";
import { detectTunnelPlatform } from "../tunnel/tunnelHelpers";
import "./popups.css";
import "./trayPopover.css";

export interface TrayPopoverWindowProps {
  /** Начальное состояние (для предпросмотра и тестов). */
  initialState?: TrayPopoverState;
  /** Живой статус туннеля (для предпросмотра и тестов). */
  tunnelStatus?: TunnelStatusDto | null;
  /** Снимок квот ИИ (для предпросмотра и тестов). */
  quotaSnapshot?: QuotaCockpitSnapshot | null;
  /** Статус «Стража Заставы» (при отсутствии читается из `getV33State`). */
  isGuardian?: boolean;
  /** Статус «Рации в Telegram» (для предпросмотра и тестов). */
  telegramConnected?: boolean;
  /** Счётчики проверок (переопределяют данные из getTrayPopoverState / auditConnection). */
  checksPassed?: number;
  checksTotal?: number;
  /** Платформа ОС (для предпросмотра и тестов macOS-гейта). */
  osPlatform?: TunnelOsPlatform;
  /** Колбэки (при отсутствии вызываются нативные API из utils/api). */
  onToggleProtection?: (next: boolean) => Promise<void> | void;
  onSyncTz?: () => Promise<void> | void;
  onToggleSilence?: (next: boolean) => Promise<void> | void;
  onRunChecks?: () => Promise<void> | void;
  onOpenMain?: () => Promise<void> | void;
  onOpenConnect?: () => Promise<void> | void;
  onOpenQuotaCockpit?: () => Promise<void> | void;
  onOpenTelegramGuard?: () => Promise<void> | void;
  onOpenCleanRoom?: () => Promise<void> | void;
  onLaunchSandbox?: (profileId: string) => Promise<void> | void;
  onToggleTunnel?: (start: boolean) => Promise<void> | void;
  onSetTunnelMode?: (mode: CoreTunnelMode) => Promise<void> | void;
  onToggleStopAi?: (stop: boolean) => Promise<void> | void;
  onQuitApp?: () => Promise<void> | void;
}

/** Поповер трея DS v4 (`?window=tray-popover` и `Popups kind="tray"`). */
export function TrayPopoverWindow(props: TrayPopoverWindowProps) {
  const c = useTrayPopoverController({
    ...props,
    isGuardianProp: props.isGuardian,
    telegramConnectedProp: props.telegramConnected,
  });

  const [liveTunnel, setLiveTunnel] = useState<TunnelStatusDto | null>(props.tunnelStatus ?? null);
  const [tunnelBusy, setTunnelBusy] = useState(false);
  const [liveQuota, setLiveQuota] = useState<QuotaCockpitSnapshot | null>(props.quotaSnapshot ?? null);

  useEffect(() => {
    if (props.tunnelStatus !== undefined) {
      setLiveTunnel(props.tunnelStatus);
    }
  }, [props.tunnelStatus]);

  useEffect(() => {
    if (props.quotaSnapshot !== undefined) {
      setLiveQuota(props.quotaSnapshot);
    }
  }, [props.quotaSnapshot]);

  useEffect(() => {
    if (props.initialState && props.tunnelStatus === undefined) return;
    let active = true;
    let unlisten: (() => void) | null = null;

    if (props.tunnelStatus === undefined) {
      getTunnelStatus()
        .then((next) => {
          if (active) setLiveTunnel(next);
        })
        .catch(() => {});
    }

    subscribeTunnelEvents({
      onStatusChanged: (next) => {
        if (active) setLiveTunnel(next);
      },
      onProfileImported: () => {
        getTunnelStatus()
          .then((next) => {
            if (active) setLiveTunnel(next);
          })
          .catch(() => {});
      },
    })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, [props.initialState, props.tunnelStatus]);

  useEffect(() => {
    if (props.quotaSnapshot !== undefined || props.initialState) return;
    let active = true;
    getQuotaCockpitSnapshot(false)
      .then((snap) => {
        if (active) setLiveQuota(snap);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [props.quotaSnapshot, props.initialState, c.openSeq]);

  const tunnelStatus = props.tunnelStatus !== undefined ? props.tunnelStatus : liveTunnel;
  const osPlatform = props.osPlatform ?? detectTunnelPlatform();
  const quotaSnapshot = props.quotaSnapshot !== undefined ? props.quotaSnapshot : liveQuota;
  const hasChannelPill = tunnelStatus?.state === "running";
  const statusMeta = resolveTrayStatusMeta(c.statusKind, c.state, tunnelStatus);
  const connMeta = resolveTrayConnectionMeta(tunnelStatus, c.state);
  const quotaItems = buildTrayQuotaItems(quotaSnapshot, c.state.quota_summary);

  const handleToggleTunnel = async () => {
    if (tunnelBusy || !tunnelStatus) return;
    const shouldStart = !connMeta.isRunning && !connMeta.isStarting;
    setTunnelBusy(true);
    try {
      if (props.onToggleTunnel) {
        await props.onToggleTunnel(shouldStart);
      } else {
        const next = shouldStart ? await startTunnel() : await stopTunnel();
        setLiveTunnel(next);
      }
    } catch {
      await getTunnelStatus()
        .then((next) => setLiveTunnel(next))
        .catch(() => {});
    } finally {
      setTunnelBusy(false);
    }
  };

  const handleSetTunnelMode = async (mode: CoreTunnelMode) => {
    if (tunnelBusy || !tunnelStatus || tunnelStatus.tunnel_mode === mode) return;
    if (osPlatform === "macos" && mode === "full_vpn_except_ru" && !tunnelStatus.tun_available) return;
    setTunnelBusy(true);
    try {
      if (props.onSetTunnelMode) {
        await props.onSetTunnelMode(mode);
      } else {
        const next = await setTunnelMode(mode);
        setLiveTunnel(next);
      }
    } catch {
      await getTunnelStatus()
        .then((next) => setLiveTunnel(next))
        .catch(() => {});
    } finally {
      setTunnelBusy(false);
    }
  };

  const handleOpenConnect = async () => {
    if (props.onOpenConnect) {
      await props.onOpenConnect();
      return;
    }
    await showMainWindow("connect");
    await hideTrayPopover();
  };

  const headDotClass =
    c.statusKind === "ok"
      ? "za-dot za-dot--ok za-dot--live"
      : c.statusKind === "alert"
        ? "za-dot za-dot--danger"
        : "za-dot za-dot--warn";

  return (
    <section
      ref={c.sectionRef}
      className={cx(
        "zp-win zp-win--tray zp-tray",
        hasChannelPill && "zp-win--tray-channel",
        !c.isVisible && "zp-paused za-paused",
      )}
      data-paused={c.isVisible ? "false" : "true"}
      aria-label="Застава в трее"
    >
      <div className="zp-tray__head">
        <WatchdogMascot
          state={statusMeta.mascot}
          size={32}
          variant="v4"
          guardian={c.resolvedGuardian}
          paused={!c.isVisible}
          decorative
        />
        <div className="zp-tray__st">
          <div className="zp-tray__title-row">
            <span className={headDotClass} aria-hidden="true" data-testid="tray-head-dot" />
            <b style={{ color: statusMeta.titleColor }}>{statusMeta.title}</b>
          </div>
          <span>{statusMeta.sub}</span>
        </div>
        <div className="zp-tray__switch-wrap" title="Включить или выключить общую защиту">
          <span className="zp-tray__switch-lbl" aria-hidden="true">Защита</span>
          <Switch checked={c.isOn} disabled={c.busy} aria-label="Защита" onChange={c.handleToggleProtection} />
        </div>
      </div>

      <TrayConnectionCard
        meta={connMeta}
        tunnelStatus={tunnelStatus}
        thirdPartyVpnConflict={c.state.third_party_vpn_conflict?.vpn_name ?? null}
        osPlatform={osPlatform}
        busy={tunnelBusy}
        onToggleTunnel={() => void handleToggleTunnel()}
        onSetTunnelMode={(mode) => void handleSetTunnelMode(mode)}
        onOpenConnect={() => void handleOpenConnect()}
      />

      {c.state.tz_synced && (
        <div className="zp-time" data-testid="tray-real-time">
          <div>
            <p className="zp-row__s">Ваше время</p>
            <p className="zp-time__big">
              {c.realClock.hh}
              <em>:</em>
              {c.realClock.mm}
            </p>
          </div>
          <div className="zp-time__meta">
            <b>{c.homeLabel}</b>
            Часы компьютера показывают {c.sysClock.hh}:{c.sysClock.mm} — это {c.targetLabel}, так нужно для защиты
          </div>
        </div>
      )}

      <div className="zp-rows">
        {!c.state.tz_synced && c.tzMatched && (
          <div className="zp-row" data-testid="tray-tz-matched">
            <span style={{ color: "var(--brand-text)", display: "inline-flex" }}>
              <Icon name="check" size={16} />
            </span>
            <div className="zp-row__b">
              <p className="zp-row__t">Часовой пояс</p>
              <p className="zp-row__s" style={{ color: "var(--brand-text)" }}>
                {c.matchedCityLabel} · совпадает с выходом
              </p>
            </div>
          </div>
        )}

        {!c.state.tz_synced && c.tzPending && (
          <div className="zp-row" data-testid="tray-tz-pending">
            <Icon name="info" size={16} />
            <div className="zp-row__b">
              <p className="zp-row__t">Часовой пояс</p>
              <p className="zp-row__s">Определяем пояс выхода…</p>
            </div>
          </div>
        )}

        {!c.state.tz_synced && !c.tzMatched && !c.tzPending && (
          <div className="zp-row" data-testid="tray-tz-unsynced">
            <Icon name="info" size={16} />
            <div className="zp-row__b">
              <p className="zp-row__t">Часовой пояс</p>
              <p className="zp-row__s">{c.tzMismatchText}</p>
            </div>
            <Button size="sm" disabled={c.busy} onClick={() => void c.handleSyncTz()}>
              Синхронизировать
            </Button>
          </div>
        )}

        <div className="zp-row">
          <Icon name="shield" size={16} />
          <div className="zp-row__b">
            <p className="zp-row__t">Тишина Claude</p>
            <p className="zp-row__s">{c.silenceOn ? "Отчёты отключены" : "Отчёты отправляются"}</p>
          </div>
          <Switch checked={c.silenceOn} disabled={c.busy} aria-label="Тишина Claude" onChange={c.handleToggleSilence} />
        </div>

        <TraySandboxRow
          profileId={c.state.clean_room_profile_id}
          profileLabel={c.state.clean_room_profile_label}
          routeLabel={c.state.clean_room_route_label}
          profileStatus={c.state.clean_room_profile_status}
          sandboxRunning={Boolean(c.state.clean_room_sandbox_running)}
          manualKillswitch={c.state.manual_killswitch}
          launching={c.sandboxLaunching}
          errorText={c.sandboxError}
          onLaunch={(id) => void c.handleLaunchSandbox(id)}
          onOpenCleanRoom={() => void c.handleOpenCleanRoom()}
        />

        <div className="zp-row">
          <Icon name="pulse" size={16} />
          <div className="zp-row__b">
            <p className="zp-row__t">Проверки</p>
            <p className="zp-row__s">{c.checking ? "Проверяем…" : c.checksSummary}</p>
          </div>
          {c.checking ? (
            <span className="zp-mini-spin" aria-hidden="true" />
          ) : (
            <Button size="sm" variant="quiet" onClick={() => void c.handleRunChecks()}>
              Ещё раз
            </Button>
          )}
        </div>

        <div className="zp-row">
          <Icon name="zap" size={16} />
          <div className="zp-row__b">
            <p className="zp-row__t">Лента шлюза</p>
            <p className="zp-row__s">{c.feedText}</p>
          </div>
        </div>

        <button
          type="button"
          className="zp-row zp-row--action"
          data-testid="tray-telegram-radio"
          onClick={() => void c.handleOpenTelegramGuard()}
        >
          <Icon name="radio" size={16} />
          <div className="zp-row__b">
            <p className="zp-row__t">{c.telegramMeta.title}</p>
            <p className={cx("zp-row__s", c.telegramMeta.connected && "zp-row__s--ok")}>
              {c.telegramMeta.statusText}
            </p>
          </div>
          <Icon name="chev" size={14} />
        </button>

        <TrayQuotaWidget
          items={quotaItems}
          onOpenQuotaCockpit={() => void c.handleOpenQuotaCockpit()}
        />
      </div>

      <div className="zp-tray__foot">
        <Button size="sm" onClick={() => void c.handleOpenMain()}>
          Открыть Заставу
        </Button>
        <Button
          size="sm"
          icon="power"
          variant={statusMeta.stopVariant}
          disabled={c.busy}
          title={c.statusKind === "ok" ? "Стоп-кран: мгновенно остановить трафик к ИИ" : undefined}
          className={cx(c.statusKind === "ok" && "zs-btn--danger")}
          onClick={() => void c.handleStopOrResume()}
        >
          {statusMeta.stopLabel}
        </Button>
      </div>

      <div className="zp-tray__quitbar">
        <span className="zp-tray__hint">{TRAY_CLOSE_HINT}</span>
        <button
          type="button"
          className="zp-tray__quit"
          data-testid="tray-quit-btn"
          onClick={() => void c.handleQuitApp()}
        >
          {TRAY_QUIT_LABEL}
        </button>
      </div>
    </section>
  );
}

/** Страница отдельного окна `?window=tray-popover`. */
export function TrayPopoverPage(props: TrayPopoverWindowProps) {
  return (
    <div className="zs-root zp-tray-win">
      <TrayPopoverWindow {...props} />
    </div>
  );
}
