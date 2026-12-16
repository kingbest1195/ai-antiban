import { Button, Icon, Switch, cx } from "../../ui";
import { WatchdogMascot } from "../mascot";
import type { TrayPopoverState } from "../../utils/api/trayPopover";
import { TRAY_CLOSE_HINT, TRAY_QUIT_LABEL } from "./trayPopoverModel";
import { TraySandboxRow } from "./TraySandboxRow";
import { useTrayPopoverController } from "./useTrayPopoverController";
import "./popups.css";

export interface TrayPopoverWindowProps {
  /** Начальное состояние (для предпросмотра и тестов). */
  initialState?: TrayPopoverState;
  /** Статус «Стража Заставы» (при отсутствии читается из `getV33State`). */
  isGuardian?: boolean;
  /** Статус «Рации в Telegram» (для предпросмотра и тестов). */
  telegramConnected?: boolean;
  /** Счётчики проверок (переопределяют данные из getTrayPopoverState / auditConnection). */
  checksPassed?: number;
  checksTotal?: number;
  /** Колбэки (при отсутствии вызываются нативные API из utils/api). */
  onToggleProtection?: (next: boolean) => Promise<void> | void;
  onSyncTz?: () => Promise<void> | void;
  onToggleSilence?: (next: boolean) => Promise<void> | void;
  onRunChecks?: () => Promise<void> | void;
  onOpenMain?: () => Promise<void> | void;
  onOpenQuotaCockpit?: () => Promise<void> | void;
  onOpenTelegramGuard?: () => Promise<void> | void;
  onOpenCleanRoom?: () => Promise<void> | void;
  onLaunchSandbox?: (profileId: string) => Promise<void> | void;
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

  return (
    <section
      ref={c.sectionRef}
      key={c.openSeq}
      className="zp-win zp-win--tray zp-tray"
      aria-label="Застава в трее"
    >
      <div className="zp-tray__head">
        <WatchdogMascot state={c.statusMeta.mascot} size={32} variant="v4" guardian={c.resolvedGuardian} decorative />
        <div className="zp-tray__st">
          <b style={{ color: c.statusMeta.titleColor }}>{c.statusMeta.title}</b>
          <span>{c.statusMeta.sub}</span>
        </div>
        <Switch checked={c.isOn} disabled={c.busy} aria-label="Защита" onChange={c.handleToggleProtection} />
      </div>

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

        {c.quotaSummaryText && (
          <button
            type="button"
            className="zp-row zp-row--action"
            data-testid="tray-quota-summary"
            onClick={() => void c.handleOpenQuotaCockpit()}
          >
            <Icon name="pulse" size={16} />
            <div className="zp-row__b">
              <p className="zp-row__t">Квоты ИИ</p>
              <p className="zp-row__s">{c.quotaSummaryText}</p>
            </div>
            <Icon name="chev" size={14} />
          </button>
        )}
      </div>

      <div className="zp-tray__foot">
        <Button size="sm" onClick={() => void c.handleOpenMain()}>
          Открыть Заставу
        </Button>
        <Button
          size="sm"
          variant={c.statusMeta.stopVariant}
          disabled={c.busy}
          className={cx(c.statusKind === "ok" && "zs-btn--danger")}
          onClick={() => void c.handleStopOrResume()}
        >
          {c.statusMeta.stopLabel}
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
