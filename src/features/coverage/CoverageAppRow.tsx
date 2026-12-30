import { useMemo } from "react";
import type { AppCoverageItem, CoverageSnapshot } from "../../types";
import { Badge, Banner, Button, CopyBlock, ExpandRow, Row, Spinner, Steps } from "../../ui";
import { coverage as copy } from "../../shared/copy/ru";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ExplainTargetProps } from "../mascot";
import { buildManualSetup, isAntigravity } from "./manualSetup";
import {
  UDP_QUIC_NATIVE_CLIENT_HINT,
  isProtectionOn,
  isSystemVpnAdvisoryApp,
  isUdpQuicBypassClient,
  protectionControl,
  sinceLastSeen,
  viewOf,
} from "./coverageModel";
import type { ProtectionKind, WaitingMap } from "./coverageModel";
import { COVERAGE_BADGES, COVERAGE_ICONS, coverageRowTone } from "./CoverageBadges";

interface CoverageAppRowProps {
  app: AppCoverageItem;
  snapshot: CoverageSnapshot;
  waiting: WaitingMap;
  now: number;
  open: boolean;
  onToggle: () => void;
  copiedId: string | null;
  onCopy: (id: string, value: string) => void;
  onConfirm: () => void;
  busy: { kind: ProtectionKind; action: "enable" | "disable" } | null;
  onEnable: (kind: ProtectionKind) => void;
  onAskDisable: (kind: ProtectionKind) => void;
  canControl: boolean;
  canRestart: boolean;
  restarting: boolean;
  onAskRestart: () => void;
  onOpenTerminalSection?: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

export function CoverageAppRow({
  app,
  snapshot,
  waiting,
  now,
  open,
  onToggle,
  copiedId,
  onCopy,
  onConfirm,
  busy,
  onEnable,
  onAskDisable,
  canControl,
  canRestart,
  restarting,
  onAskRestart,
  onOpenTerminalSection,
  getExplainProps,
}: CoverageAppRowProps) {
  const explainAttrs = (key: ExplainKey): Partial<ExplainTargetProps> =>
    getExplainProps ? getExplainProps(key) : { "data-explain": key };
  const setup = useMemo(() => buildManualSetup(app, snapshot), [app, snapshot]);
  const view = viewOf(app, waiting, now, snapshot.cli_mode);
  if (view === "not_installed") return null;
  const advisorySystemVpn = view === "off" && isSystemVpnAdvisoryApp(app);
  const ownFullVpnActive = snapshot.own_full_vpn_active === true;
  const tunnelProtectedRunning =
    ownFullVpnActive &&
    Boolean(app.running) &&
    app.ai_requests === 0 &&
    !app.bypass_suspected &&
    view !== "confirmed" &&
    view !== "off" &&
    view !== "direct" &&
    !advisorySystemVpn;
  const badge = COVERAGE_BADGES[view];
  const rowTone = tunnelProtectedRunning ? "ok" : advisorySystemVpn ? "neutral" : coverageRowTone(view);
  const since = sinceLastSeen(app, now);
  const isBrowser = app.category === "browser";
  const configuredFull = isBrowser ? copy.statusSub.configured : copy.statusSub.configuredApp;
  const configuredHint = isBrowser ? copy.statusSub.configuredRestartHint : copy.statusSub.configuredAppRestartHint;
  const baseSub = tunnelProtectedRunning
    ? copy.statusSub.ownFullVpn
    : view === "confirmed" && app.ai_requests > 0
      ? copy.seen(app.ai_requests, since)
      : view === "waiting"
        ? copy.statusSub.waiting
        : view === "waiting_timeout"
          ? copy.statusSub.waitingTimeout
          : view === "configured"
            ? app.detail
              ? app.detail.includes("Подтверждено")
                ? app.detail
                : `${app.detail}. ${configuredHint}`
              : configuredFull
            : view === "direct"
              ? app.detail || copy.statusSub.direct
              : app.detail;
  const desktopPacOverridden =
    !ownFullVpnActive &&
    app.category === "desktop" &&
    snapshot.sysproxy_enabled &&
    snapshot.system_proxy_effective === false;
  const udpQuicBypass = isUdpQuicBypassClient(app, view, ownFullVpnActive);
  const reopenHint = app.needs_reopen_hint?.trim() || null;
  const desktopHint = desktopPacOverridden
    ? copy.statusSub.desktopPacOverridden
    : udpQuicBypass
      ? UDP_QUIC_NATIVE_CLIENT_HINT
      : null;
  const extraHints = [reopenHint, desktopHint].filter(
    (hint): hint is string => Boolean(hint && !baseSub?.includes(hint)),
  );
  const sub =
    extraHints.length > 0
      ? baseSub
        ? `${baseSub} · ${extraHints.join(" · ")}`
        : extraHints.join(" · ")
      : baseSub;
  const titleNode =
    app.running || app.category === "terminal" ? (
      <span className="zs-cov__title-wrap">
        <span>{app.name}</span>
        {app.category === "terminal" && <span className="zs-cov__cat-tag">{copy.categories.terminal}</span>}
        {app.running && (
          <span className="zs-cov__running">
            <span className="zs-cov__running-dot" aria-hidden="true" />
            {copy.running}
          </span>
        )}
      </span>
    ) : (
      app.name
    );
  const trail = tunnelProtectedRunning ? (
    <Badge tone="ok" icon="check">
      {copy.status.tunnel}
    </Badge>
  ) : advisorySystemVpn ? (
    <Badge tone="info" icon="info">
      Системный VPN
    </Badge>
  ) : (
    <Badge tone={badge.tone} icon={badge.icon}>
      {badge.label}
    </Badge>
  );

  if (setup.steps.length === 0) {
    return (
      <Row
        className="zs-cov__row"
        icon={COVERAGE_ICONS[app.category]}
        tone={rowTone}
        title={titleNode}
        sub={sub}
        trail={trail}
      />
    );
  }

  const kind = setup.protection;
  const control = kind ? protectionControl(isProtectionOn(kind, snapshot), busy?.kind === kind) : null;
  const showAntigravityTerminalBtn =
    Boolean(onOpenTerminalSection) &&
    isAntigravity(app) &&
    (view === "off" || Boolean(app.bypass_suspected)) &&
    snapshot.cli_mode !== "global_terminal";

  return (
    <ExpandRow
      className="zs-cov__row"
      icon={COVERAGE_ICONS[app.category]}
      tone={rowTone}
      title={titleNode}
      sub={sub}
      trail={trail}
      open={open}
      onToggle={onToggle}
      detailLabel={copy.howToLabel(app.name)}
    >
      <div className="zs-cov__detail">
        <p className="zs-cov__label">{copy.howTo}</p>
        {setup.warning && (
          <Banner tone={advisorySystemVpn ? "info" : "warn"} title={setup.warning.title}>
            {setup.warning.text}
          </Banner>
        )}
        {(canRestart || showAntigravityTerminalBtn) && (
          <div className="zs-cov__actions">
            {canRestart && (
              <Button
                size="sm"
                variant="secondary"
                icon="refresh"
                disabled={restarting || busy !== null}
                aria-busy={restarting}
                onClick={onAskRestart}
                {...explainAttrs("restart")}
              >
                {restarting ? (
                  <>
                    <Spinner /> {copy.restart.busy}
                  </>
                ) : (
                  copy.restart.button
                )}
              </Button>
            )}
            {showAntigravityTerminalBtn && (
              <Button size="sm" variant="quiet" icon="term" onClick={onOpenTerminalSection}>
                Включить «Весь терминал» ниже
              </Button>
            )}
          </div>
        )}
        {canRestart && <p className="zs-cov__hint">{copy.restart.manualFallback}</p>}
        {kind && !canControl && <p className="zs-cov__hint">{copy.hints.protectionOnOverview}</p>}
        {kind && control && canControl && control.mode === "enable" && (
          <div className="zs-cov__actions">
            <Button
              size="sm"
              variant="secondary"
              icon="power"
              disabled={control.busy || busy !== null}
              aria-busy={control.busy}
              onClick={() => onEnable(kind)}
              {...explainAttrs(kind === "cli" ? "cliProtection" : "protection")}
            >
              {control.busy ? copy.protection.busy[kind] : copy.protection.enable[kind]}
            </Button>
          </div>
        )}
        {kind && control && canControl && control.mode === "on" && (
          <>
            <div className="zs-cov__actions">
              <Badge tone="ok" icon="check">
                {copy.protection.on[kind]}
              </Badge>
              <Button
                size="sm"
                variant="quiet"
                disabled={busy !== null}
                aria-label={copy.protection.disableAria(copy.protection.on[kind])}
                onClick={() => onAskDisable(kind)}
                {...explainAttrs(kind === "cli" ? "cliProtection" : "protection")}
              >
                {control.busy && busy?.action === "disable" ? copy.protection.disableBusy : copy.protection.disable}
              </Button>
            </div>
            <p className="zs-cov__hint">{copy.protection.onButNotHere}</p>
          </>
        )}
        <Steps items={setup.steps.map((s) => ({ title: s.title, text: s.text }))} />
        {setup.addressPending ? (
          <p className="zs-cov__pending" role="status">
            {copy.gatewayPending}
          </p>
        ) : (
          <div className="zs-cov__blocks">
            {setup.blocks.map((b) => {
              const id = `${app.id}:${b.id}`;
              return (
                <div key={id}>
                  <p className="zs-cov__label">{b.label}</p>
                  <CopyBlock
                    lines={b.lines}
                    label={b.label}
                    copied={copiedId === id}
                    copyLabel={b.kind === "address" ? copy.copyAddress : copy.copyCommand}
                    copiedLabel={copy.copied}
                    copyAriaLabel={b.kind === "address" ? copy.copyAddressAria(b.label) : copy.copyCommandAria(b.label)}
                    onCopy={(text) => onCopy(id, text)}
                  />
                </div>
              );
            })}
          </div>
        )}
        {setup.hints.map((h) => (
          <p key={h} className="zs-cov__hint">
            {h}
          </p>
        ))}
        {view === "waiting_timeout" && (
          <p className="zs-cov__hint" role="status">
            {copy.hints.waitingTimeout}
          </p>
        )}
        {!advisorySystemVpn && (
          <div className="zs-cov__actions">
            <Button size="sm" onClick={onConfirm} disabled={view === "waiting"}>
              {copy.iSetUp}
            </Button>
          </div>
        )}
      </div>
    </ExpandRow>
  );
}
