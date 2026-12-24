import type { RefObject } from "react";
import type { ShowToast } from "../../shared/hooks";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { tunnel as copy } from "../../shared/copy/ru";
import type { ExplainTargetProps } from "../mascot";
import type {
  ImportedTunnelProfileDto,
  TunnelNodeDto,
  TunnelStatusDto,
} from "../../types/tunnel";
import { Badge, Banner, Button, Card, Collapse, Icon } from "../../ui";
import type { TunnelSmartTarget } from "../connect/keyInputDetection";
import { TunnelChannelPill } from "./TunnelChannelPill";
import { TunnelModeSelector, type TunnelOsPlatform } from "./TunnelModeSelector";
import { TunnelQuarantineSurface } from "./TunnelQuarantineSurface";
import { TunnelRouteControls } from "./TunnelRouteControls";
import { TunnelServersList } from "./TunnelServersList";
import { TunnelTransportBox } from "./TunnelTransportBox";
import {
  collectSupportDetails,
  detectTunnelPlatform,
  formatServerCountRu,
  isQuarantineOrIntegrityIssue,
  isSingleSurfaceError,
} from "./tunnelHelpers";
import { useCoreTunnelCard } from "./useCoreTunnelCard";
import "./coreTunnel.css";

export interface CoreTunnelCardProps {
  initialStatus?: TunnelStatusDto;
  initialImported?: ImportedTunnelProfileDto | null;
  onStatusChange?: (status: TunnelStatusDto) => void;
  onStateSync?: () => Promise<unknown> | void;
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
  onSubmitRouteOrPro?: (
    raw: string,
    target: string,
  ) => Promise<{ ok: boolean; error?: string }>;
  onSwitchToUserVpn?: () => void | Promise<void>;
  isUsingExternalVpn?: boolean;
  osPlatform?: TunnelOsPlatform;
  smartInputRef?: RefObject<HTMLInputElement | null>;
}

/** Единое умное окно подключения ИИ-туннеля (DS v4, Zero AI-Slop). */
export function CoreTunnelCard(props: CoreTunnelCardProps) {
  const { getExplainProps, onSubmitRouteOrPro, onSwitchToUserVpn, isUsingExternalVpn } = props;
  const osPlatform = props.osPlatform ?? detectTunnelPlatform();
  const c = useCoreTunnelCard(props);
  const { status, imported } = c;

  const supportRows = collectSupportDetails(status, imported);
  const supportDisclosure = (
    <div>
      <button
        type="button"
        className="za-disclosure"
        aria-expanded={c.supportOpen}
        aria-controls={c.supportPanelId}
        onClick={() => c.setSupportOpen((prev) => !prev)}
      >
        <Icon name="chev" size={14} />
        <span>{copy.support.toggle}</span>
      </button>
      <Collapse open={c.supportOpen} id={c.supportPanelId}>
        {c.supportOpen && (
          <div className="zt-support">
            <dl className="zt-support__kv">
              {supportRows.map((row) => (
                <div key={row.label} style={{ display: "contents" }}>
                  <dt>{row.label}</dt>
                  <dd>{row.value}</dd>
                </div>
              ))}
            </dl>
          </div>
        )}
      </Collapse>
    </div>
  );

  if (isSingleSurfaceError(status)) {
    return (
      <TunnelQuarantineSurface
        isQuarantine={isQuarantineOrIntegrityIssue(status)}
        failClosedActive={status.fail_closed_active}
        lastError={status.last_error}
        busy={c.busyTransport}
        onFallbackCompat={() => void c.handleTransportChange("pac_compat")}
        supportDisclosure={supportDisclosure}
      />
    );
  }

  const activeProfileName = (status.profile_name?.trim() || imported?.name?.trim()) || null;
  const displayProfileName = activeProfileName ?? (c.hasProfile ? "Подключённый профиль" : null);
  const availableNodes =
    status.available_nodes && status.available_nodes.length > 0
      ? status.available_nodes
      : (status.nodes?.map((n) => n.name) ?? []);
  const richNodes: TunnelNodeDto[] =
    status.nodes && status.nodes.length > 0
      ? status.nodes
      : availableNodes.map((name) => ({
          name,
          protocol: "",
          country_code: null,
          delay_ms: null,
          alive: null,
          is_backup: false,
        }));
  const activeNodeCount =
    status.node_count > 0 ? status.node_count : (imported?.node_count ?? richNodes.length);
  const isRunning = status.state === "running";
  const isStarting = status.state === "starting";
  const visibleError = c.actionError ?? status.last_error;
  const showImportBox =
    !c.hasProfile ||
    c.inputExpanded ||
    c.rawInput.length > 0 ||
    Boolean(c.importError) ||
    Boolean(c.softPrompt) ||
    c.showHappHint;

  const toggleExplainAttrs = getExplainProps ? getExplainProps("tunnelToggle") : { "data-explain": "tunnelToggle" as const };
  const importExplainAttrs = getExplainProps ? getExplainProps("tunnelImport") : { "data-explain": "tunnelImport" as const };
  const toggleLabel = isStarting
    ? copy.controls.starting
    : c.busyLifecycle
      ? isRunning ? copy.controls.stopping : copy.controls.starting
      : isRunning ? copy.controls.stop : copy.controls.start;

  return (
    <Card>
      <div className="zt-card" data-testid="core-tunnel-card">
        <div className="zt-head">
          <div className="zt-head__title-wrap">
            <span className="zs-row__icon zs-row__icon--ok"><Icon name="shield" /></span>
            <div className="zt-head__text">
              <p className="zs-card__title">{activeProfileName || copy.title}</p>
              <p className="zs-row__sub">{copy.subtitle}</p>
            </div>
          </div>
          <div className="zt-head__badges">
            <TunnelChannelPill
              status={status}
              showWhenProfileLoaded
              hasProfile={c.hasProfile}
              testId="core-tunnel-channel-badge"
            />
            {isUsingExternalVpn && !isRunning && !c.hasProfile && (
              <Badge tone="info" icon="shield" data-testid="core-tunnel-external-vpn-badge">
                {copy.externalVpnBadge}
              </Badge>
            )}
            {c.hasProfile && (
              <Button
                size="sm"
                variant={isRunning || isStarting ? "danger" : "secondary"}
                className={!(isRunning || isStarting) ? "zt-start-btn" : undefined}
                icon="power"
                disabled={c.busyLifecycle || isStarting}
                onClick={() => void c.handleToggleLifecycle()}
                data-testid="core-tunnel-toggle-btn"
                {...toggleExplainAttrs}
              >
                {toggleLabel}
              </Button>
            )}
          </div>
        </div>

        {visibleError && (
          <p className="zt-error" role="alert" data-testid="core-tunnel-last-error">
            {visibleError}
          </p>
        )}

        {c.hasProfile && (
          <div className="zt-profile-pill" data-testid="core-tunnel-profile-summary">
            <div className="zt-profile-pill__meta">
              <Icon name="check" size={14} />
              <span>{copy.import.activeProfilePrefix} <b>{displayProfileName}</b></span>
              {activeNodeCount > 0 && <Badge tone="ok">{formatServerCountRu(activeNodeCount)}</Badge>}
              {imported?.has_outline_prefix && (
                <Badge tone="info" icon="shield">{copy.import.outlinePrefixNote}</Badge>
              )}
            </div>
            <Button size="sm" variant="quiet" onClick={c.handleToggleReplaceKey} data-testid="core-tunnel-replace-btn">
              {showImportBox ? copy.import.cancelReplace : copy.import.replaceKey}
            </Button>
          </div>
        )}

        {showImportBox && (
          <div className="zt-import-box" data-testid="core-tunnel-import-box">
            <label className="zt-section-label" htmlFor={c.inputId}>{copy.import.label}</label>
            <div className="zt-import zt-import__row">
              <input
                ref={c.resolvedInputRef}
                id={c.inputId}
                className="zt-import__input"
                type="text"
                value={c.rawInput}
                placeholder={copy.import.placeholder}
                aria-label={copy.import.fieldLabel}
                aria-invalid={Boolean(c.importError) || undefined}
                onChange={(e) => c.setRawInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.nativeEvent.isComposing && e.keyCode !== 229) {
                    e.preventDefault();
                    void c.handleImport();
                  }
                }}
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
              />
              <div className="zt-import__actions">
                <Button
                  variant="secondary"
                  className="zt-import__paste"
                  disabled={c.importing}
                  onClick={() => void c.handlePasteFromClipboard()}
                  data-testid="core-tunnel-paste-btn"
                >
                  {copy.import.paste}
                </Button>
                <Button
                  variant={c.hasProfile ? "secondary" : "primary"}
                  className="zt-import__btn"
                  disabled={c.importing}
                  onClick={() => void c.handleImport()}
                  data-testid="core-tunnel-import-btn"
                  {...importExplainAttrs}
                >
                  {c.hasProfile
                    ? (c.importing ? copy.import.submitting : copy.import.submit)
                    : (c.importing ? copy.import.connectingKey : copy.import.connectKey)}
                </Button>
              </div>
            </div>

            {c.detected.badgeLabel && !c.showHappHint && (
              <div className="zt-micro-hint" role="status" data-testid="core-tunnel-micro-hint">
                <Badge tone="info">{c.detected.badgeLabel}</Badge>
                {c.detected.hintText && <span className="zt-micro-hint__text">{c.detected.hintText}</span>}
              </div>
            )}

            {Boolean(onSubmitRouteOrPro) && c.detected.supportsTarget && (
              <div className="zt-targets-wrap" data-testid="core-tunnel-target-selector">
                <span className="zt-targets__label">{copy.import.targetLabel}</span>
                <div className="zt-targets" role="radiogroup" aria-label={copy.import.targetLabel}>
                  {copy.import.targets.map((opt) => (
                    <button
                      key={opt.value}
                      type="button"
                      role="radio"
                      aria-checked={c.target === opt.value}
                      className="zt-target"
                      onClick={() => c.setTarget(opt.value as TunnelSmartTarget)}
                    >
                      {opt.label}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {c.showHappHint && (
              <div data-testid="core-tunnel-happ-hint">
                <Banner
                  tone="info"
                  title={copy.import.happEncryptedTitle}
                  action={
                    onSwitchToUserVpn ? (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={c.switchingToUserVpn}
                        onClick={() => void c.handleSwitchToUserVpn()}
                        data-testid="core-tunnel-happ-switch-btn"
                      >
                        {c.switchingToUserVpn ? copy.import.happSwitchingBtn : copy.import.happSwitchBtn}
                      </Button>
                    ) : undefined
                  }
                >
                  {copy.import.happEncryptedBody}
                </Banner>
              </div>
            )}

            {c.softPrompt && !c.importError && (
              <p className="zt-soft-prompt" role="status" data-testid="core-tunnel-soft-prompt">
                {c.softPrompt}
              </p>
            )}
            {c.clipboardHint && !c.importError && (
              <p className="zt-soft-prompt" role="status" data-testid="core-tunnel-clipboard-hint">
                {c.clipboardHint}
              </p>
            )}
            {c.importError && !c.showHappHint && (
              <p className="zt-error" role="alert" data-testid="core-tunnel-import-error">
                {c.importError}
              </p>
            )}
          </div>
        )}

        <TunnelServersList
          hasProfile={c.hasProfile}
          profileName={displayProfileName}
          nodes={richNodes}
          activeNode={status.active_node}
          failoverPolicy={status.failover_policy}
          isRunning={isRunning}
          sourceUrlPresent={status.source_url_present}
          busyNode={c.busyNode}
          busyPing={c.busyPing}
          busyRefresh={c.busyRefresh}
          onSelectNode={(node) => void c.handleSelectNode(node)}
          onPingNodes={() => void c.handlePingNodes()}
          onRefreshSubscription={() => void c.handleRefreshSubscription()}
          getExplainProps={getExplainProps}
        />

        <TunnelModeSelector
          value={status.tunnel_mode}
          disabled={c.busyMode}
          tunAvailable={status.tun_available}
          osPlatform={osPlatform}
          signingGateReason={status.signing_gate_reason}
          onSelect={(modeKey) => void c.handleModeSelect(modeKey)}
          getExplainProps={getExplainProps}
        />

        <TunnelRouteControls
          hasProfile={c.hasProfile}
          profileName={displayProfileName}
          failoverPolicy={status.failover_policy}
          availableNodes={availableNodes}
          activeNode={status.active_node}
          isRunning={isRunning}
          busyFailover={c.busyFailover}
          busyNode={c.busyNode}
          onChangeFailover={(policy) => void c.handleFailoverChange(policy)}
          onSelectNode={(node) => void c.handleSelectNode(node)}
          getExplainProps={getExplainProps}
        />

        <TunnelTransportBox
          transportMode={status.transport_mode}
          tunAvailable={status.tun_available}
          tunElevated={status.tun_elevated}
          signingGateReason={status.signing_gate_reason}
          osPlatform={osPlatform}
          resetting={c.resetting}
          onChangeTransport={(nextTransport) => void c.handleTransportChange(nextTransport)}
          onResetConnections={() => void c.handleResetConnections()}
          supportDisclosure={supportDisclosure}
          getExplainProps={getExplainProps}
        />
      </div>
    </Card>
  );
}
