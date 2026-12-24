import { useState } from "react";
import { tunnel as copy } from "../../shared/copy/ru";
import type { RouteView, UpstreamProxyConfig } from "../../types";
import type { TunnelProfileSummaryDto, TunnelStatusDto } from "../../types/tunnel";
import { Badge, Banner, Button, Card } from "../../ui";
import { formatServerCountRu } from "../tunnel/tunnelHelpers";
import type { CoreTunnelController } from "../tunnel/useCoreTunnelCard";
import type { TunnelSmartTarget } from "./keyInputDetection";
import {
  LegacyRouteRow,
  LegacyUpstreamRow,
  StandaloneServerRow,
  SubscriptionGroupCard,
} from "./UnifiedServerGroup";

export interface UnifiedServerLibraryProps {
  c: CoreTunnelController;
  routes: RouteView[];
  upstream: UpstreamProxyConfig | null;
  hideIpMode: boolean;
  isUsingExternalVpn: boolean;
  switchingToUserVpn: boolean;
  testingId: string | null;
  refreshingId: string | null;
  togglingId: string | null;
  deletingId: string | null;
  hasTargetSupport?: boolean;
  onSwitchToUserVpn: () => void | Promise<void>;
  onSelectLegacyRoute: (route: RouteView) => void;
  onTestRoute: (routeId: string) => void;
  onRefreshSubscription: (routeId: string) => void;
  onRemoveRoute: (routeId: string) => void;
  onLegacyToggle: () => void;
  onLegacyDisconnect: () => void;
}

function buildEffectiveProfiles(status: TunnelStatusDto): TunnelProfileSummaryDto[] {
  if (status.profiles && status.profiles.length > 0) {
    return status.profiles;
  }
  const rich = status.nodes && status.nodes.length > 0
    ? status.nodes
    : (status.available_nodes ?? []).map((name) => ({
        name,
        protocol: "",
        country_code: null,
        delay_ms: null,
        alive: null,
        is_backup: false,
      }));
  if (rich.length === 0 && !status.profile_id && !status.profile_name) {
    return [];
  }
  const profileId = status.profile_id || "default-profile";
  const isSub = Boolean(status.source_url_present) || rich.length > 1;
  return [
    {
      id: profileId,
      name: status.profile_name?.trim() || "Подключённый профиль",
      kind: isSub ? "subscription" : "standalone",
      has_source_url: Boolean(status.source_url_present),
      updated_at: 0,
      nodes: rich.map((n) => ({
        name: n.name,
        display_name: n.name,
        protocol: n.protocol || "",
        country_code: n.country_code ?? null,
        exit_ip: null,
        latency_ms: n.delay_ms ?? null,
        profile_id: profileId,
      })),
    },
  ];
}

/** Единая библиотека серверов и подписок (v2box / Happ стиль). */
export function UnifiedServerLibrary({
  c,
  routes,
  upstream,
  hideIpMode,
  isUsingExternalVpn,
  switchingToUserVpn,
  testingId,
  refreshingId,
  togglingId,
  deletingId,
  hasTargetSupport = false,
  onSwitchToUserVpn,
  onSelectLegacyRoute,
  onTestRoute,
  onRefreshSubscription,
  onRemoveRoute,
  onLegacyToggle,
  onLegacyDisconnect,
}: UnifiedServerLibraryProps) {
  const profiles = buildEffectiveProfiles(c.status);
  const subscriptions = profiles.filter((p) => p.kind !== "standalone");
  const standaloneNodes = profiles
    .filter((p) => p.kind === "standalone")
    .flatMap((p) => p.nodes);

  const [openSubs, setOpenSubs] = useState<Record<string, boolean>>({});
  const activeProfileId = c.status.profile_id;
  const isSubOpen = (id: string, idx: number) => {
    if (id in openSubs) return openSubs[id];
    return activeProfileId ? id === activeProfileId : idx === 0;
  };
  const toggleSub = (id: string, current: boolean) =>
    setOpenSubs((prev) => ({ ...prev, [id]: !current }));

  const totalServers =
    subscriptions.reduce((acc, p) => acc + p.nodes.length, 0) +
    standaloneNodes.length +
    routes.length +
    (upstream ? 1 : 0);
  const hasStandaloneOrLegacy = standaloneNodes.length > 0 || routes.length > 0 || Boolean(upstream);
  const isTunnelRunning = c.status.state === "running";

  const activeLegacyId =
    !c.hasProfile
      ? routes.find((r) => r.is_default && r.enabled)?.id ??
        routes.find((r) => r.is_default)?.id ??
        routes.find((r) => r.enabled)?.id ??
        routes[0]?.id ??
        null
      : null;

  return (
    <Card>
      <div className="zl-lib" data-testid="unified-server-library">
        <div className="zl-lib__head">
          <h2 className="zs-card__title">Мои серверы и подписки</h2>
          {totalServers > 0 && (
            <Badge tone="neutral">{formatServerCountRu(totalServers)}</Badge>
          )}
        </div>

        <div className="zt-import-box" data-testid="core-tunnel-import-box">
          <div className="zt-import zt-import__row">
            <input
              ref={c.resolvedInputRef}
              id={c.inputId}
              className="zt-import__input"
              type="text"
              value={c.rawInput}
              placeholder="vless://, ссылка подписки, ключ Заставы или прокси"
              aria-label="Ключ, ссылка подписки или прокси"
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
                variant="primary"
                className="zt-import__btn"
                disabled={c.importing}
                onClick={() => void c.handleImport()}
                data-testid="core-tunnel-import-btn"
                data-explain="tunnelImport"
              >
                {c.importing ? copy.import.submitting : copy.import.submit}
              </Button>
            </div>
          </div>

          {c.detected.badgeLabel && !c.showHappHint && (
            <div className="zt-micro-hint" role="status" data-testid="core-tunnel-micro-hint">
              <Badge tone="info">{c.detected.badgeLabel}</Badge>
              {c.detected.hintText && <span className="zt-micro-hint__text">{c.detected.hintText}</span>}
            </div>
          )}

          {hasTargetSupport && c.detected.supportsTarget && (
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
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={switchingToUserVpn || c.switchingToUserVpn}
                    onClick={() => void onSwitchToUserVpn()}
                    data-testid="core-tunnel-happ-switch-btn"
                  >
                    {switchingToUserVpn || c.switchingToUserVpn
                      ? copy.import.happSwitchingBtn
                      : copy.import.happSwitchBtn}
                  </Button>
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

        {subscriptions.length > 0 && (
          <div className="zl-section">
            <h3 className="zl-section__title">Подписки</h3>
            <div className="zl-groups">
              {subscriptions.map((sub, idx) => {
                const open = isSubOpen(sub.id, idx);
                return (
                  <SubscriptionGroupCard
                    key={sub.id}
                    profile={sub}
                    open={open}
                    activeNode={c.status.active_node}
                    isTunnelRunning={isTunnelRunning}
                    busyNode={c.busyNode}
                    busyPing={c.busyPing && c.busyProfileId === sub.id}
                    busyRefresh={c.busyRefresh && c.busyProfileId === sub.id}
                    busyDeleteKey={c.busyDeleteKey}
                    onToggleOpen={() => toggleSub(sub.id, open)}
                    onSelectNode={(pid, node) => void c.handleSelectNodeInProfile(pid, node)}
                    onRefresh={() => void c.handleRefreshProfile(sub.id)}
                    onPing={() => void c.handlePingProfile(sub.id)}
                    onDeleteProfile={() => void c.handleDeleteProfile(sub.id)}
                    onDeleteNode={(node) => void c.handleDeleteNode(sub.id, node)}
                  />
                );
              })}
            </div>
          </div>
        )}

        {hasStandaloneOrLegacy && (
          <div className="zl-section">
            <h3 className="zl-section__title">Отдельные серверы и прокси</h3>
            <div className="zl-group__list" role="listbox" aria-label="Отдельные серверы и прокси">
              {standaloneNodes.map((node) => (
                <StandaloneServerRow
                  key={`${node.profile_id}:${node.name}`}
                  node={node}
                  isSelected={c.status.active_node === node.name || c.status.active_node === node.display_name}
                  isTunnelRunning={isTunnelRunning}
                  busyNode={c.busyNode}
                  busyPing={c.busyPing && c.busyProfileId === node.profile_id}
                  busyDeleteKey={c.busyDeleteKey}
                  onSelect={() => void c.handleSelectNodeInProfile(node.profile_id, node.name)}
                  onPing={() => void c.handlePingProfile(node.profile_id)}
                  onDelete={() => void c.handleDeleteProfile(node.profile_id)}
                />
              ))}

              {routes.map((route) => (
                <LegacyRouteRow
                  key={route.id}
                  route={route}
                  isSelected={!c.hasProfile && activeLegacyId === route.id}
                  hideIpMode={hideIpMode}
                  testing={testingId === route.id}
                  refreshing={refreshingId === route.id}
                  toggling={togglingId === route.id}
                  deleting={deletingId === route.id}
                  onSelect={() => onSelectLegacyRoute(route)}
                  onTest={() => onTestRoute(route.id)}
                  onRefreshSub={route.has_sub_url ? () => onRefreshSubscription(route.id) : undefined}
                  onDelete={() => onRemoveRoute(route.id)}
                />
              ))}

              {routes.length === 0 && upstream && (
                <LegacyUpstreamRow
                  upstream={upstream}
                  isSelected={!c.hasProfile}
                  onSelect={onLegacyToggle}
                  onDelete={onLegacyDisconnect}
                />
              )}
            </div>
          </div>
        )}

        {totalServers === 0 && (
          <p className="zl-empty">
            Серверы ещё не добавлены — сейчас Застава работает поверх вашего VPN.
          </p>
        )}

        <div className="zl-external-foot" data-testid="connect-vpn-fork-strip">
          <span className="zl-external-foot__label">
            Работаю через свой VPN (Happ / Amnezia / v2box)
          </span>
          {isUsingExternalVpn ? (
            <Badge tone="info" icon="shield" data-testid="connect-external-vpn-badge">
              Сейчас: поверх вашего VPN
            </Badge>
          ) : (
            <Button
              size="sm"
              variant="secondary"
              disabled={switchingToUserVpn}
              onClick={() => void onSwitchToUserVpn()}
              data-testid="connect-switch-user-vpn-btn"
            >
              {switchingToUserVpn ? "Переключаем…" : "Переключиться на ваш VPN"}
            </Button>
          )}
        </div>
      </div>
    </Card>
  );
}
