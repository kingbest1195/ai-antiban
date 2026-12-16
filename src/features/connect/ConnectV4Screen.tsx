import type { AppStateData, ProviderId, RoutesSnapshot } from "../../types";
import { Banner, Button, HintCard } from "../../ui";
import { connect as copy } from "../../shared/copy/ru";
import type { ShowToast } from "../../shared/hooks";
import { useExplainProps } from "../shell-v4/ShellV4Layout";
import { QuarantineBanner, QuarantineOverrideModal } from "../subscription/QuarantineOverrideModal";
import { ConnectV4KeyCard } from "./ConnectV4KeyCard";
import { ConnectV4Showcase } from "./ConnectV4Showcase";
import { ProviderRoutesSection } from "./ProviderRoutesSection";
import { RouteDisableModals } from "./RouteDisableModals";
import { RouteListSection } from "./RouteListSection";
import { useConnectScreen } from "./useConnectScreen";

export interface ConnectV4ScreenProps {
  state: AppStateData | null;
  routesSnapshot?: RoutesSnapshot | null;
  currentIp: string;
  currentCountry: string;
  hideIpMode?: boolean;
  onRefreshState: () => Promise<unknown>;
  onRefreshRoutes?: () => Promise<unknown>;
  onAuditRefresh?: (providerId?: ProviderId) => Promise<void> | void;
  onOpenGuide: (guideId: string) => void;
  onToast: ShowToast;
  onDismissHint?: (hintId: string) => Promise<unknown> | void;
  focusKeySeq?: number;
}

/** Экран DS v4 «Подключение»: витрина «Ваш VPN / ключ / прокси», список маршрутов и привязки сервисов. */
export function ConnectV4Screen({
  state,
  routesSnapshot: propSnapshot,
  currentIp,
  currentCountry,
  hideIpMode = false,
  onRefreshState,
  onRefreshRoutes,
  onAuditRefresh,
  onOpenGuide,
  onToast,
  onDismissHint,
  focusKeySeq,
}: ConnectV4ScreenProps) {
  const c = useConnectScreen({
    state,
    propSnapshot,
    hideIpMode,
    onRefreshState,
    onRefreshRoutes,
    onAuditRefresh,
    onToast,
  });

  const dropExplain = useExplainProps("drop");

  const hasRoutes = c.routes.length > 0;
  const isLegacyConfigured = Boolean(c.upstream);
  const hasDangling = Boolean(c.snapshot?.dangling && c.snapshot.dangling.length > 0);
  const hasProfileError = Boolean(c.snapshot?.profile_route_error);

  const handleInputKeyChange = (val: string) => {
    c.setInputKey(val);
    if (c.error) c.setError(null);
  };

  return (
    <div className="za-page">
      <QuarantineBanner status={c.quarantine.quarantineStatus} />

      <HintCard
        hintId="connect_intro"
        body="Подключите ключ Заставы или свой сервер (VPS) — отдельные маршруты для каждого ИИ."
        dismissedHints={c.localDismissed}
        onDismiss={(id) => {
          c.setLocalDismissed((p) => (p.includes(id) ? p : [...p, id]));
          void onDismissHint?.(id);
        }}
      />

      {hasDangling && (
        <Banner
          tone="danger"
          title={copy.routes.danglingTitle}
          action={
            <Button
              variant="secondary"
              size="sm"
              onClick={c.handleResetAllDangling}
              {...dropExplain}
            >
              {copy.routes.resetToDirect}
            </Button>
          }
        >
          {copy.routes.danglingText}
        </Banner>
      )}

      {hasProfileError && (
        <Banner
          tone="danger"
          title={copy.routes.profileErrorTitle}
          action={
            <Button
              variant="secondary"
              size="sm"
              onClick={c.handleResetActiveProfileRoute}
              {...dropExplain}
            >
              {copy.routes.resetToDirect}
            </Button>
          }
        >
          {c.snapshot?.profile_route_error || copy.routes.profileErrorText}
        </Banner>
      )}

      {(hasRoutes || isLegacyConfigured) && (
        <>
          <div data-tour="connect-key">
            <RouteListSection
              routes={c.routes}
              upstream={c.upstream}
              currentIp={currentIp}
              currentCountry={currentCountry}
              hideIpMode={hideIpMode}
              addScope={c.addScope}
              setAddScope={c.setAddScope}
              inputKey={c.inputKey}
              onInputKeyChange={handleInputKeyChange}
              error={c.error}
              connecting={c.connecting}
              testingId={c.testingId}
              refreshingId={c.refreshingId}
              togglingId={c.togglingId}
              deletingId={c.deletingId}
              onAddKey={c.handleAddKey}
              onToggleRoute={c.handleToggleRoute}
              onTestRoute={c.handleTestRoute}
              onRefreshSubscription={c.handleRefreshSubscription}
              onSetDefaultRoute={c.handleSetDefaultRoute}
              onRemoveRoute={c.handleRemoveRoute}
              onLegacyToggle={c.handleLegacyToggle}
              onLegacyDisconnect={c.handleLegacyDisconnect}
              onSwitchToUserVpn={() => void c.handleSwitchToUserVpn()}
              switchingToUserVpn={c.switchingToUserVpn}
              proActivation={c.proActivation}
              suppressPrimaryCta={false}
              focusKeySeq={focusKeySeq}
            />
          </div>

          {hasRoutes && (
            <ProviderRoutesSection
              snapshot={c.snapshot}
              routes={c.routes}
              currentCountry={currentCountry}
              hideIpMode={hideIpMode}
              onBindProvider={c.handleBindProvider}
            />
          )}
        </>
      )}

      <div data-tour="connect-showcase" className="za-stack">
        <ConnectV4Showcase
          routes={c.routes}
          snapshot={c.snapshot}
          hasRoutes={hasRoutes}
          isLegacyConfigured={isLegacyConfigured}
          onOpenGuide={onOpenGuide}
        />
      </div>

      {!hasRoutes && !isLegacyConfigured && (
        <div data-tour="connect-key">
          <ConnectV4KeyCard
            inputKey={c.inputKey}
            addScope={c.addScope}
            error={c.error}
            connecting={c.connecting}
            onInputKeyChange={handleInputKeyChange}
            onAddScopeChange={c.setAddScope}
            onAddKey={c.handleAddKey}
            onSwitchToUserVpn={() => void c.handleSwitchToUserVpn()}
            switchingToUserVpn={c.switchingToUserVpn}
            proActivation={c.proActivation}
            focusKeySeq={focusKeySeq}
          />
        </div>
      )}

      <RouteDisableModals
        pendingDisable={c.pendingDisable}
        confirmProfileReset={c.confirmProfileReset}
        busy={c.disablingAction}
        onCancelDisable={() => c.setPendingDisable(null)}
        onChooseDirect={() => void c.handleChooseDirect()}
        onChooseStopAndBlock={() => void c.handleChooseStopAndBlock()}
        onCancelProfileReset={() => c.setConfirmProfileReset(null)}
        onConfirmProfileReset={() => void c.handleConfirmProfileReset()}
      />

      <QuarantineOverrideModal
        open={c.quarantine.overrideModalOpen}
        remainingHours={c.quarantine.quarantineStatus?.remainingHours ?? 72}
        busy={c.quarantine.overriding}
        onCancel={c.quarantine.cancelOverride}
        onConfirm={() => void c.quarantine.confirmOverrideAndRun()}
      />
    </div>
  );
}
