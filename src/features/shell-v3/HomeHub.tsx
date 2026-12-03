import { Button, Card, EmptyState, InfoTip, Mono, Spinner, cx, toneForScore } from "../../ui";
import type { MenuEntry } from "../../ui";
import { overview as copy, shell as shellCopy } from "../../shared/copy/ru";
import { useOsTimezoneSync } from "../../shared/hooks/useTimezoneSync";
import { formatCountryWithCode } from "../../shared/lib/country";
import { formatIp, formatNumber, resolvePinnedIp } from "../../shared/lib/format";
import type { AppStateData } from "../../types";
import type { OverviewScreenProps } from "../overview/OverviewScreen";
import { openExternal } from "../../utils/opener";
import { GITHUB_REPO_URL } from "../supporter/StarNudgeBanner";
import { WatchdogMascot } from "../mascot";
import type { MascotState } from "../mascot";
import { AlertStrip, findExpiringAlertRoute } from "./AlertStrip";
import { HomeHubIpLine } from "./HomeHubIp";
import { PowerPill } from "./PowerPill";
import { SectionList } from "./SectionList";
import { StopNetwork } from "./StopNetwork";
import type { HomeHubProps } from "./types";

/** Вычисляет состояние маскота по текущему состоянию защиты и сети. */
export function resolveMascotState(params: {
  startupPending?: boolean;
  refreshing?: boolean;
  sysproxyActive: boolean;
  killswitchFrozen: boolean;
  overallStatus?: string | null;
  routeUnavailable?: boolean;
  guardGate?: string | null;
}): MascotState {
  if (
    params.killswitchFrozen ||
    params.routeUnavailable ||
    params.guardGate === "blocked" ||
    params.overallStatus === "red"
  ) {
    return "alert";
  }
  if (params.startupPending || params.refreshing || params.guardGate === "pending") return "scanning";
  if (!params.sysproxyActive) return "sleep";
  return "protected";
}

/** Классификация риска Persona для компактной пилюли на Home Hub. */
export function resolvePersonaPill(score: number | null | undefined): {
  label: string;
  tone: "ok" | "warn" | "danger";
} {
  if (score == null) return { label: "Риск: —", tone: "ok" };
  if (score >= 55) return { label: "Риск: Высокий", tone: "danger" };
  if (score >= 25) return { label: "Риск: Средний", tone: "warn" };
  return { label: "Риск: Низкий", tone: "ok" };
}

/** Пункты меню действий с текущим IP на Home Hub (включая строгий режим). */
export function buildHomeHubIpMenu(
  overview: Pick<OverviewScreenProps, "currentIp" | "activeReport" | "onCopyIp" | "onPinIp" | "onUnpinIp" | "onToggleStrict">,
  state: AppStateData | null | undefined,
): { menu: MenuEntry[]; pinned: boolean; strict: boolean } {
  const activeProvider = overview.activeReport?.provider;
  const pinned = resolvePinnedIp(state, activeProvider) != null;
  const strict = Boolean(state?.strict_pinning_enabled);
  const explicitProviderPin = Boolean(activeProvider && state?.pinned_ips?.[activeProvider]);
  const menu: MenuEntry[] = [
    { id: "copy", label: copy.ipMenu.copy, icon: "copy", onSelect: overview.onCopyIp },
    pinned
      ? {
          id: "unpin",
          label: copy.ipMenu.unpin,
          icon: "x",
          onSelect: () => overview.onUnpinIp(explicitProviderPin ? activeProvider : undefined),
        }
      : {
          id: "pin",
          label: copy.ipMenu.pin,
          icon: "lock",
          disabled: overview.currentIp === "--",
          onSelect: () => overview.onPinIp(overview.currentIp, activeProvider),
        },
    {
      id: "strict",
      label: strict ? copy.ipMenu.strictOff : copy.ipMenu.strictOn,
      icon: "lock",
      onSelect: overview.onToggleStrict,
    },
  ];
  return { menu, pinned, strict };
}

/**
 * Home Hub (460×700 zero-scroll):
 * - Компактный горизонтальный Hero: слева WatchdogMascot 64×64, справа Вердикт + IP/страна + Доверие + Persona pill
 * - 1-строчная статистика
 * - PowerPill
 * - Приоритетный AlertStrip
 * - 5 семантических разделов
 * - Нижняя зона действий: StopNetwork + community bar
 */
export function HomeHub({
  overview,
  view,
  togglingSysproxy,
  coworkGuard,
  osTz: osTzProp,
  personaRisk,
  gatewayStats,
  state,
  routeUnavailableBanner,
  onPushRoute,
  onDismissRouteUnavailable,
  onRefreshRoutes,
  onRefreshState,
  onAuditRefresh,
  version,
  guardian = false,
  hasInterceptAlert = false,
  onOpenSupporter,
}: HomeHubProps) {
  const sharedOsTz = useOsTimezoneSync(overview.activeReport?.telemetry?.timezone);
  const osTz = osTzProp ?? sharedOsTz;
  const { loading, failed, model, progress } = view;
  const off = !overview.startupPending && !overview.sysproxyActive && !overview.killswitchFrozen;
  const routeBroken = Boolean(routeUnavailableBanner);
  const mascotState = resolveMascotState({
    startupPending: overview.startupPending,
    refreshing: overview.refreshing,
    sysproxyActive: overview.sysproxyActive,
    killswitchFrozen: overview.killswitchFrozen,
    overallStatus: model.tone === "danger" ? "red" : overview.activeReport?.overall_status,
    routeUnavailable: routeBroken,
    guardGate: overview.guardPauseStatus?.gate,
  });

  const ip = overview.currentIp !== "--" ? formatIp(overview.currentIp, overview.hideIpMode) : null;
  const country =
    overview.currentIp !== "--" ? formatCountryWithCode(overview.activeReport?.telemetry.country_code) : null;
  const personaPill = resolvePersonaPill(personaRisk?.score);
  const { menu: ipMenu, pinned: ipPinned, strict: strictPinning } = buildHomeHubIpMenu(overview, state ?? overview.state);

  const reqs = gatewayStats ? formatNumber(gatewayStats.protected_ai_requests) : "—";
  const leaks = gatewayStats ? formatNumber(gatewayStats.intercepted_leaks) : "—";
  const direct = gatewayStats ? formatNumber(gatewayStats.direct_bypassed_requests) : "—";
  const adminAuthRequired = Boolean(overview.protection?.adminAuthMessage);
  const hasAlertStrip = Boolean(
    adminAuthRequired ||
      routeBroken ||
      (!view.loading && !view.failed && model.banner && model.banner !== "update") ||
      coworkGuard.needsRepair ||
      (state?.ip_change_cooldown_until && state.ip_change_cooldown_until * 1000 > Date.now()) ||
      findExpiringAlertRoute(overview.routesSnapshot),
  );
  const showCommunityBar =
    mascotState !== "alert" &&
    model.tone !== "danger" &&
    !overview.killswitchFrozen &&
    !routeBroken &&
    !hasInterceptAlert;

  return (
    <div className={cx("zs-v3-home", hasAlertStrip && "zs-v3-home--with-alert")}>
      <div data-tour="home-hero">
        <Card className="zs-v3-hero">
          <div className="zs-v3-hero__top">
          <div className="zs-v3-hero__mascot">
            <WatchdogMascot state={mascotState} size={64} guardian={guardian} />
          </div>

          <div className="zs-v3-hero__info">
            {loading && !routeBroken ? (
              <div role="status" aria-busy="true">
                <p className="zs-v3-verdict">
                  {overview.startupPending ? copy.checking.startingTitle : copy.checking.title}
                </p>
                <div className="zs-v3-meta">
                  <Spinner size={13} />
                  <span>{progress.done > 0 ? copy.checking.progress(progress.done, progress.total) : "Несколько секунд"}</span>
                </div>
              </div>
            ) : failed && !routeBroken ? (
              <EmptyState
                icon="alert"
                title={copy.error.title}
                action={
                  <Button size="sm" variant="primary" icon="refresh" onClick={overview.onRetry} disabled={overview.refreshing}>
                    {copy.error.action}
                  </Button>
                }
              >
                {copy.error.text}
              </EmptyState>
            ) : off && !routeBroken ? (
              <>
                <p className="zs-v3-verdict zs-v3-verdict--danger">Нейросети без защиты</p>
                <div className="zs-v3-meta">
                  <span>Запросы идут напрямую без проверки</span>
                </div>
              </>
            ) : (
              <>
                <p className={cx("zs-v3-verdict", `zs-v3-verdict--${model.tone}`)}>{model.verdict}</p>
                {(ip || country) && (
                  <HomeHubIpLine
                    ip={ip}
                    country={country}
                    countryCode={overview.activeReport?.telemetry.country_code}
                    strictBadge={strictPinning && ipPinned}
                    menu={ipMenu}
                    onCopy={overview.onCopyIp}
                  />
                )}
                <div className="zs-v3-trust-row">
                  {routeBroken ? (
                    <>
                      <b className="zs-v3-trust__num zs-v3-trust__num--danger">
                        {routeUnavailableBanner?.vpn_conflict && !routeUnavailableBanner.route_id.startsWith("r-")
                          ? "Конфликт с внешним VPN"
                          : "Проверка адреса недоступна"}
                      </b>
                      <button
                        type="button"
                        className="zs-v3-persona-pill"
                        onClick={() => onPushRoute({ page: "connect" })}
                        title="Открыть настройки маршрутов и подключения"
                      >
                        Маршруты
                      </button>
                    </>
                  ) : (
                    <>
                      <span>Доверие к адресу</span>
                      <b className={`zs-v3-trust__num zs-v3-trust__num--${toneForScore(overview.trustScore)}`}>
                        {Math.round(overview.trustScore)} из 100
                      </b>
                      <InfoTip
                        title="Доверие к адресу"
                        text={`Оценка IP по ${model.checksTotal || 13} проверкам.${model.providerName ? ` Провайдер: ${model.providerName}.` : ""}`}
                      />
                      <button
                        type="button"
                        className={`zs-v3-persona-pill zs-v3-persona-pill--${personaPill.tone}`}
                        onClick={() => onPushRoute({ page: "backup" })}
                        title="Проверить риск блокировки и сохранённые профили"
                      >
                        {personaPill.label}
                      </button>
                    </>
                  )}
                </div>
              </>
            )}
          </div>
        </div>

        <button
          type="button"
          className="zs-v3-stats-bar"
          onClick={() => onPushRoute({ page: "stats" })}
          title="Открыть подробную статистику шлюза"
        >
          <span>Защищено: {reqs}</span>
          <span aria-hidden="true">·</span>
          <span>Отражено сбоев: {leaks}</span>
          <span aria-hidden="true">·</span>
          <span>Напрямую: {direct}</span>
        </button>

          <div data-tour="home-power">
            <PowerPill
              on={overview.sysproxyActive}
              startupPending={overview.startupPending}
              toggling={togglingSysproxy}
              onToggle={overview.onToggleSysproxy}
            />
          </div>
        </Card>
      </div>

      <AlertStrip
        view={view}
        overview={overview}
        coworkGuard={coworkGuard}
        osTz={osTz}
        ipChangeCooldownUntil={state?.ip_change_cooldown_until}
        routeUnavailableBanner={routeUnavailableBanner}
        routesSnapshot={overview.routesSnapshot}
        onPushRoute={onPushRoute}
        onDismissRouteUnavailable={onDismissRouteUnavailable}
        onRefreshRoutes={onRefreshRoutes}
        onRefreshState={onRefreshState}
        onAuditRefresh={onAuditRefresh}
      />

      <div data-tour="home-sections">
        <SectionList
          overview={overview}
          view={view}
          state={state}
          personaRisk={personaRisk}
          onPushRoute={onPushRoute}
        />
      </div>

      <div className="zs-v3-actions">
        <StopNetwork p={overview} />

        {showCommunityBar && (
          <div
            className={cx("zs-v3-community-bar", hasAlertStrip && "zs-v3-community-bar--compact")}
            role="group"
            aria-label="Поддержка и GitHub"
          >
            <button
              type="button"
              className="zs-v3-community-pill"
              onClick={() => onOpenSupporter?.()}
            >
              ❤️ Поддержать
            </button>
            <button
              type="button"
              className="zs-v3-community-pill"
              onClick={() => void openExternal(GITHUB_REPO_URL)}
            >
              ★ GitHub
            </button>
          </div>
        )}
      </div>

      <footer className="zs-app__foot">
        <span>{shellCopy.footer}</span>
        <Mono>v{version}</Mono>
      </footer>
    </div>
  );
}
