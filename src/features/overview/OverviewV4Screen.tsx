import { useRef, useState } from "react";
import { Banner, Button } from "../../ui";
import { providers as providerCopy } from "../../shared/copy/ru";
import type { ProviderId } from "../../types";
import { formatCountryWithCode } from "../../shared/lib/country";
import { useOsTimezoneSync } from "../../shared/hooks/useTimezoneSync";
import { WeekInAiSheet } from "../popups";
import { useMascotExplain } from "../mascot";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Compact, useShellV4Explain } from "../shell-v4";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { isCrisisNetworkState } from "../supporter";
import type { V33State } from "../../utils/api/supporter";
import type { OverviewScreenProps } from "./OverviewScreen";
import { useOverviewModel } from "./useOverviewModel";
import { useOverviewColumnBalance } from "./overviewColumnBalance";
import { OverviewHeroV4 } from "./OverviewHeroV4";
import { OverviewFeedV4 } from "./OverviewFeedV4";
import { OverviewAdviceCard, OverviewStarCard, OverviewWeekTeaser } from "./OverviewCardsV4";
import { resolvePinnedIp } from "../../shared/lib/format";

export interface OverviewV4ScreenProps extends OverviewScreenProps {
  compact?: boolean;
  /** Single-Surface Rule: при активном AlertWindow не показывать дублирующий красный баннер. */
  hasActiveAlertWindow?: boolean;
  v33State?: V33State | null;
  onStarPromptDismiss?: (next: V33State) => void;
  onToggleHideIp?: () => void;
  onFirstOffClick?: () => void;
  onOpenClaudeSection?: () => void;
  onOpenWeekSheet?: () => void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/**
 * Экран «Обзор» DS v4 (`OverviewV4Screen`):
 * 100% логики защиты v3.4.3 + герой с 2-клик выключением, меню адреса, живая лента,
 * балансировка колонок через ResizeObserver, «Твоя неделя в ИИ» и «Поставить звезду».
 */
export function OverviewV4Screen(props: OverviewV4ScreenProps) {
  const {
    reports,
    activeReport,
    state,
    refreshing,
    auditError,
    startupPending = false,
    currentIp,
    trustScore,
    gatewayStats,
    updateInfo,
    sysproxyActive,
    killswitchFrozen,
    hideIpMode = false,
    compact: compactProp,
    hasActiveAlertWindow = false,
    v33State,
    onStarPromptDismiss,
    onToggleHideIp,
    onFirstOffClick,
    onOpenClaudeSection,
    onOpenWeekSheet,
    getExplainProps: externalExplainProps,
  } = props;

  const shellCompact = useShellV4Compact();
  const compact = compactProp ?? shellCompact;
  const [weekOpen, setWeekOpen] = useState(false);
  const [unblocking, setUnblocking] = useState(false);
  const openWeekSheet = () => {
    if (onOpenWeekSheet) onOpenWeekSheet();
    else setWeekOpen(true);
  };
  const feedCardRef = useRef<HTMLElement | null>(null);
  const adviceCardRef = useRef<HTMLElement | null>(null);

  const loading = (!activeReport && (!auditError || startupPending)) || (startupPending && !killswitchFrozen);
  const model = useOverviewModel({
    reports,
    activeReport,
    state,
    currentIp,
    sysproxyActive,
    killswitchFrozen,
    updateInfo,
    refreshing: refreshing || loading,
    startupPending,
    guardPauseStatus: props.guardPauseStatus,
    routeUnavailable: props.routeUnavailableBanner,
  });

  const pinnedIp = resolvePinnedIp(state);
  const pinned = Boolean(pinnedIp);
  const strictPin = Boolean(state?.strict_pinning_enabled);

  const shellExplain = useShellV4Explain();
  const fallbackExplain = useMascotExplain({
    protectionOn: sysproxyActive,
    pinned,
  });
  const getExplainProps = externalExplainProps ?? shellExplain?.getExplainProps ?? fallbackExplain.getExplainProps;

  const { osTzStatus, syncOsTimezone } = useOsTimezoneSync(activeReport?.telemetry?.timezone);

  const adviceItems = [];
  if (osTzStatus && !osTzStatus.synced && !osTzStatus.already_matches_target) {
    adviceItems.push({
      id: "tz",
      icon: "alert" as const,
      title: "Часовой пояс не совпадает со страной",
      sub: "Сервисы могут заметить расхождение времени компьютера и страны выхода.",
      action: "Исправить",
      onAction: () => void syncOsTimezone(),
    });
  }
  if (onOpenClaudeSection && state && !state.onboarding_v3_done) {
    adviceItems.push({
      id: "claude",
      icon: "shield" as const,
      title: "Проверьте тишину Claude",
      sub: "Отчёты и аналитика отключаются одной кнопкой без поломки Remote Control.",
      action: "Открыть тишину Claude",
      onAction: onOpenClaudeSection,
    });
  }

  const alertActive = Boolean(sysproxyActive && (killswitchFrozen || props.routeUnavailableBanner));
  const isCrisis = isCrisisNetworkState({
    killswitchFrozen,
    sysproxyActive,
    overallStatus: activeReport?.overall_status,
    verdictTone: model.tone,
    routeUnavailable: Boolean(props.routeUnavailableBanner),
    hasInterceptAlert: hasActiveAlertWindow,
    guardGate: props.guardPauseStatus?.gate,
  });
  const showStar = Boolean(v33State ? !v33State.star_prompt_dismissed : true) && !isCrisis;

  const balance = useOverviewColumnBalance({
    compact,
    attnCount: adviceItems.length,
    showWeek: true,
    showStar,
    feedCardRef,
    adviceCardRef,
  });

  const countryCode = activeReport?.telemetry?.country_code ?? null;
  const countryName = countryCode ? formatCountryWithCode(countryCode) : null;

  const disabledSet = new Set((state?.disabled_providers ?? []).map((p) => p.toLowerCase()));
  const blockedProviders = Array.from(
    new Set([
      ...(state?.blocked_providers ?? []),
      ...(props.guardPauseStatus?.blocked_providers ?? []),
    ]),
  ).filter((p): p is ProviderId => p in providerCopy && !disabledSet.has(p.toLowerCase()));
  const blockedProviderNames = blockedProviders.map((p) => providerCopy[p].name).join(", ");

  const handleUnblockProviders = async () => {
    if (unblocking || blockedProviders.length === 0) return;
    setUnblocking(true);
    try {
      for (const provider of blockedProviders) {
        if (props.onVerifyAndUnblockProvider) {
          await props.onVerifyAndUnblockProvider(provider);
        } else {
          await props.onUnblockProvider(provider);
        }
      }
    } finally {
      setUnblocking(false);
    }
  };

  const handleTogglePin = () => {
    if (pinned) {
      props.onUnpinIp();
    } else if (currentIp && currentIp !== "--" && currentIp !== "—") {
      props.onPinIp(currentIp);
    }
  };

  return (
    <div className="za-page">
      {/* Single-Surface Rule: при активном AlertWindow не дублируем красный баннер */}
      {!hasActiveAlertWindow && alertActive && (
        <Banner
          tone="danger"
          title={props.routeUnavailableBanner ? "Маршрут недоступен — запросы к ИИ на паузе" : "Запросы к ИИ на паузе"}
          action={
            <Button size="sm" onClick={props.onRetry}>
              Проверить ещё раз
            </Button>
          }
        >
          Обычные сайты работают. Как только соединение восстановится, Застава продолжит.
        </Banner>
      )}

      {!hasActiveAlertWindow && !alertActive && auditError && !loading && (
        <Banner
          tone="warn"
          title="Не удалось обновить проверку адреса"
          action={
            <Button size="sm" onClick={props.onRetry}>
              Повторить
            </Button>
          }
        >
          {auditError}
        </Banner>
      )}

      {!killswitchFrozen && blockedProviders.length > 0 && (
        <Banner
          tone="warn"
          title={
            blockedProviders.length === 1
              ? `Сервис ${blockedProviderNames} на паузе`
              : `Сервисы ${blockedProviderNames} на паузе`
          }
          action={
            <Button size="sm" variant="secondary" disabled={unblocking} onClick={() => void handleUnblockProviders()}>
              {unblocking ? "Разблокируем…" : "Разблокировать"}
            </Button>
          }
        >
          Запросы к {blockedProviderNames} удерживаются Заставой. Когда VPN подключён, нажмите «Разблокировать».
        </Banner>
      )}

      <OverviewHeroV4
        protectionOn={sysproxyActive}
        startupPending={startupPending}
        stopped={killswitchFrozen}
        alert={Boolean(props.routeUnavailableBanner)}
        currentIp={currentIp}
        countryCode={countryCode}
        countryName={countryName}
        trustScore={trustScore}
        riskLabel={model.tone === "ok" ? "Риск блокировки: низкий" : model.tone === "warn" ? "Риск: есть замечания" : "Высокий риск"}
        riskTone={model.tone}
        pinned={pinned}
        strictPin={strictPin}
        hideIpMode={hideIpMode}
        onToggleHideIp={() => onToggleHideIp?.()}
        onCopyIp={props.onCopyIp}
        onTogglePin={handleTogglePin}
        onToggleStrictPin={props.onToggleStrict}
        onEnableProtection={() => {
          if (!sysproxyActive) props.onToggleSysproxy();
        }}
        onDisableProtection={() => {
          if (sysproxyActive) props.onToggleSysproxy();
        }}
        onFirstOffClick={onFirstOffClick}
        onStopTraffic={() => {
          if (!killswitchFrozen) props.onToggleKillswitch();
        }}
        onResumeTraffic={() => {
          if (killswitchFrozen) props.onToggleKillswitch();
        }}
        getExplainProps={getExplainProps}
      />

      <div className="za-grid2 za-grid2--feed">
        <div className="za-col">
          <OverviewFeedV4
            gatewayStats={gatewayStats}
            hideIpMode={hideIpMode}
            feedRows={balance.feedRows}
            cardRef={feedCardRef}
            onCopySuccess={(msg) => props.onToast?.(msg, undefined, "success")}
          />
          {balance.weekLeft && <OverviewWeekTeaser onOpenWeek={openWeekSheet} />}
          {balance.starLeft && (
            <OverviewStarCard visible={showStar} isCrisis={isCrisis} onDismiss={onStarPromptDismiss} />
          )}
        </div>

        <div className="za-col">
          <OverviewAdviceCard items={adviceItems} cardRef={adviceCardRef} />
          {balance.weekRight && <OverviewWeekTeaser onOpenWeek={openWeekSheet} />}
          {balance.starRight && (
            <OverviewStarCard visible={showStar} isCrisis={isCrisis} onDismiss={onStarPromptDismiss} />
          )}
        </div>
      </div>

      {!onOpenWeekSheet && (
        <WeekInAiSheet
          open={weekOpen}
          onClose={() => setWeekOpen(false)}
          onToast={props.onToast}
        />
      )}
    </div>
  );
}
