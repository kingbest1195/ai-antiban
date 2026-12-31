import { useEffect, useRef, useState } from "react";
import type { ProviderId } from "../../types";
import { Badge, Banner, Button, Card, EmptyState, Flag, Icon, Rows, Segmented, cx } from "../../ui";
import { checks as copy, providers as providerCopy } from "../../shared/copy/ru";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { useAnimatedNumber } from "../../shared/hooks/useAnimatedNumber";
import { useOsTimezoneSync } from "../../shared/hooks/useTimezoneSync";
import { resolvePinnedIp } from "../../shared/lib/format";
import { CoverageSection } from "../coverage/CoverageSection";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import { CheckRow, needsLook, statusOf } from "./CheckRow";
import type { ChecksScreenProps } from "./ChecksScreen";
import {
  PROVIDER_ORDER,
  buildChecks,
  buildPendingChecks,
  partitionChecksForProvider,
  pickWorstProvider,
  progressOf,
} from "./checksModel";
import type { CheckItem } from "./checksModel";
import { AgentHygieneV4Card } from "./AgentHygieneV4Card";
import { ChecksV4TestsCard } from "./ChecksV4TestsCard";
import { ChecksV51Hero } from "./ChecksV51Hero";
import { PreFlightHeroCard } from "./PreFlightHeroCard";
import "../../styles/za-v51-sections.css";
import "./checks.css";

export interface ChecksV4ScreenProps extends ChecksScreenProps {
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

const IS_MAC = typeof navigator !== "undefined" && /Mac/i.test(navigator.platform || navigator.userAgent || "");
const SVC_LABELS: Record<ProviderId, string> = {
  anthropic: "Claude",
  openai: "ChatGPT",
  gemini: "Gemini",
  antigravity: "Antigravity",
};

/** Экран «Проверки» DS v5.1: тёмный верх 7×2 + лист с Pre-Flight, 14 проверками, покрытием и тестом обрыва. */
export function ChecksV4Screen({
  report,
  reports,
  partial,
  auditError,
  startupPending,
  provider,
  state,
  coverageSnapshot,
  onCoverageSnapshot,
  hideIpMode = false,
  protection,
  onToast,
  onNavigateToGuide,
  onSimulate,
  onPinCurrentIp,
  onUnpinIp,
  onToggleStrict,
  onSyncTimezone,
  onOpenCrashTest,
  onRecheck,
  rechecking,
  dataAgeMinutes,
  showCoverage = true,
  syncingTimezone,
  osTzStatus: propOsTzStatus,
  osTzLoading: propOsTzLoading,
  osTzError: propOsTzError,
  onSyncOsTimezone,
  onRestoreOsTimezone,
  initialPreflightReport = null,
  onPreflightReportChange,
  initialHygieneReport = null,
  onHygieneReportChange,
  getExplainProps,
}: ChecksV4ScreenProps) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [passedOpen, setPassedOpen] = useState(false);
  const [manualProvider, setManualProvider] = useState<ProviderId | null>(null);
  const autoStartedRef = useRef(false);

  useEffect(() => { setManualProvider(null); }, [provider]);

  const resolvedReports = reports ?? (report ? { [report.provider]: report } : undefined);
  const defaultProvider =
    provider ??
    (resolvedReports ? pickWorstProvider(resolvedReports, state?.disabled_providers) : undefined) ??
    report?.provider ??
    "anthropic";
  const activeProvider: ProviderId = manualProvider ?? defaultProvider;
  const activeReport = resolvedReports
    ? (resolvedReports[activeProvider] ?? (report?.provider === activeProvider ? report : null))
    : (report ?? null);

  useEffect(() => {
    if (autoStartedRef.current) return;
    if (!activeReport && !rechecking && !startupPending && !auditError && onRecheck) {
      autoStartedRef.current = true;
      onRecheck();
    }
  }, [activeReport, rechecking, startupPending, auditError, onRecheck]);

  const isProviderDisabled = Boolean(state?.disabled_providers?.some((p) => p.toLowerCase() === activeProvider));
  const providerName = providerCopy[activeProvider].name;
  const targetTz = activeReport?.telemetry?.timezone ?? null;
  const sharedOsTz = useOsTimezoneSync(targetTz ?? undefined);
  const resolvedOsTzStatus = propOsTzStatus !== undefined ? propOsTzStatus : sharedOsTz.osTzStatus;
  const resolvedOsTzLoading = propOsTzLoading ?? sharedOsTz.osTzLoading;
  const resolvedOsTzError = propOsTzError !== undefined ? propOsTzError : sharedOsTz.osTzError;
  const handleSyncOsTz = () => (onSyncOsTimezone ? void onSyncOsTimezone() : void sharedOsTz.syncOsTimezone(targetTz ?? undefined));
  const handleRestoreOsTz = () => (onRestoreOsTimezone ? void onRestoreOsTimezone() : void sharedOsTz.restoreOsTimezone());

  const ownFullVpnActive = Boolean(coverageSnapshot?.own_full_vpn_active);
  const activeVpnNames = (coverageSnapshot?.vpn_connected ?? []).map((n) => n.trim()).filter(Boolean);
  const liveVpnConflict = ownFullVpnActive
    ? null
    : (coverageSnapshot?.third_party_vpn_conflict?.vpn_name?.trim() ||
        activeVpnNames.join(", ") ||
        (coverageSnapshot?.windows_vpn_advisory?.adapters ?? []).map((a) => a.trim()).filter(Boolean).join(", ") ||
        null);
  const activePartial = partial?.provider === activeProvider ? partial : null;
  const built = activeReport
    ? buildChecks(activeReport, state, { systemVpnActive: activeVpnNames.length > 0 })
    : buildPendingChecks(activePartial, state);
  const { items, counts, effectivePassed, effectiveTotal, dnsProbeExempt, nonExemptUnknown } = built;
  const { actionItems: rawActionItems, passedItems: rawPassedItems } = partitionChecksForProvider(items, activeProvider);
  const hideWifiGeo = (item: CheckItem) => IS_MAC && item.id === "wifi_geo" && item.result.code === "OS_LOCATION_NOT_APPLICABLE";
  const actionItems = rawActionItems.filter((i) => !hideWifiGeo(i));
  const passedItems = rawPassedItems.filter((i) => !hideWifiGeo(i));
  const waiting = counts.pending > 0;
  const progress = progressOf(built);
  const failed = counts.warn + counts.crit;
  const ratioPassed = waiting ? progress.done : effectivePassed;
  const ratioTotal = waiting ? progress.total : effectiveTotal;
  const remainingIssues = waiting ? 0 : Math.max(0, ratioTotal - ratioPassed);
  const animRatioPassed = useAnimatedNumber(ratioPassed, 360);
  const animRatioTotal = useAnimatedNumber(ratioTotal, 240);
  const ip = activeReport?.telemetry.ip ?? activePartial?.telemetry?.ip ?? "";
  const countryCode = activeReport?.telemetry.country_code ?? activePartial?.telemetry?.country_code ?? null;
  const ipv6Exit = activeReport ? Boolean(activeReport.ipv6_exit) : ip.includes(":");
  const checksBusy = Boolean(rechecking || waiting);

  const runAction = (item: CheckItem) => {
    if (item.action === "pin") onPinCurrentIp(ip, activeProvider);
    else if (item.action === "sync-timezone" || item.id === "timezone") onSyncTimezone();
    else if (item.action === "guide") onNavigateToGuide(item.result.guide_ref || undefined);
  };

  const toggleRow = (item: CheckItem) =>
    setExpanded((prev) => ({ ...prev, [item.id]: !(prev[item.id] ?? needsLook(item)) }));

  const isPinned = Boolean(resolvePinnedIp(state, activeProvider));
  const handleUnpin = onUnpinIp ? () => onUnpinIp(state?.pinned_ips?.[activeProvider] ? activeProvider : undefined) : undefined;
  const cliTzSynced =
    state?.sync_ai_tz_enabled === false
      ? false
      : Boolean(
          state?.synced_ai_timezone ||
            activeReport?.timezone_result?.code === "TIMEZONE_SYNCED_CLI_ONLY" ||
            activeReport?.timezone_result?.code === "TIMEZONE_SYNCED_AI",
        );

  const checksTitle = checksBusy
    ? "Проверяем…"
    : failed === 0 && nonExemptUnknown === 0 ? "Чисто" : failed > 0 ? copy.fixHeadline(failed) : "Почти чисто";

  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;
  const crashExplain = resolvedExplainProps?.("crash") ?? { "data-explain": "crash" as const };
  const sharedRowProps = {
    providerName, hideIpMode, onRetry: onRecheck, retrying: rechecking, targetTz,
    cliTzSynced, cliSyncedZone: state?.synced_ai_timezone, syncingCliTz: syncingTimezone,
    osTzStatus: resolvedOsTzStatus, osTzLoading: resolvedOsTzLoading, osTzError: resolvedOsTzError,
    onSyncOsTimezone: handleSyncOsTz, onRestoreOsTimezone: handleRestoreOsTz,
    isPinned, strictPinningEnabled: Boolean(state?.strict_pinning_enabled),
    onToggleStrict, onUnpinIp: handleUnpin,
    systemVpnNames: activeVpnNames.length > 0 ? activeVpnNames.join(", ") : undefined,
  };

  return (
    <div className="za5-scr" data-testid="checks-v4-screen">
      <ChecksV51Hero
        items={items}
        busy={checksBusy}
        passed={animRatioPassed}
        total={animRatioTotal}
        failed={failed}
        remaining={remainingIssues}
        unknownCount={nonExemptUnknown}
        countryCode={countryCode}
        countryLabel={countryCode}
        onRecheck={onRecheck}
      />

      <div className="za5-sheet za-page">
        <PreFlightHeroCard
          initialReport={initialPreflightReport}
          onPreflightReport={onPreflightReportChange}
          onToast={onToast}
          onPreflightDone={() => onRecheck?.()}
          liveAuditReport={activeReport}
          liveCountryCode={countryCode}
          liveOsTzSynced={resolvedOsTzStatus ? resolvedOsTzStatus.synced || Boolean(resolvedOsTzStatus.already_matches_target) : undefined}
          liveOsTzLabel={resolvedOsTzStatus?.current_os_tz ?? null}
          liveVpnConflict={liveVpnConflict}
          ownFullVpnActive={ownFullVpnActive}
        />

        <Card className={cx(checksBusy && "za-shimmer")} data-tour="checks-list">
          <Segmented<ProviderId>
            aria-label={copy.providerSwitchLabel}
            className="zs-checks-v4__svc-seg"
            options={PROVIDER_ORDER.map((id) => ({ value: id, label: SVC_LABELS[id] }))}
            value={activeProvider}
            onChange={setManualProvider}
          />

          {isProviderDisabled ? (
            <EmptyState icon="shield" title="Мониторинг отключён">
              Перехват, проверки и уведомления для {providerName} отключены в Настройках.
            </EmptyState>
          ) : !activeReport && !checksBusy && !startupPending && auditError ? (
            <EmptyState
              icon="alert"
              title={copy.failed.title}
              action={onRecheck && <Button variant="primary" icon="refresh" onClick={onRecheck}>{copy.recheck}</Button>}
            >
              {copy.failed.text}
            </EmptyState>
          ) : (
            <>
              <div className="zs-checks-v4__summary-row">
                <div className="zs-checks-v4__summary">
                  <h2 className="za-hero__title">{checksTitle}</h2>
                  <span className="zs-mono zs-checks-v4__count">{animRatioPassed} из {animRatioTotal}</span>
                </div>
                <div className="zs-checks-v4__head-right">
                  {countryCode && countryCode !== "--" && <Flag code={countryCode} size="sm" title={countryCode} />}
                  {onRecheck && (
                    <Button size="sm" variant="quiet" icon="refresh" disabled={checksBusy} onClick={onRecheck}>
                      {checksBusy ? "Проверяем…" : "Перепроверить"}
                    </Button>
                  )}
                </div>
              </div>
              <p className="zs-row__sub">
                {dnsProbeExempt && failed === 0
                  ? "DNS-проба ограничена сетью, утечек нет. Остальные проверки пройдены."
                  : "Неприменимые проверки не считаем. Это не гарантия, что аккаунт не ограничат, но риск заметно ниже."}
              </p>
              {dataAgeMinutes != null && (
                <p className="zs-row__sub zs-checks-v4__age">{copy.dataAge(dataAgeMinutes, Boolean(auditError))}</p>
              )}
              {ipv6Exit && (
                <div className="zs-checks-v4__banner">
                  <Banner tone="info" title={copy.ipv6Exit.title}>{copy.ipv6Exit.text}</Banner>
                </div>
              )}

              <div className={cx("zs-checks-v4__rows", checksBusy && "zs-checks-v4__rows--busy")}>
                <Rows>
                  {actionItems.map((item) => (
                    <CheckRow
                      key={item.id}
                      item={item}
                      showPriority
                      view={statusOf(item, state, activeProvider)}
                      open={expanded[item.id] ?? needsLook(item)}
                      onToggle={() => toggleRow(item)}
                      onAction={() => runAction(item)}
                      onGuide={() => onNavigateToGuide(item.result.guide_ref || undefined)}
                      {...sharedRowProps}
                    />
                  ))}
                </Rows>

                {passedItems.length > 0 && (
                  <div className="zs-checks-v4__passed">
                    <button
                      type="button"
                      className="za-row-toggle"
                      aria-expanded={passedOpen}
                      onClick={() => setPassedOpen((prev) => !prev)}
                    >
                      <span className="zs-row__icon zs-row__icon--ok"><Icon name="check" /></span>
                      <span className="zs-row__body">
                        <span className="zs-row__title zs-checks-v4__block">{copy.passedGroup.title}</span>
                        <span className="zs-row__sub zs-checks-v4__block">{copy.passedGroup.badge(counts.ok, passedItems.length)}</span>
                      </span>
                      <Badge tone="ok" icon="check">{counts.ok}</Badge>
                      <Icon name="chev" className={cx("zs-checks-v4__chev", passedOpen && "zs-checks-v4__chev--open")} />
                    </button>
                    <div className={cx("za-collapse", passedOpen && "za-collapse--open")}>
                      <div>
                        <Rows className="zs-checks__passed-list">
                          {passedItems.map((item) => (
                            <CheckRow
                              key={item.id}
                              item={item}
                              showPriority={false}
                              view={statusOf(item, state, activeProvider)}
                              open={Boolean(expanded[item.id])}
                              onToggle={() => setExpanded((prev) => ({ ...prev, [item.id]: !prev[item.id] }))}
                              onAction={() => runAction(item)}
                              onGuide={() => onNavigateToGuide(item.result.guide_ref || undefined)}
                              {...sharedRowProps}
                            />
                          ))}
                        </Rows>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </>
          )}
        </Card>

        <AgentHygieneV4Card
          initialReport={initialHygieneReport}
          onReportChange={onHygieneReportChange}
          onToast={onToast}
        />

        {showCoverage && (
          <CoverageSection
            variant="checks"
            initialSnapshot={coverageSnapshot}
            pending={startupPending}
            protection={protection}
            onToast={onToast}
            onSnapshotChange={onCoverageSnapshot}
            getExplainProps={resolvedExplainProps}
          />
        )}

        <ChecksV4TestsCard
          onOpenCrashTest={onOpenCrashTest}
          onSimulate={onSimulate}
          crashExplain={crashExplain}
        />
      </div>
    </div>
  );
}
