import { useState } from "react";
import type { CliMode, ProviderId, RiskReport } from "../../types";
import { Badge, Banner, Button, Card, ConfirmModal, Row, Rows, Section, Segmented } from "../../ui";
import type { SegmentedOption } from "../../ui";
import { overview as copy, providers as providerCopy } from "../../shared/copy/ru";
import { humanizeErrorText } from "../../shared/errors";
import { setCliMode } from "../../utils/api";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import { executeAllowSequence } from "../overview/OverviewScreen";
import type { OverviewScreenProps } from "../overview/OverviewScreen";
import { ServiceRow } from "../overview/ServiceRow";
import { needsForceConfirm, useOverviewModel } from "../overview/useOverviewModel";
import type { ServiceModel } from "../overview/useOverviewModel";
import { ProtectedRows } from "./ProtectedRows";
import { CoverageSection } from "./CoverageSection";
import { ProgramsCustomRulesCard } from "./ProgramsCustomRulesCard";

export interface ProgramsV4ScreenProps {
  overview: OverviewScreenProps;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
  onRefreshState?: () => Promise<unknown> | void;
}

const CLI_MODE_OPTIONS: SegmentedOption<CliMode>[] = [
  { value: "ai_only", label: "Только ИИ и редакторы", explainKey: "cliProtection" },
  { value: "global_terminal", label: "Весь терминал", explainKey: "term" },
];

/**
 * Экран «Программы» DS v4 (`ProgramsV4Screen`):
 * - Сервисы ИИ (Claude, ChatGPT, Gemini, Antigravity с маршрутами)
 * - «Что реально идёт через Заставу» (браузеры, Claude Desktop, терминал + CoverageSection)
 * - Режим терминала (`ai_only` / `global_terminal`)
 * - Свои сайты (`custom_ai_domains`), OAuth GitHub/X и тумблер `proxy_perplexity` (B1-4)
 */
export function ProgramsV4Screen({ overview, getExplainProps, onRefreshState }: ProgramsV4ScreenProps) {
  const [forceAllowTarget, setForceAllowTarget] = useState<ProviderId | null>(null);
  const [persistForceException, setPersistForceException] = useState(false);
  const [verifyingAllow, setVerifyingAllow] = useState<ProviderId | null>(null);
  const [cliMode, setCliModeState] = useState<CliMode>(overview.state?.cli_mode ?? "ai_only");
  const [cliBusy, setCliBusy] = useState(false);

  const loading =
    (!overview.activeReport && (!overview.auditError || overview.startupPending)) ||
    Boolean(overview.startupPending && !overview.killswitchFrozen);
  const failed = !loading && !overview.activeReport && Boolean(overview.auditError);

  const model = useOverviewModel({
    reports: overview.reports,
    activeReport: overview.activeReport,
    state: overview.state,
    currentIp: overview.currentIp,
    sysproxyActive: overview.sysproxyActive,
    killswitchFrozen: overview.killswitchFrozen,
    updateInfo: overview.updateInfo,
    refreshing: overview.refreshing || loading,
    startupPending: overview.startupPending,
    guardPauseStatus: overview.guardPauseStatus,
    routeUnavailable: overview.routeUnavailableBanner,
  });

  const off = !overview.startupPending && !overview.sysproxyActive;
  const adminAuth = overview.protection?.adminAuthMessage;

  const requestAllow = (
    service: ServiceModel,
    report: RiskReport | undefined,
    blockedByUser: boolean,
  ) => {
    const provider = service.id;
    if (needsForceConfirm(service.status, report)) {
      setPersistForceException(false);
      setForceAllowTarget(provider);
      return;
    }
    if (blockedByUser && overview.onVerifyAndUnblockProvider) {
      setVerifyingAllow(provider);
      void Promise.resolve(overview.onVerifyAndUnblockProvider(provider)).finally(() => {
        setVerifyingAllow(null);
      });
      return;
    }
    void executeAllowSequence(
      provider,
      blockedByUser,
      overview.onUnblockProvider,
      overview.onAllowProvider,
    );
  };

  const handleCliModeChange = async (next: CliMode) => {
    if (cliBusy || next === cliMode) return;
    setCliBusy(true);
    try {
      const res = await setCliMode(next);
      setCliModeState(res.cli_mode);
    } catch (err) {
      overview.onToast?.(
        "Не удалось переключить режим терминала",
        humanizeErrorText(err),
        "error",
      );
    } finally {
      setCliBusy(false);
    }
  };

  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;

  return (
    <div className="za-page">
      {adminAuth && (
        <Banner
          tone="warn"
          title="Нужны права администратора"
          action={
            <Button
              size="sm"
              variant="secondary"
              disabled={overview.protection?.retryingAdminAuth}
              onClick={() => void overview.protection?.enableSysproxyPrivileged()}
            >
              Разрешить с паролем
            </Button>
          }
        >
          {adminAuth}
        </Banner>
      )}

      {!failed && (
        <Section title="Сервисы ИИ">
          <Card data-tour="apps-services">
            {overview.killswitchFrozen ? (
              <Rows>
                {model.services.map((service) => {
                  const isDisabled = service.status === "disabled";
                  return (
                    <Row
                      key={service.id}
                      icon={isDisabled ? "shield" : "alert"}
                      tone={isDisabled ? "neutral" : "danger"}
                      title={providerCopy[service.id].name}
                      sub={providerCopy[service.id].domains}
                      trail={
                        <Badge tone={isDisabled ? "neutral" : "danger"} icon={isDisabled ? undefined : "alert"}>
                          {isDisabled ? copy.service.monitoringDisabled : copy.service.stopped}
                        </Badge>
                      }
                    />
                  );
                })}
              </Rows>
            ) : off ? (
              <>
                <p className="zs-services-off-note" role="status">
                  {copy.service.unprotectedNote}
                </p>
                <Rows>
                  {model.services.map((service) => {
                    const isDisabled = service.status === "disabled";
                    return (
                      <Row
                        key={service.id}
                        icon="shield"
                        tone="neutral"
                        title={providerCopy[service.id].name}
                        sub={providerCopy[service.id].domains}
                        trail={
                          <Badge tone="neutral">
                            {isDisabled ? copy.service.monitoringDisabled : copy.service.unprotected}
                          </Badge>
                        }
                      />
                    );
                  })}
                </Rows>
              </>
            ) : (
              <Rows>
                {model.services.map((service) => (
                  <ServiceRow
                    key={service.id}
                    service={service}
                    report={overview.reports[service.id]}
                    state={overview.state}
                    hideIpMode={overview.hideIpMode}
                    onFix={overview.onFixService}
                    onAllow={requestAllow}
                    blockedByUser={Boolean(overview.state?.blocked_providers?.includes(service.id))}
                    verifying={verifyingAllow === service.id}
                    getExplainProps={resolvedExplainProps}
                  />
                ))}
              </Rows>
            )}
          </Card>
        </Section>
      )}

      <Section title="Что реально идёт через Заставу">
        <Card>
          <ProtectedRows p={overview} />
        </Card>
      </Section>

      <div data-tour="apps-coverage">
        <CoverageSection
          variant="overview"
          initialSnapshot={overview.coverageSnapshot}
          pending={overview.startupPending}
          protection={overview.protection}
          onToast={overview.onToast}
          onSnapshotChange={overview.onCoverageSnapshot}
          getExplainProps={resolvedExplainProps}
          onOpenTerminalSection={() =>
            document.getElementById("programs-terminal-section")?.scrollIntoView({
              behavior: "smooth",
              block: "start",
            })
          }
          legend
        />
      </div>

      <Section id="programs-terminal-section" title="Терминал">
        <Card>
          <Segmented<CliMode>
            options={CLI_MODE_OPTIONS}
            value={cliMode}
            aria-label="Что пускать через защиту в терминале"
            onChange={(next) => void handleCliModeChange(next)}
            getExplainProps={resolvedExplainProps}
          />
          <p className="za-lead" style={{ marginTop: 8 }}>
            {cliMode === "ai_only"
              ? "Прокси получают Claude Code, Gemini CLI и редакторы. Остальные программы в терминале идут напрямую, на полной скорости."
              : "Весь трафик терминала идёт через защиту. Медленнее, но помогает, если пакеты качаются с заблокированных сайтов."}
          </p>
        </Card>
      </Section>

      <ProgramsCustomRulesCard
        initialDomains={overview.state?.custom_ai_domains}
        initialCreatorPreset={overview.state?.v43?.creator_preset_enabled}
        initialGithubOauth={overview.state?.proxy_github_oauth}
        initialXOauth={overview.state?.proxy_x_oauth}
        initialPerplexity={overview.state?.proxy_perplexity}
        routesSnapshot={overview.routesSnapshot}
        sysproxyActive={overview.sysproxyActive}
        vpnConnected={Boolean(
          (overview.coverageSnapshot?.vpn_connected ?? []).some((n) => n.trim() !== ""),
        )}
        disabledProviders={overview.state?.disabled_providers}
        onRefreshState={onRefreshState}
        onToast={overview.onToast}
      />

      {forceAllowTarget && (
        <ConfirmModal
          open
          title={copy.service.confirm.title(providerCopy[forceAllowTarget].name)}
          confirmLabel={copy.service.confirm.action}
          onConfirm={() => {
            const target = forceAllowTarget;
            const persist = persistForceException;
            setForceAllowTarget(null);
            setPersistForceException(false);
            const blocked = Boolean(overview.state?.blocked_providers?.includes(target));
            void executeAllowSequence(
              target,
              blocked,
              overview.onUnblockProvider,
              (p) => overview.onAllowProvider(p, persist),
            );
          }}
          onCancel={() => {
            setForceAllowTarget(null);
            setPersistForceException(false);
          }}
        >
          <p>{copy.service.confirm.text(providerCopy[forceAllowTarget].name)}</p>
          <label className="zs-trust-check">
            <input
              type="checkbox"
              checked={persistForceException}
              onChange={(e) => setPersistForceException(e.target.checked)}
            />
            <span>{copy.service.confirm.persistLabel}</span>
          </label>
        </ConfirmModal>
      )}
    </div>
  );
}
