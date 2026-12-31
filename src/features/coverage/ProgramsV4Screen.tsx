import { useState } from "react";
import { AiMark, type AiMarkId } from "../../ui/AiMark";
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
import "../../styles/za-v51-sections.css";

export interface ProgramsV4ScreenProps {
  overview: OverviewScreenProps;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
  onRefreshState?: () => Promise<unknown> | void;
}

const CLI_MODE_OPTIONS: SegmentedOption<CliMode>[] = [
  { value: "ai_only", label: "Только ИИ и редакторы", explainKey: "cliProtection" },
  { value: "global_terminal", label: "Весь терминал", explainKey: "term" },
];
const FAN_PATHS = [
  "M12 18 C82 18 112 88 156 95",
  "M12 58 C78 58 112 92 156 95",
  "M12 95 L156 95",
  "M12 132 C78 132 112 98 156 95",
  "M12 172 C82 172 112 102 156 95",
  "M210 95 C256 92 282 40 348 34",
  "M210 95 L348 95",
  "M210 95 C256 98 282 150 348 156",
] as const;
const AI_MARK_BY_PROVIDER: Record<ProviderId, AiMarkId> = {
  anthropic: "claude",
  openai: "chatgpt",
  gemini: "gemini",
  antigravity: "antigravity",
};

/** Экран «Программы» DS v5.1: тёмный верх с `.za5-fan`, плитки `<AiMark />` и лист `.za5-sheet`. */
export function ProgramsV4Screen({ overview, getExplainProps, onRefreshState }: ProgramsV4ScreenProps) {
  const [forceAllowTarget, setForceAllowTarget] = useState<ProviderId | null>(null);
  const [persistForceException, setPersistForceException] = useState(false);
  const [verifyingAllow, setVerifyingAllow] = useState<ProviderId | null>(null);
  const [cliMode, setCliModeState] = useState<CliMode>(overview.state?.cli_mode ?? "ai_only");
  const [cliBusy, setCliBusy] = useState(false);

  const loading = (!overview.activeReport && (!overview.auditError || overview.startupPending)) || Boolean(overview.startupPending && !overview.killswitchFrozen);
  const failed = !loading && !overview.activeReport && Boolean(overview.auditError);

  const model = useOverviewModel({
    reports: overview.reports, activeReport: overview.activeReport, state: overview.state,
    currentIp: overview.currentIp, sysproxyActive: overview.sysproxyActive, killswitchFrozen: overview.killswitchFrozen,
    updateInfo: overview.updateInfo, refreshing: overview.refreshing || loading, startupPending: overview.startupPending,
    guardPauseStatus: overview.guardPauseStatus, routeUnavailable: overview.routeUnavailableBanner,
  });

  const off = !overview.startupPending && !overview.sysproxyActive;
  const adminAuth = overview.protection?.adminAuthMessage;
  const installedApps = (overview.coverageSnapshot?.apps ?? []).filter((a) => a.installed);
  const connectedCount = installedApps.filter((a) => a.status === "confirmed" || a.status === "configured").length;
  const heroTitle = installedApps.length > 0 ? `${connectedCount} из ${installedApps.length}\nподключены` : "Защита\nпрограмм";
  const shieldColor = overview.killswitchFrozen ? "var(--danger)" : off ? "var(--bg-3)" : "var(--brand)";
  const streamColor = overview.killswitchFrozen ? "var(--danger)" : off ? "var(--line-strong)" : "var(--brand)";

  const requestAllow = (service: ServiceModel, report: RiskReport | undefined, blockedByUser: boolean) => {
    const provider = service.id;
    if (needsForceConfirm(service.status, report)) {
      setPersistForceException(false);
      setForceAllowTarget(provider);
      return;
    }
    if (blockedByUser && overview.onVerifyAndUnblockProvider) {
      setVerifyingAllow(provider);
      void Promise.resolve(overview.onVerifyAndUnblockProvider(provider)).finally(() => setVerifyingAllow(null));
      return;
    }
    void executeAllowSequence(provider, blockedByUser, overview.onUnblockProvider, overview.onAllowProvider);
  };

  const handleCliModeChange = async (next: CliMode) => {
    if (cliBusy || next === cliMode) return;
    setCliBusy(true);
    try {
      const res = await setCliMode(next);
      setCliModeState(res.cli_mode);
    } catch (err) {
      overview.onToast?.("Не удалось переключить режим терминала", humanizeErrorText(err), "error");
    } finally {
      setCliBusy(false);
    }
  };

  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;
  const scrollToServices = () => document.getElementById("programs-services-section")?.scrollIntoView({ behavior: "smooth", block: "start" });

  return (
    <div className="za5-sec-root" data-testid="programs-v4-screen">
      <section className="za5-hero za5-ton is-nite za5-sec-hero" style={{ minHeight: 250 }}>
        <svg className="za5-fan" viewBox="0 0 360 190" aria-hidden="true">
          <g fill="none" strokeWidth="4" strokeLinecap="round" strokeDasharray="0.1 11">
            {FAN_PATHS.map((d, i) => (
              <path key={i} className="za5-flw" d={d} stroke={streamColor} style={{ animationDelay: `${-(i * 0.2).toFixed(2)}s` }} />
            ))}
          </g>
          <rect x="156" y="68" width="54" height="54" rx="18" fill={shieldColor} />
          <g transform="translate(169 81) scale(1.17)" fill="none" stroke={off ? "var(--ink-3)" : "var(--on-brand)"} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M20 13c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6l8-3 8 3z" />
            <path d="m9 12 2 2 4-4" />
          </g>
        </svg>

        <div className="za5-sec-hero-in">
          <div className="za5-sec-head-body" style={{ maxWidth: 300 }}>
            <h1 className="za5-sec-title">{heroTitle}</h1>
            <p className="za5-sec-sub">Запросы браузеров, редакторов и терминала к ИИ идут через сервер</p>
          </div>
        </div>
      </section>

      <div className="za5-sheet za5-sec-sheet">
        {adminAuth && (
          <Banner
            tone="warn"
            title="Нужны права администратора"
            action={
              <Button size="sm" variant="secondary" disabled={overview.protection?.retryingAdminAuth} onClick={() => void overview.protection?.enableSysproxyPrivileged()}>
                Разрешить с паролем
              </Button>
            }
          >
            {adminAuth}
          </Banner>
        )}

        <div className="za5-apps-grid">
          {model.services.map((service) => {
            const stCls = service.status === "ok" ? "is-ok" : service.status === "warn" ? "is-warn" : service.status === "critical" ? "is-bad" : undefined;
            const label = overview.killswitchFrozen ? copy.service.stopped : off ? copy.service.unprotected : service.status === "ok" ? "Защищён" : service.status === "disabled" ? copy.service.monitoringDisabled : "Проверить";
            return (
              <button key={service.id} type="button" className="za5-apps-tile" onClick={scrollToServices}>
                <AiMark provider={AI_MARK_BY_PROVIDER[service.id]} size="md" paused={overview.killswitchFrozen} />
                <b>{providerCopy[service.id].name}</b>
                <span className={stCls}>{label}</span>
              </button>
            );
          })}
        </div>

        {!failed && (
          <Section id="programs-services-section" title="Сервисы ИИ">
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
                        trail={<Badge tone={isDisabled ? "neutral" : "danger"} icon={isDisabled ? undefined : "alert"}>{isDisabled ? copy.service.monitoringDisabled : copy.service.stopped}</Badge>}
                      />
                    );
                  })}
                </Rows>
              ) : off ? (
                <>
                  <p className="zs-services-off-note" role="status">{copy.service.unprotectedNote}</p>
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
                          trail={<Badge tone="neutral">{isDisabled ? copy.service.monitoringDisabled : copy.service.unprotected}</Badge>}
                        />
                      );
                    })}
                  </Rows>
                </>
              ) : (
                <Rows>
                  {(() => {
                    const seenReasonKeys = new Set<string>();
                    return model.services.map((service) => {
                      const rep = overview.reports[service.id];
                      const firstFailedCode = rep?.checks?.find(
                        (ch) => ch.status === "critical" || ch.status === "red" || ch.status === "warning" || ch.status === "yellow",
                      )?.code;
                      const isBlocked = Boolean(overview.state?.blocked_providers?.includes(service.id));
                      const wantsOpen = isBlocked || service.status === "critical";
                      const isDupReason = Boolean(firstFailedCode && seenReasonKeys.has(firstFailedCode));
                      if (firstFailedCode) seenReasonKeys.add(firstFailedCode);
                      return (
                        <ServiceRow
                          key={service.id}
                          service={service}
                          report={rep}
                          state={overview.state}
                          hideIpMode={overview.hideIpMode}
                          defaultOpen={wantsOpen && !isDupReason}
                          onFix={overview.onFixService}
                          onAllow={requestAllow}
                          blockedByUser={isBlocked}
                          verifying={verifyingAllow === service.id}
                          getExplainProps={resolvedExplainProps}
                        />
                      );
                    });
                  })()}
                </Rows>
              )}
            </Card>
          </Section>
        )}

        <Section title="Что реально идёт через Заставу">
          <Card><ProtectedRows p={overview} /></Card>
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
            onOpenTerminalSection={() => document.getElementById("programs-terminal-section")?.scrollIntoView({ behavior: "smooth", block: "start" })}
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
          vpnConnected={Boolean((overview.coverageSnapshot?.vpn_connected ?? []).some((n) => n.trim() !== ""))}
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
              void executeAllowSequence(target, blocked, overview.onUnblockProvider, (p) => overview.onAllowProvider(p, persist));
            }}
            onCancel={() => { setForceAllowTarget(null); setPersistForceException(false); }}
          >
            <p>{copy.service.confirm.text(providerCopy[forceAllowTarget].name)}</p>
            <label className="zs-trust-check">
              <input type="checkbox" checked={persistForceException} onChange={(e) => setPersistForceException(e.target.checked)} />
              <span>{copy.service.confirm.persistLabel}</span>
            </label>
          </ConfirmModal>
        )}
      </div>
    </div>
  );
}
