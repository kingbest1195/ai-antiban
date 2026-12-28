import { useCallback, useEffect, useState } from "react";
import { AiMark, type AiMarkId } from "../../ui/AiMark";
import { Flag } from "../../ui/Flag";
import { Badge, Button, Card, Icon, Rows, Skeleton, Switch } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { ClaudeBackup, ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { PersonaRiskFixTarget, PersonaRiskReport, PersonaSelfCheck } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import {
  fetchAppState, getCoverageSnapshot, getOsTimezoneSyncStatus, getRoutesSnapshot,
  getTunnelStatus, listCleanProfiles, listClaudeProfiles,
} from "../../utils/api";
import { getClaudeTelemetryStatus } from "../../utils/api/claudeTelemetry";
import { runBunkerBackupNow } from "../../utils/api/bunker";
import { cleanAntigravityAuthCache, getPersonaRiskReport, updatePersonaSelfCheck } from "../../utils/api/sos";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import {
  buildAccountsHealthMatrix,
  type AccountsHealthInput,
  type AiEcosystemActionKind,
  type AiEcosystemId,
} from "./accountsHealthModel";
import { AccountsRiskSummaryCard } from "./AccountsRiskSummaryCard";
import { AccountsTracesV4Card } from "./AccountsTracesV4Card";
import "./checks.css";
import "../../styles/za-v51-sections.css";

export interface AccountsRiskV4ScreenProps {
  initialReport?: PersonaRiskReport | null;
  initialHealthData?: AccountsHealthInput | null;
  tunnelStatus?: TunnelStatusDto | null;
  backup?: ClaudeBackup;
  visible?: boolean;
  refreshKey?: number;
  onToast?: ShowToast;
  onFixTarget?: (target: PersonaRiskFixTarget) => void;
  onNavigateToCleanRoom?: (step?: number) => void;
  onNavigateToConnect?: () => void;
  onNavigateToClaude?: () => void;
  onNavigateToBunker?: () => void;
  onNavigateToSos?: () => void;
  onBackupCreated?: () => void;
  onProfileSwitched?: (profileName: string, pinnedIp?: string | null) => Promise<unknown> | void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

const ARC_MAX = 364.4;
const AI_MARK_BY_ECO: Record<AiEcosystemId, AiMarkId> = {
  claude: "claude",
  openai: "chatgpt",
  gemini_antigravity: "gemini",
  codex_cursor: "codex",
};
const okValue = <T,>(r: PromiseSettledResult<T>): T | null => (r.status === "fulfilled" ? r.value : null);
const extractCountryCode = (text: string): string | null => text.match(/\(([A-Z]{2})\)/)?.[1] ?? null;

/**
 * Экран «Аккаунты и риск» DS v5.1 (1:1 к source/accounts.html):
 * тёмный верх с дугой шкалы `.za5-arc`, `<AiMark />` и `<Flag />`, лист `.za5-sheet`.
 */
export function AccountsRiskV4Screen({
  initialReport = null, initialHealthData = null, tunnelStatus = null, backup,
  visible = true, refreshKey = 0, onToast, onFixTarget, onNavigateToCleanRoom,
  onNavigateToConnect, onNavigateToClaude, onNavigateToBunker, onNavigateToSos,
  onBackupCreated, onProfileSwitched, getExplainProps,
}: AccountsRiskV4ScreenProps) {
  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;
  const t = copy.personaRisk;
  const tHealth = copy.accounts.health;
  const tTraces = copy.accounts.traces;

  const [report, setReport] = useState<PersonaRiskReport | null>(initialReport);
  const [loading, setLoading] = useState(!initialReport);
  const [healthData, setHealthData] = useState<AccountsHealthInput | null>(initialHealthData);
  const [healthLoading, setHealthLoading] = useState(!initialHealthData);
  const [cleaningAg, setCleaningAg] = useState(false);
  const [updatingKey, setUpdatingKey] = useState<keyof PersonaSelfCheck | null>(null);
  const [backingUp, setBackingUp] = useState(false);

  const loadReport = useCallback(async () => {
    setLoading(true);
    try { setReport(await getPersonaRiskReport()); }
    catch (err) { onToast?.(copy.loadError, humanizeErrorText(err), "error"); }
    finally { setLoading(false); }
  }, [onToast]);

  const loadHealth = useCallback(async () => {
    setHealthLoading(true);
    try {
      const [stateR, routesR, covR, cleanR, claudeProfR, tzR, claudeTelR, tunnelR] = await Promise.allSettled([
        fetchAppState(), getRoutesSnapshot(), getCoverageSnapshot(), listCleanProfiles(),
        listClaudeProfiles(), getOsTimezoneSyncStatus(), getClaudeTelemetryStatus(), getTunnelStatus(),
      ]);
      setHealthData({
        state: okValue(stateR), routesSnapshot: okValue(routesR), coverage: okValue(covR),
        cleanRooms: okValue(cleanR), claudeProfiles: okValue(claudeProfR), osTz: okValue(tzR),
        claudeTelemetry: okValue(claudeTelR), tunnelStatus: tunnelStatus ?? okValue(tunnelR),
      });
    } finally {
      setHealthLoading(false);
    }
  }, [tunnelStatus]);

  useEffect(() => {
    if (!visible) return;
    if (!initialReport) void loadReport();
    if (!initialHealthData) void loadHealth();
  }, [visible, refreshKey, initialReport, initialHealthData, loadReport, loadHealth]);

  const handleHealthAction = async (kind: AiEcosystemActionKind) => {
    if (kind === "open_clean_room") return void (onNavigateToCleanRoom ? onNavigateToCleanRoom(1) : onFixTarget?.("open_clean_room"));
    if (kind === "open_connect") return void (onNavigateToConnect ? onNavigateToConnect() : onFixTarget?.("switch_route"));
    if (kind === "open_claude") return void (onNavigateToClaude ? onNavigateToClaude() : onFixTarget?.("clean_cache"));
    if (kind === "sync_os_tz") return void onFixTarget?.("sync_os_tz");
    if (cleaningAg) return;
    setCleaningAg(true);
    try {
      const res = await cleanAntigravityAuthCache();
      onToast?.(
        res.files_removed > 0 ? tTraces.antigravityCleanedTitle : tTraces.antigravityAlreadyCleanTitle,
        res.files_removed > 0 ? tTraces.antigravityCleanedText(res.files_removed, res.backup_path) : tTraces.antigravityAlreadyCleanText,
        res.files_removed > 0 ? (res.success ? "success" : "warning") : "info",
      );
    } catch (err) {
      onToast?.(tTraces.antigravityCleanErrTitle, humanizeErrorText(err), "error");
    } finally {
      setCleaningAg(false);
    }
  };

  const handleToggleSelfCheck = async (key: keyof PersonaSelfCheck, value: boolean) => {
    setUpdatingKey(key);
    try { setReport(await updatePersonaSelfCheck({ [key]: value })); }
    catch (err) { onToast?.(copy.toasts.settingsErrTitle, humanizeErrorText(err), "error"); }
    finally { setUpdatingKey(null); }
  };

  const handleEmergencyBackup = async () => {
    if (backingUp) return;
    setBackingUp(true);
    try {
      const res = await runBunkerBackupNow();
      onToast?.(copy.toasts.backupOkTitle, copy.toasts.backupOkText(res.snapshot.files_count), "success");
      onBackupCreated?.();
    } catch (err) {
      onToast?.(copy.toasts.backupErrTitle, humanizeErrorText(err), "error");
    } finally {
      setBackingUp(false);
    }
  };

  const effectiveHealthData = healthData ? { ...healthData, tunnelStatus: tunnelStatus ?? healthData.tunnelStatus ?? null } : null;
  const healthRows = effectiveHealthData ? buildAccountsHealthMatrix(effectiveHealthData) : [];
  const score = report?.score ?? 0;
  const arcColor = report?.level === "high" ? "var(--danger)" : report?.level === "medium" ? "var(--warn)" : "var(--brand)";
  const heroTitle = report ? `Риск\n${report.level === "high" ? "высокий" : report.level === "medium" ? "средний" : "низкий"}` : "Аккаунты\nи риск";

  return (
    <div className="za5-sec-root" data-testid="accounts-risk-v4-screen">
      <section className="za5-hero za5-ton is-nite za5-sec-hero za5-sec-hero--risk">
        <svg className="za5-arc" viewBox="0 0 270 270" aria-hidden="true">
          <g fill="none" strokeWidth="26" strokeLinecap="round" transform="rotate(-180 135 135)">
            <circle cx="135" cy="135" r="116" stroke="var(--bg-3)" strokeDasharray={`${ARC_MAX} 800`} />
            {score > 0 && (
              <circle cx="135" cy="135" r="116" stroke={arcColor} strokeDasharray={`${Math.min(100, score) / 100 * ARC_MAX} 800`} />
            )}
          </g>
        </svg>
        <span className="za5-arcn">{report ? report.score : "--"}</span>

        <div className="za5-sec-hero-in">
          <div className="za5-sec-head-body" style={{ maxWidth: 320 }}>
            <h1 className="za5-sec-title">{heroTitle}</h1>
            <p className="za5-sec-sub">Держите один IP и не платите через перекупщиков</p>
          </div>
        </div>
      </section>

      <div className="za5-sheet za5-sec-sheet">
        <Card title={tHealth.title} aside={<span className="zs-card__aside">{tHealth.aside}</span>} data-testid="accounts-health-matrix-card">
          {healthLoading && !healthData ? (
            <Skeleton variant="block" height={120} />
          ) : (
            <Rows>
              {healthRows.map((row) => {
                const badgeTone = row.status === "protected" ? "ok" : row.status === "attention" ? "warn" : "neutral";
                const isCleanBusy = row.actionKind === "clean_antigravity_cache" && cleaningAg;
                const cc = extractCountryCode(row.summary);
                return (
                  <li key={row.id} className="zs-row">
                    <AiMark provider={AI_MARK_BY_ECO[row.id]} size="md" />
                    <div className="zs-row__body">
                      <p className="zs-row__title za5-acc-title">
                        <span>{row.name}</span>
                        {cc && <Flag code={cc} size="sm" />}
                      </p>
                      <p className="zs-row__sub">{row.summary}</p>
                    </div>
                    <div className="zs-row__trail">
                      <Badge tone={badgeTone} icon={row.status === "attention" ? "alert" : undefined}>
                        {tHealth.statuses[row.status]}
                      </Badge>
                      <Button size="sm" variant="secondary" disabled={isCleanBusy} onClick={() => void handleHealthAction(row.actionKind)}>
                        {isCleanBusy ? tHealth.actions.cleaning_antigravity_cache : row.actionLabel}
                      </Button>
                    </div>
                  </li>
                );
              })}
            </Rows>
          )}
        </Card>

        <div data-tour="accounts-risk">
          <AccountsRiskSummaryCard
            report={report}
            loading={loading}
            backingUp={backingUp}
            hideRing
            onEmergencyBackup={() => void handleEmergencyBackup()}
            onFixTarget={onFixTarget}
            onNavigateToCleanRoom={onNavigateToCleanRoom}
            onNavigateToBunker={onNavigateToBunker}
          />
        </div>

        {report && (
          <Card title="Честно для себя" aside={<span className="zs-card__aside">Ответы остаются на компьютере</span>} data-testid="accounts-self-check-card">
            <Rows>
              {t.selfCheckItems.map((item) => {
                const checked = report.self_check[item.key];
                return (
                  <li key={item.key} className="zs-row">
                    <div className="zs-row__body">
                      <p className="zs-row__title zs-accounts-risk__check-title">{item.label}</p>
                      <p className="zs-row__sub">{item.weight}</p>
                    </div>
                    <div className="zs-row__trail">
                      <Switch
                        checked={checked}
                        disabled={updatingKey === item.key}
                        aria-label={item.label}
                        onChange={(next) => void handleToggleSelfCheck(item.key, next)}
                      />
                    </div>
                  </li>
                );
              })}
            </Rows>
          </Card>
        )}

        <div data-tour="accounts-traces">
          <AccountsTracesV4Card
            backup={backup}
            onToast={onToast}
            onNavigateToCleanRoom={onNavigateToCleanRoom}
            onProfileSwitched={onProfileSwitched}
            getExplainProps={resolvedExplainProps}
          />
        </div>

        <button type="button" className="zs-card za-press zs-accounts-risk__sos-btn" onClick={onNavigateToSos}>
          <span className="zs-row__icon zs-row__icon--warn" aria-hidden="true"><Icon name="alert" /></span>
          <span className="zs-row__body">
            <span className="zs-row__title zs-accounts-risk__sos-title">Пришла проверка личности или бан?</span>
            <span className="zs-row__sub zs-accounts-risk__sos-sub">План действий без потери переписок</span>
          </span>
          <Icon name="chev" className="zs-accounts-risk__sos-chev" />
        </button>
      </div>
    </div>
  );
}
