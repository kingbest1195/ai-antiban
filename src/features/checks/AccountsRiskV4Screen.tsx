import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Card, Icon, Rows, Skeleton, cx } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { ClaudeBackup, ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { PersonaRiskFixTarget, PersonaRiskReport, PersonaSelfCheck } from "../../types";
import type { TunnelStatusDto } from "../../types/tunnel";
import {
  fetchAppState,
  getCoverageSnapshot,
  getOsTimezoneSyncStatus,
  getRoutesSnapshot,
  getTunnelStatus,
  listCleanProfiles,
  listClaudeProfiles,
} from "../../utils/api";
import { getClaudeTelemetryStatus } from "../../utils/api/claudeTelemetry";
import { runBunkerBackupNow } from "../../utils/api/bunker";
import {
  cleanAntigravityAuthCache,
  getPersonaRiskReport,
  updatePersonaSelfCheck,
} from "../../utils/api/sos";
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

const OPENAI_SPOKES = [0, 60, 120, 180, 240, 300] as const;

function EcosystemGlyph({ id }: { id: AiEcosystemId }) {
  if (id === "claude") {
    return (
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" aria-hidden="true">
        <path d="M12 3v18M5.6 5.6l12.8 12.8M3 12h18M18.4 5.6 5.6 18.4" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
      </svg>
    );
  }
  if (id === "openai") {
    return (
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" aria-hidden="true">
        {OPENAI_SPOKES.map((angle) => (
          <path
            key={angle}
            d="M10.4 9.2V5.5a3.6 3.6 0 0 1 6.5 1.8"
            stroke="currentColor"
            strokeWidth="1.8"
            strokeLinecap="round"
            strokeLinejoin="round"
            transform={angle === 0 ? undefined : `rotate(${angle} 12 12)`}
          />
        ))}
      </svg>
    );
  }
  if (id === "gemini_antigravity") {
    return (
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" aria-hidden="true">
        <path d="M12 2.5C12.9 8.2 15.8 11.1 21.5 12C15.8 12.9 12.9 15.8 12 21.5C11.1 15.8 8.2 12.9 2.5 12C8.2 11.1 11.1 8.2 12 2.5Z" fill="currentColor" />
      </svg>
    );
  }
  return <Icon name="term" />;
}

const okValue = <T,>(r: PromiseSettledResult<T>): T | null => (r.status === "fulfilled" ? r.value : null);

/**
 * Экран «Аккаунты и риск» DS v4:
 * - Живая матрица «Здоровье всех ИИ-аккаунтов» (Claude, ChatGPT / OpenAI, Gemini / Antigravity, Codex / Cursor)
 * - Кольцо оценки риска `.za-ring` (`RiskRing`) + High-Risk баннер + технические факторы `+weight` + `AntiKycWarningCard`
 * - Интерактивный чек-лист «Честно для себя» (`.za-check` / `.za-check--on`)
 * - Очистка локальных следов Claude/ChatGPT/Antigravity + переход в Чистую комнату + безопасный выход
 */
export function AccountsRiskV4Screen({
  initialReport = null,
  initialHealthData = null,
  tunnelStatus = null,
  backup,
  visible = true,
  refreshKey = 0,
  onToast,
  onFixTarget,
  onNavigateToCleanRoom,
  onNavigateToConnect,
  onNavigateToClaude,
  onNavigateToBunker,
  onNavigateToSos,
  onBackupCreated,
  onProfileSwitched,
  getExplainProps,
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
    try {
      const next = await getPersonaRiskReport();
      setReport(next);
    } catch (err) {
      onToast?.(copy.loadError, humanizeErrorText(err), "error");
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  const loadHealth = useCallback(async () => {
    setHealthLoading(true);
    try {
      const [stateR, routesR, covR, cleanR, claudeProfR, tzR, claudeTelR, tunnelR] = await Promise.allSettled([
        fetchAppState(),
        getRoutesSnapshot(),
        getCoverageSnapshot(),
        listCleanProfiles(),
        listClaudeProfiles(),
        getOsTimezoneSyncStatus(),
        getClaudeTelemetryStatus(),
        getTunnelStatus(),
      ]);
      setHealthData({
        state: okValue(stateR),
        routesSnapshot: okValue(routesR),
        coverage: okValue(covR),
        cleanRooms: okValue(cleanR),
        claudeProfiles: okValue(claudeProfR),
        osTz: okValue(tzR),
        claudeTelemetry: okValue(claudeTelR),
        tunnelStatus: tunnelStatus ?? okValue(tunnelR),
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
        res.files_removed > 0
          ? tTraces.antigravityCleanedText(res.files_removed, res.backup_path)
          : tTraces.antigravityAlreadyCleanText,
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
    try {
      const updated = await updatePersonaSelfCheck({ [key]: value });
      setReport(updated);
    } catch (err) {
      onToast?.(copy.toasts.settingsErrTitle, humanizeErrorText(err), "error");
    } finally {
      setUpdatingKey(null);
    }
  };

  const handleEmergencyBackup = async () => {
    if (backingUp) return;
    setBackingUp(true);
    try {
      const res = await runBunkerBackupNow();
      onToast?.(
        copy.toasts.backupOkTitle,
        copy.toasts.backupOkText(res.snapshot.files_count),
        "success",
      );
      onBackupCreated?.();
    } catch (err) {
      onToast?.(copy.toasts.backupErrTitle, humanizeErrorText(err), "error");
    } finally {
      setBackingUp(false);
    }
  };

  const effectiveHealthData = healthData
    ? { ...healthData, tunnelStatus: tunnelStatus ?? healthData.tunnelStatus ?? null }
    : null;
  const healthRows = effectiveHealthData ? buildAccountsHealthMatrix(effectiveHealthData) : [];

  return (
    <div className="za-page" data-testid="accounts-risk-v4-screen">
      <Card
        title={tHealth.title}
        aside={<span className="zs-card__aside">{tHealth.aside}</span>}
        data-testid="accounts-health-matrix-card"
      >
        {healthLoading && !healthData ? (
          <Skeleton variant="block" height={120} />
        ) : (
          <Rows>
            {healthRows.map((row) => {
              const iconTone = row.status === "protected" ? "zs-row__icon--ok" : row.status === "attention" ? "zs-row__icon--warn" : undefined;
              const badgeTone = row.status === "protected" ? "ok" : row.status === "attention" ? "warn" : "neutral";
              const isCleanBusy = row.actionKind === "clean_antigravity_cache" && cleaningAg;
              return (
                <li key={row.id} className="zs-row">
                  <span className={cx("zs-row__icon", iconTone)} aria-hidden="true">
                    <EcosystemGlyph id={row.id} />
                  </span>
                  <div className="zs-row__body">
                    <p className="zs-row__title">{row.name}</p>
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
          onEmergencyBackup={() => void handleEmergencyBackup()}
          onFixTarget={onFixTarget}
          onNavigateToCleanRoom={onNavigateToCleanRoom}
          onNavigateToBunker={onNavigateToBunker}
        />
      </div>

      {report && (
        <Card
          title="Честно для себя"
          aside={<span className="zs-card__aside">Ответы остаются на компьютере</span>}
          data-testid="accounts-self-check-card"
        >
          <div>
            {t.selfCheckItems.map((item) => {
              const checked = report.self_check[item.key];
              return (
                <label
                  key={item.key}
                  className={cx("za-check", checked && "za-check--on")}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={updatingKey === item.key}
                    onChange={(e) => void handleToggleSelfCheck(item.key, e.target.checked)}
                  />
                  <span className="za-box" aria-hidden="true">
                    <Icon name="check" className="zi" />
                  </span>
                  <span className="zs-row__title zs-accounts-risk__check-title">{item.label}</span>
                  <span className="za-pts">{item.weight}</span>
                </label>
              );
            })}
          </div>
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

      <button
        type="button"
        className="zs-card za-press zs-accounts-risk__sos-btn"
        onClick={onNavigateToSos}
      >
        <span className="zs-row__icon zs-row__icon--warn" aria-hidden="true">
          <Icon name="alert" />
        </span>
        <span className="zs-row__body">
          <span className="zs-row__title zs-accounts-risk__sos-title">
            Пришла проверка личности или бан?
          </span>
          <span className="zs-row__sub zs-accounts-risk__sos-sub">
            План действий без потери переписок
          </span>
        </span>
        <Icon name="chev" className="zs-accounts-risk__sos-chev" />
      </button>
    </div>
  );
}
