import { useCallback, useEffect, useState } from "react";
import { Card, Icon, cx } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { ClaudeBackup, ShowToast } from "../../shared/hooks";
import { humanizeErrorText } from "../../shared/errors";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { PersonaRiskFixTarget, PersonaRiskReport, PersonaSelfCheck } from "../../types";
import { runBunkerBackupNow } from "../../utils/api/bunker";
import { getPersonaRiskReport, updatePersonaSelfCheck } from "../../utils/api/sos";
import type { ExplainTargetProps } from "../mascot";
import { useShellV4Explain } from "../shell-v4";
import { AccountsRiskSummaryCard } from "./AccountsRiskSummaryCard";
import { AccountsTracesV4Card } from "./AccountsTracesV4Card";
import "./checks.css";

export interface AccountsRiskV4ScreenProps {
  initialReport?: PersonaRiskReport | null;
  backup?: ClaudeBackup;
  visible?: boolean;
  refreshKey?: number;
  onToast?: ShowToast;
  onFixTarget?: (target: PersonaRiskFixTarget) => void;
  onNavigateToCleanRoom?: (step?: number) => void;
  onNavigateToBunker?: () => void;
  onNavigateToSos?: () => void;
  onBackupCreated?: () => void;
  onProfileSwitched?: (profileName: string, pinnedIp?: string | null) => Promise<unknown> | void;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
}

/**
 * Экран «Аккаунты и риск» DS v4:
 * - Кольцо оценки риска `.za-ring` (`RiskRing`) + High-Risk баннер + технические факторы `+weight` + `AntiKycWarningCard`
 * - Интерактивный чек-лист «Честно для себя» (`.za-check` / `.za-check--on`)
 * - Очистка локальных следов Claude/ChatGPT Desktop и безопасный выход (`SafeLogoutSummary`)
 * - Быстрый переход в «Помощь при бане»
 */
export function AccountsRiskV4Screen({
  initialReport = null,
  backup,
  visible = true,
  refreshKey = 0,
  onToast,
  onFixTarget,
  onNavigateToCleanRoom,
  onNavigateToBunker,
  onNavigateToSos,
  onBackupCreated,
  onProfileSwitched,
  getExplainProps,
}: AccountsRiskV4ScreenProps) {
  const shellExplain = useShellV4Explain();
  const resolvedExplainProps = getExplainProps ?? shellExplain?.getExplainProps;
  const t = copy.personaRisk;
  const [report, setReport] = useState<PersonaRiskReport | null>(initialReport);
  const [loading, setLoading] = useState(!initialReport);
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

  useEffect(() => {
    if (!visible || initialReport) return;
    void loadReport();
  }, [visible, refreshKey, initialReport, loadReport]);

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

  return (
    <div className="za-page" data-testid="accounts-risk-v4-screen">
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
