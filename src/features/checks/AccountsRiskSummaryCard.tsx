import { Banner, Button, Card, Icon, RiskRing, Skeleton, cx } from "../../ui";
import { bunkerCopy as copy } from "../../shared/copy/ru/bunker";
import type { PersonaRiskFixTarget, PersonaRiskLevel, PersonaRiskReport } from "../../types";
import { AntiKycWarningCard } from "../subscription/AntiKycWarningCard";
import "./checks.css";

export interface AccountsRiskSummaryCardProps {
  report: PersonaRiskReport | null;
  loading: boolean;
  backingUp: boolean;
  hideRing?: boolean;
  onEmergencyBackup: () => void;
  onFixTarget?: (target: PersonaRiskFixTarget) => void;
  onNavigateToCleanRoom?: (step?: number) => void;
  onNavigateToBunker?: () => void;
}

function ringToneForLevel(level: PersonaRiskLevel): "ok" | "warn" | "danger" {
  if (level === "high") return "danger";
  if (level === "medium") return "warn";
  return "ok";
}

function sanitizeRiskFactorLabel(raw: string): string {
  return raw
    .replace(/активный\s+cooldown/giu, "активная пауза после смены сети")
    .replace(/\bactive\s+cooldown\b/giu, "активная пауза после смены сети")
    .replace(/\bcooldown\b/giu, "пауза после смены сети");
}

/**
 * Герой-карточка оценки риска Persona DS v4:
 * - Кольцо оценки риска `.za-ring` (`RiskRing`) 0–100
 * - Экстренный High-Risk баннер (бэкап в Бункер + Чистая комната)
 * - Технические факторы риска с `+weight` и 1-click fix кнопками
 * - `AntiKycWarningCard` (§11.5 #21)
 */
export function AccountsRiskSummaryCard({
  report,
  loading,
  backingUp,
  hideRing = false,
  onEmergencyBackup,
  onFixTarget,
  onNavigateToCleanRoom,
  onNavigateToBunker,
}: AccountsRiskSummaryCardProps) {
  const t = copy.personaRisk;
  const activeFactors = report?.factors.filter((f) => f.active) ?? [];

  const handleOpenBunker = () => {
    if (onNavigateToBunker) {
      onNavigateToBunker();
      return;
    }
    if (onFixTarget) {
      onFixTarget("open_bunker");
    }
  };

  return (
    <Card data-testid="accounts-risk-summary-card">
      {loading && !report ? (
        <Skeleton variant="block" height={96} />
      ) : report ? (
        <>
          <div className="zs-accounts-risk__hero">
            {!hideRing && (
              <RiskRing
                score={report.score}
                tone={ringToneForLevel(report.level)}
                aria-label={copy.accounts.riskAriaLabel(report.score)}
              />
            )}
            <div className="zs-accounts-risk__hero-body">
              <div className="zs-accounts-risk__hero-head">
                <p className="zs-overline">{copy.accounts.riskOverline}</p>
              </div>
              <h2 className="za-hero__title">{t.levels[report.level]}</h2>
              <p className="za-lead">{t.levelHints[report.level]}</p>
            </div>
          </div>

          {report.level === "high" && (
            <Banner tone="danger" icon="alert" title="Нужна экстренная защита" className="zs-accounts-risk__gap">
              <p className="zs-t-body">{t.highRiskWarning}</p>
              <div className="zs-accounts-risk__actions">
                <Button
                  size="sm"
                  variant="primary"
                  icon="shield"
                  disabled={backingUp}
                  onClick={onEmergencyBackup}
                >
                  {t.highRiskBackupBtn}
                </Button>
                {onNavigateToCleanRoom && (
                  <Button
                    size="sm"
                    variant="secondary"
                    icon="arrow"
                    onClick={() => onNavigateToCleanRoom(1)}
                  >
                    {t.highRiskCleanRoomBtn}
                  </Button>
                )}
              </div>
            </Banner>
          )}

          <div className="zs-accounts-risk__gap">
            <p className="zs-t-caption zs-accounts-risk__label">{t.factorsTitle}</p>
            {activeFactors.length === 0 ? (
              <p className="zs-t-caption zs-accounts-risk__muted">{t.noActiveFactors}</p>
            ) : (
              <ul className="zs-accounts-risk__factors">
                {activeFactors.map((factor) => (
                  <li key={factor.id} className="zs-accounts-risk__factor">
                    <div className="zs-accounts-risk__factor-head">
                      <span
                        className={cx(
                          "zs-row__icon",
                          factor.weight >= 35 ? "zs-row__icon--danger" : "zs-row__icon--warn",
                        )}
                        aria-hidden="true"
                      >
                        <Icon name="alert" />
                      </span>
                      <div className="zs-accounts-risk__factor-body">
                        <p className="zs-accounts-risk__factor-title">{`${sanitizeRiskFactorLabel(factor.label)} (+${factor.weight})`}</p>
                        <p className="zs-accounts-risk__factor-detail">{factor.detail}</p>
                      </div>
                    </div>
                    {factor.fix_target && onFixTarget && (
                      <Button
                        size="sm"
                        variant="secondary"
                        onClick={() => onFixTarget(factor.fix_target!)}
                      >
                        {t.fixButtonLabels[factor.fix_target] ?? factor.fix_target}
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </>
      ) : null}

      <div className="zs-accounts-risk__warning">
        <AntiKycWarningCard embedded onNavigateToBunker={handleOpenBunker} />
      </div>
    </Card>
  );
}
