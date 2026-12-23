import { useState } from "react";
import type { SafeLogoutResult } from "../../types";
import { Badge, Button, Collapse, Icon } from "../../ui";
import { backup as copy } from "../../shared/copy/ru";
import type { ExplainTargetProps } from "../mascot";
import { openExternal } from "../../utils/opener";
import { formatCooldownDuration } from "./profileModel";

export interface SafeLogoutSummaryProps {
  result: SafeLogoutResult | null;
  onClose: () => void;
}

type SafeLogoutResultWithIdes = SafeLogoutResult & { running_ides?: string[] };

/** Компактная сводка охвата и 3-шаговая памятка мультиаккаунтинга Claude. */
export function ClaudeProfilesScopeNote({
  explainProps,
}: {
  explainProps?: ExplainTargetProps | { "data-explain": "claudeMultiAccount" };
}) {
  const [stepsOpen, setStepsOpen] = useState(false);
  const t = copy.profiles;

  return (
    <div
      className="zs-safe-logout-summary__browsers zs-backup__block"
      data-testid="claude-profiles-scope"
      {...explainProps}
    >
      <span className="zs-safe-logout-summary__browsers-label">{t.scopeTitle}</span>
      <div className="zs-safe-logout-summary__browser-list">
        {t.scopeBadges.map((label) => (
          <Badge key={label} tone={label.includes("Чистую комнату") ? "neutral" : "ok"}>
            {label}
          </Badge>
        ))}
      </div>
      <button
        type="button"
        className="za-disclosure"
        aria-expanded={stepsOpen}
        onClick={() => setStepsOpen((prev) => !prev)}
      >
        <Icon name="chev" size={14} />
        {t.scopeStepsTitle}
      </button>
      <Collapse open={stepsOpen}>
        <div className="zs-safe-logout-summary__browsers" style={{ paddingLeft: 0, paddingRight: 0 }}>
          {t.scopeSteps.map((step) => (
            <span key={step} className="zs-t-caption" style={{ color: "var(--ink-2)" }}>
              {step}
            </span>
          ))}
        </div>
      </Collapse>
    </div>
  );
}

/** Стойкий инлайн-блок результата безопасного выхода с Keychain/CLI, браузерами, IDE и переходом на claude.ai. */
export function SafeLogoutSummary({ result, onClose }: SafeLogoutSummaryProps) {
  if (!result) return null;

  const t = copy.profiles;
  const runningBrowsers = result.running_browsers ?? [];
  const runningIdes = (result as SafeLogoutResultWithIdes).running_ides ?? [];
  const clearedItems = result.cleared_items ?? [];
  const hasKeychain = clearedItems.some((item) => item.toLowerCase().includes("keychain"));
  const hasCli = clearedItems.some(
    (item) => item.includes(".claude") || item.includes(".config/claude"),
  );
  const cliBadges: string[] = [];
  if (hasKeychain) cliBadges.push("Keychain");
  if (hasCli) cliBadges.push("Claude Code CLI");

  return (
    <div className="zs-safe-logout-summary" role="status" aria-live="polite">
      <div className="zs-safe-logout-summary__head">
        <strong className="zs-safe-logout-summary__title">{t.safeLogoutSummaryTitle}</strong>
        <Button
          size="sm"
          variant="quiet"
          iconOnly
          icon="x"
          aria-label={t.safeLogoutSummaryClose}
          onClick={onClose}
        />
      </div>

      <p className="zs-safe-logout-summary__text">{t.safeLogoutSummaryText}</p>

      {cliBadges.length > 0 && (
        <div className="zs-safe-logout-summary__browsers" data-testid="safe-logout-cli-badges">
          <span className="zs-safe-logout-summary__browsers-label">{t.safeLogoutSummaryCliCleared}</span>
          <div className="zs-safe-logout-summary__browser-list">
            {cliBadges.map((item) => (
              <Badge key={item} tone="ok" icon="check">
                {item}
              </Badge>
            ))}
          </div>
        </div>
      )}

      {runningBrowsers.length > 0 && (
        <div className="zs-safe-logout-summary__browsers">
          <span className="zs-safe-logout-summary__browsers-label">{t.safeLogoutSummaryBrowsers}</span>
          <div className="zs-safe-logout-summary__browser-list">
            {runningBrowsers.map((browser) => (
              <Badge key={browser} tone="warn" icon="globe">
                {browser}
              </Badge>
            ))}
          </div>
        </div>
      )}

      {runningIdes.length > 0 && (
        <div className="zs-safe-logout-summary__browsers" data-testid="safe-logout-ides-warning">
          <span className="zs-safe-logout-summary__browsers-label">{t.safeLogoutSummaryIdes}</span>
          <div className="zs-safe-logout-summary__browser-list">
            {runningIdes.map((ide) => (
              <Badge key={ide} tone="warn" icon="term">
                {ide}
              </Badge>
            ))}
          </div>
        </div>
      )}

      <p className="zs-safe-logout-summary__cooldown">
        {t.safeLogoutSummaryCooldown(formatCooldownDuration(result.cooldown_secs))}
      </p>

      <div className="zs-safe-logout-summary__actions">
        <Button
          size="sm"
          variant="primary"
          icon="globe"
          onClick={() => void openExternal("https://claude.ai")}
        >
          {t.safeLogoutSummaryOpenClaude}
        </Button>
        <Button size="sm" variant="quiet" onClick={onClose}>
          {t.safeLogoutSummaryClose}
        </Button>
      </div>
    </div>
  );
}
