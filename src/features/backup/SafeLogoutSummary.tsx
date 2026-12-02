import type { SafeLogoutResult } from "../../types";
import { Badge, Button } from "../../ui";
import { backup as copy } from "../../shared/copy/ru";
import { openExternal } from "../../utils/opener";
import { formatCooldownDuration } from "./profileModel";

export interface SafeLogoutSummaryProps {
  result: SafeLogoutResult | null;
  onClose: () => void;
}

/** Стойкий инлайн-блок результата безопасного выхода с открытыми браузерами и переходом на claude.ai. */
export function SafeLogoutSummary({ result, onClose }: SafeLogoutSummaryProps) {
  if (!result) return null;

  const t = copy.profiles;
  const runningBrowsers = result.running_browsers ?? [];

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
