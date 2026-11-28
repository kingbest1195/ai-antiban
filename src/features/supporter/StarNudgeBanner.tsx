import { useState } from "react";
import { Button } from "../../ui";
import { openExternal } from "../../utils/opener";
import { dismissStarPrompt, type V33State } from "../../utils/api/supporter";
import "./supporter.css";

export const GITHUB_REPO_URL = "https://github.com/kingbest1195/ai-antiban";

export interface StarNudgeBannerProps {
  visible: boolean;
  /** Антикризисный предохранитель: в красном / тревожном состоянии баннер никогда не показывается. */
  isCrisis?: boolean;
  onDismiss?: (nextState: V33State) => void;
}

export function StarNudgeBanner({ visible, isCrisis = false, onDismiss }: StarNudgeBannerProps) {
  const [busy, setBusy] = useState(false);

  if (!visible || isCrisis) {
    return null;
  }

  async function persistDismiss() {
    if (busy) return;
    setBusy(true);
    try {
      const next = await dismissStarPrompt();
      onDismiss?.(next);
    } catch {
      onDismiss?.({
        star_prompt_dismissed: true,
        ai_dna_hide_vpn: false,
        supporter: null,
      });
    } finally {
      setBusy(false);
    }
  }

  async function handleStarClick() {
    await persistDismiss();
    await openExternal(GITHUB_REPO_URL);
  }

  return (
    <aside className="zs-star-nudge" role="region" aria-label="Поставить звезду на GitHub">
      <div className="zs-star-nudge__copy">
        <span className="zs-t-heading">Застава бережёт ваши ИИ-аккаунты</span>
        <span className="zs-t-caption" style={{ color: "var(--ink-2)" }}>
          Если всё работает спокойно, поддержите проект звездой на GitHub — это помогает другим найти защиту.
        </span>
      </div>
      <div className="zs-star-nudge__actions">
        <Button variant="secondary" size="sm" onClick={handleStarClick} disabled={busy}>
          Поставить звезду ★
        </Button>
        <Button variant="quiet" size="sm" aria-label="Скрыть предложение" onClick={persistDismiss} disabled={busy}>
          Не сейчас
        </Button>
      </div>
    </aside>
  );
}
