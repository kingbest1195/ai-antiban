import { useCallback, useEffect, useState } from "react";
import { Badge, Banner, Button, Card, Segmented, Switch } from "../../ui";
import type { BadgeTone } from "../../ui";
import { ErrorDetailsSpoiler, humanizeAppError } from "../../shared/errors";
import type { HumanizedError } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import {
  getClaudeTelemetryStatus,
  setClaudeTelemetryProfile,
  toggleClaudeTelemetry,
} from "../../utils/api/claudeTelemetry";
import type {
  ClaudePrivacyVerificationStatus,
  ClaudeTelemetryProfile,
  ClaudeTelemetryStatus,
} from "../../utils/api/claudeTelemetry";
import { ClaudePrivacyDetails } from "./ClaudePrivacyDetails";
import "./claudePrivacy.css";

export interface ClaudePrivacyCardProps {
  compact?: boolean;
  initialStatus?: ClaudeTelemetryStatus | null;
  onToast?: ShowToast;
}

const DEFAULT_STATUS: ClaudeTelemetryStatus = {
  profile: "off",
  verification: "off",
  applied_at_unix: null,
  strict_mode: false,
  include_shell_env: true,
  gateway_shield_active: false,
  telemetry_blocked_count: 0,
  settings_files: [],
  unapplied_targets: [],
  claude_desktop_detected: false,
  claude_desktop_dirs: [],
  claude_desktop_config_exists: false,
  live_processes: [],
  stale_processes_count: 0,
};

export function claudePrivacyBadgeOf(
  verification: ClaudePrivacyVerificationStatus,
): { label: string; tone: BadgeTone } {
  switch (verification) {
    case "protected":
      return { label: "Выключена (защищено)", tone: "ok" };
    case "partial_restart_needed":
      return { label: "Частично — перезапустите открытый Claude/терминал", tone: "warn" };
    case "partial_config_only":
      return { label: "Частично — включите шлюз Zastava для сетевого щита", tone: "warn" };
    case "off":
    default:
      return { label: "Включена", tone: "neutral" };
  }
}

export function ClaudePrivacyCard({
  compact = false,
  initialStatus = null,
  onToast,
}: ClaudePrivacyCardProps) {
  const [status, setStatus] = useState<ClaudeTelemetryStatus>(initialStatus ?? DEFAULT_STATUS);
  const [busy, setBusy] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [actionError, setActionError] = useState<HumanizedError | null>(null);

  const refresh = useCallback(async () => {
    try {
      const next = await getClaudeTelemetryStatus();
      setStatus(next);
    } catch {
      // Фоновое обновление карточки не поднимает модальную ошибку при старте.
    }
  }, []);

  useEffect(() => {
    if (!initialStatus) {
      void refresh();
    }
  }, [initialStatus, refresh]);

  const active = status.profile !== "off";
  const badge = claudePrivacyBadgeOf(status.verification);

  const handleToggle = async (nextEnabled: boolean) => {
    if (busy) return;
    setBusy(true);
    setActionError(null);
    try {
      const next = await toggleClaudeTelemetry(nextEnabled);
      setStatus(next);
      onToast?.(
        nextEnabled ? "Телеметрия Claude отключена" : "Настройки телеметрии Claude возвращены",
        nextEnabled
          ? next.profile === "strict"
            ? "Включён режим «Максимальная тишина»."
            : "Включён безопасный режим без влияния на Remote Control и кэш."
          : "Возвращены ваши прежние параметры.",
        "success",
      );
    } catch (err) {
      const human = humanizeAppError(err);
      setActionError(human);
      onToast?.(human.title, human.description, "error");
    } finally {
      setBusy(false);
    }
  };

  const handleProfileChange = async (nextProfile: "safe" | "strict") => {
    if (busy) return;
    setBusy(true);
    setActionError(null);
    try {
      const next = await setClaudeTelemetryProfile(nextProfile);
      setStatus(next);
    } catch (err) {
      const human = humanizeAppError(err);
      setActionError(human);
      onToast?.(human.title, human.description, "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card className="zs-claude-privacy" data-testid="claude-privacy-card">
      <div className="zs-claude-privacy__head">
        <div className="zs-claude-privacy__title-wrap">
          <div className="zs-claude-privacy__title-row">
            <h3 className="zs-claude-privacy__title">Телеметрия Claude</h3>
            <Badge tone={badge.tone}>{badge.label}</Badge>
          </div>
          <p className="zs-claude-privacy__sub">
            {active
              ? status.profile === "strict"
                ? "Профиль «Максимальная тишина» — блокируются и метрики, и флаги фич."
                : "Профиль «Безопасная тишина» — Remote Control, 1ч кэш и Sentry MCP работают."
              : "Отключите отправку отчётов об ошибках, опросов и OpenTelemetry в 1 клик."}
          </p>
        </div>
        <Switch
          checked={active}
          disabled={busy}
          onChange={(checked) => void handleToggle(checked)}
          aria-label="Телеметрия Claude"
        />
      </div>

      {actionError && (
        <Banner tone="danger" title={actionError.title}>
          <p>{actionError.description}</p>
          <ErrorDetailsSpoiler rawDetail={actionError.rawDetail} title={actionError.title} />
        </Banner>
      )}

      {(!compact || active) && (
        <div className="zs-claude-privacy__controls">
          <Segmented<"safe" | "strict">
            aria-label="Профиль тишины Claude"
            value={status.profile === "strict" || (!active && status.strict_mode) ? "strict" : "safe"}
            onChange={(val: ClaudeTelemetryProfile) => {
              if (val === "safe" || val === "strict") {
                void handleProfileChange(val);
              }
            }}
            options={[
              { value: "safe", label: "Безопасная тишина" },
              { value: "strict", label: "Максимальная тишина (Strict)" },
            ]}
          />
          <div className="zs-claude-privacy__meta">
            <span>Заблокировано запросов: {status.telemetry_blocked_count}</span>
            <Button
              size="sm"
              variant="quiet"
              onClick={() => setDetailsOpen((prev) => !prev)}
            >
              {detailsOpen ? "Скрыть детали" : "Что именно отключено"}
            </Button>
          </div>
        </div>
      )}

      {compact && !active && (
        <div className="zs-claude-privacy__controls">
          <span className="zs-claude-privacy__meta">Заблокировано запросов: {status.telemetry_blocked_count}</span>
          <Button size="sm" variant="quiet" onClick={() => setDetailsOpen((prev) => !prev)}>
            {detailsOpen ? "Скрыть детали" : "Что именно отключено"}
          </Button>
        </div>
      )}

      {(status.profile === "strict" || (!active && status.strict_mode)) && (
        <p className="zs-claude-privacy__strict-note">
          Полностью отключает метрики Anthropic (event_logging), но может отключить Remote Control, 1-часовой кэш промптов и автообновление CLI.
        </p>
      )}

      {detailsOpen && <ClaudePrivacyDetails status={status} />}
    </Card>
  );
}
