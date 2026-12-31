import { useCallback, useEffect, useState } from "react";
import { Badge, Banner, Button, Card, Collapse, Icon, Segmented, Switch, cx } from "../../ui";
import { ErrorDetailsSpoiler, humanizeAppError } from "../../shared/errors";
import type { HumanizedError } from "../../shared/errors";
import type { ShowToast } from "../../shared/hooks";
import type { ExplainKey } from "../../shared/copy/ru/exTexts";
import type { ExplainTargetProps } from "../mascot";
import {
  getClaudeTelemetryStatus,
  restartClaudeDesktop,
  setClaudeTelemetryProfile,
  toggleClaudeTelemetry,
} from "../../utils/api/claudeTelemetry";
import type {
  ClaudeTelemetryProfile,
  ClaudeTelemetryStatus,
} from "../../utils/api/claudeTelemetry";
import { claudePrivacyBadgeOf } from "./ClaudePrivacyCard";
import { ClaudePrivacyDetails } from "./ClaudePrivacyDetails";
import "./claudePrivacy.css";

export interface ClaudePrivacyV4CardProps {
  initialStatus?: ClaudeTelemetryStatus | null;
  onStatusChange?: (status: ClaudeTelemetryStatus) => void;
  toggleRequest?: number;
  onToast?: ShowToast;
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps;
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

function explainPropsFor(
  key: ExplainKey,
  getExplainProps?: (key: ExplainKey) => ExplainTargetProps,
): ExplainTargetProps | { "data-explain": ExplainKey } {
  return getExplainProps ? getExplainProps(key) : { "data-explain": key };
}

/**
 * Карточка «Тишина Claude» DS v4 (Batch 3 Proof-of-Privacy):
 * 1-клик Safe, опциональный Strict с предупреждением о Remote Control / 1ч кэше,
 * счётчик `telemetry_blocked_count`, статус верификации и `.za-collapse` деталей.
 */
export function ClaudePrivacyV4Card({
  initialStatus = null,
  onStatusChange,
  toggleRequest = 0,
  onToast,
  getExplainProps,
}: ClaudePrivacyV4CardProps) {
  const [status, setStatus] = useState<ClaudeTelemetryStatus>(initialStatus ?? DEFAULT_STATUS);
  const [busy, setBusy] = useState(false);
  const [restartingDesktop, setRestartingDesktop] = useState(false);
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [restartHintDismissed, setRestartHintDismissed] = useState(false);
  const [actionError, setActionError] = useState<HumanizedError | null>(null);

  const refresh = useCallback(async () => {
    try {
      const next = await getClaudeTelemetryStatus();
      setStatus(next);
      onStatusChange?.(next);
    } catch {
      // Фоновое обновление не блокирует экран.
    }
  }, [onStatusChange]);

  useEffect(() => {
    if (!initialStatus) {
      void refresh();
    }
  }, [initialStatus, refresh]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void refresh();
    }, 5_000);
    const onFocus = () => {
      void refresh();
    };
    window.addEventListener("focus", onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [refresh]);

  const active = status.profile !== "off";
  const isStrictSelected = status.profile === "strict" || (!active && status.strict_mode);
  const rawBadge = claudePrivacyBadgeOf(status.verification);
  const badge = status.verification === "off"
    ? { label: "Выключена", tone: "neutral" as const }
    : status.verification === "protected"
      ? { label: "Включена (защищено)", tone: "ok" as const }
      : rawBadge;
  const needsRestartBanner =
    !restartHintDismissed &&
    (status.verification === "partial_restart_needed" || status.stale_processes_count > 0);

  const handleToggle = async (nextEnabled: boolean) => {
    if (busy) return;
    setBusy(true);
    setActionError(null);
    try {
      const next = await toggleClaudeTelemetry(nextEnabled);
      setStatus(next);
      onStatusChange?.(next);
      setRestartHintDismissed(false);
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

  useEffect(() => {
    if (toggleRequest > 0) {
      void handleToggle(status.profile === "off");
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [toggleRequest]);

  const handleProfileChange = async (nextProfile: "safe" | "strict") => {
    if (busy) return;
    setBusy(true);
    setActionError(null);
    try {
      const next = await setClaudeTelemetryProfile(nextProfile);
      setStatus(next);
      onStatusChange?.(next);
      setRestartHintDismissed(false);
    } catch (err) {
      const human = humanizeAppError(err);
      setActionError(human);
      onToast?.(human.title, human.description, "error");
    } finally {
      setBusy(false);
    }
  };

  const handleRestartDesktop = async () => {
    if (busy || restartingDesktop) return;
    setRestartingDesktop(true);
    setActionError(null);
    try {
      await restartClaudeDesktop();
      await refresh();
      onToast?.(
        "Claude Desktop перезапущен",
        "Новые настройки тишины и защиты уже применены.",
        "success",
      );
    } catch (err) {
      const human = humanizeAppError(err);
      setActionError(human);
      onToast?.(human.title, human.description, "error");
    } finally {
      setRestartingDesktop(false);
    }
  };

  const lineCountLabel = isStrictSelected ? "11 параметров" : "8 параметров";

  return (
    <>
      {needsRestartBanner && (
        <Banner
          tone="warn"
          icon="refresh"
          title="Перезапустите открытые окна Claude"
          action={
            <div className="zs-claude-v4__banner-actions">
              <Button
                size="sm"
                variant="primary"
                disabled={busy || restartingDesktop}
                onClick={() => void handleRestartDesktop()}
                {...explainPropsFor("restart", getExplainProps)}
              >
                {restartingDesktop ? "Перезапускаем…" : "Перезапустить Claude Desktop"}
              </Button>
              <Button size="sm" variant="secondary" disabled={restartingDesktop} onClick={() => void refresh()}>
                Проверить снова
              </Button>
              <Button size="sm" variant="quiet" onClick={() => setRestartHintDismissed(true)}>
                Понятно
              </Button>
            </div>
          }
        >
          <p className="zs-claude-v4__banner-line">
            {status.stale_processes_count > 0
              ? `Обнаружено запущенных процессов до применения настроек: ${status.stale_processes_count}.`
              : "Новые настройки подхватятся сразу после перезапуска."}
          </p>
          <p className="zs-claude-v4__banner-note">
            Если Claude Code запущен в терминале — просто перезапустите окно терминала.
          </p>
        </Banner>
      )}

      <Card className="zs-claude-privacy" data-testid="claude-privacy-v4-card">
        <div className="zs-claude-privacy__head">
          <div className="zs-claude-privacy__title-wrap">
            <div className="zs-claude-privacy__title-row">
              <h3 className="zs-claude-privacy__title">Тишина Claude</h3>
              <Badge tone={badge.tone}>{badge.label}</Badge>
            </div>
            <p className="zs-claude-privacy__sub">
              {active
                ? isStrictSelected
                  ? "Максимальная тишина: отключены телеметрия, отчёты, опросы и фоновые проверки."
                  : "Телеметрия и отчёты отключены; Remote Control и 1-часовой кэш работают как раньше."
                : "Сейчас Claude может отправлять телеметрию, отчёты об ошибках и опросы."}
            </p>
          </div>
          <div className="zs-claude-privacy__switch" {...explainPropsFor("silence", getExplainProps)}>
            <Switch
              checked={active}
              disabled={busy}
              onChange={(checked) => void handleToggle(checked)}
              aria-label="Тишина Claude"
            />
          </div>
        </div>

        {actionError && (
          <Banner tone="danger" title={actionError.title}>
            <p>{actionError.description}</p>
            <ErrorDetailsSpoiler rawDetail={actionError.rawDetail} title={actionError.title} />
          </Banner>
        )}

        <div className="zs-claude-v4__body">
          <div className="zs-claude-v4__seg-wrap">
            <Segmented<"safe" | "strict">
              aria-label="Режим тишины Claude"
              value={isStrictSelected ? "strict" : "safe"}
              onChange={(val: ClaudeTelemetryProfile) => {
                if (val === "safe" || val === "strict") {
                  void handleProfileChange(val);
                }
              }}
              getExplainProps={getExplainProps}
              options={[
                { value: "safe", label: "Безопасный (рекомендуем)" },
                { value: "strict", label: "Максимальный", explainKey: "strict" },
              ]}
            />
          </div>

          <p className={cx("za-lead", isStrictSelected && "zs-claude-v4__strict-lead")}>
            {isStrictSelected
              ? "Дополнительно выключает фоновый трафик и служебную аналитику. Может перестать работать Remote Control, кэш промптов станет 5-минутным, а автообновление остановится."
              : "Выключает отчёты об ошибках, опросы и сбор статистики. Remote Control, 1-часовой кэш промптов и интеграция с Sentry работают как раньше."}
          </p>

          <div className="zs-claude-privacy__meta">
            <span>Заблокировано запросов: {status.telemetry_blocked_count}</span>
            <button
              type="button"
              className="za-disclosure"
              aria-expanded={detailsOpen}
              onClick={() => setDetailsOpen((prev) => !prev)}
            >
              <Icon name="chev" size={14} />
              {detailsOpen ? "Скрыть детали" : "Что именно отключено"}
            </button>
          </div>

          <Collapse open={detailsOpen}>
            <div className="za-changes">
              <div className="za-change">
                <Icon name="term" size={15} />
                <span>
                  <b>Настройки Claude.</b> Аккуратно добавляем {lineCountLabel} тишины в файл настроек, не трогая ваши правила, разрешения и подключённые инструменты.
                </span>
              </div>
              <div className="za-change">
                <Icon name="shield" size={15} />
                <span>
                  <b>Адреса отчётов.</b> Закрываем внешние серверы сбора статистики без подмены сертификатов. Сам Claude работает как обычно.
                </span>
              </div>
            </div>
            <ClaudePrivacyDetails status={status} />
          </Collapse>
        </div>
      </Card>
    </>
  );
}
