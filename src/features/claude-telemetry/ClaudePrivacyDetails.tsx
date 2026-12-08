import { useState } from "react";
import { Collapse, Icon } from "../../ui";
import type { ClaudeTelemetryStatus } from "../../utils/api/claudeTelemetry";

interface ClaudePrivacyDetailsProps {
  status: ClaudeTelemetryStatus;
}

const SAFE_ENV_KEYS = [
  "DISABLE_ERROR_REPORTING=1",
  "DISABLE_FEEDBACK_COMMAND=1",
  "DISABLE_BUG_COMMAND=1",
  "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY=1",
  "CLAUDE_CODE_ENABLE_TELEMETRY=0",
  "OTEL_METRICS_EXPORTER=none",
  "OTEL_LOGS_EXPORTER=none",
  "OTEL_TRACES_EXPORTER=none",
];

const STRICT_EXTRA_KEYS = [
  "DISABLE_TELEMETRY=1",
  "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
  "DO_NOT_TRACK=1",
];

const SAFE_NETWORK_HOSTS = [
  "*.ingest.sentry.io",
  "*.ingest.us.sentry.io",
  "*.ingest.de.sentry.io",
  "browser-intake-datadoghq.com",
  "http-intake.logs.datadoghq.com",
  "api.segment.io",
  "api.honeycomb.io",
];

const STRICT_NETWORK_HOSTS = [
  "statsig.anthropic.com",
  "statsigapi.net",
  "api.statsig.com",
  "featuregates.org",
];

export function ClaudePrivacyDetails({ status }: ClaudePrivacyDetailsProps) {
  const [techOpen, setTechOpen] = useState(false);
  const isStrict = status.profile === "strict";
  const envKeys = isStrict ? [...SAFE_ENV_KEYS, ...STRICT_EXTRA_KEYS] : SAFE_ENV_KEYS;
  const networkHosts = isStrict
    ? [...SAFE_NETWORK_HOSTS, ...STRICT_NETWORK_HOSTS]
    : SAFE_NETWORK_HOSTS;

  return (
    <div className="zs-claude-privacy__details" data-testid="claude-privacy-details">
      <div className="zs-claude-privacy__layer">
        <p className="zs-claude-privacy__layer-title">1. Настройки приложения и окружения</p>
        <p className="zs-claude-privacy__layer-text">
          Записываем параметры тишины в локальные настройки Claude и системное окружение, не затрагивая ваши правила, разрешения и подключённые инструменты. Выход из Заставы эти параметры не сбрасывает.
        </p>
        {status.unapplied_targets.length > 0 && (
          <p className="zs-claude-privacy__strict-note">
            Не удалось обновить (проверьте права доступа): {status.unapplied_targets.join(", ")}
          </p>
        )}
      </div>

      <div className="zs-claude-privacy__layer">
        <p className="zs-claude-privacy__layer-title">2. Claude Desktop</p>
        <p className="zs-claude-privacy__layer-text">
          {status.claude_desktop_detected
            ? "Claude Desktop найден на устройстве. Его встроенный режим разработки и фоновые трекеры защищены автоматически."
            : "Claude Desktop сейчас не найден, но при запуске его фоновые трекеры и встроенные инструменты будут защищены автоматически."}
        </p>
      </div>

      <div className="zs-claude-privacy__layer">
        <p className="zs-claude-privacy__layer-title">3. Сетевой щит без подмены сертификатов</p>
        <p className="zs-claude-privacy__layer-text">
          Тихо останавливает отправку телеметрии на внешние серверы аналитики без тревожных окон и вмешательства в шифрование.
        </p>
        <p className="zs-claude-privacy__note-ok">
          Основная работа с Claude и пользовательские интеграции с Sentry продолжают работать без ограничений.
        </p>
      </div>

      {status.stale_processes_count > 0 && (
        <p className="zs-claude-privacy__note-info">
          Обнаружены процессы, запущенные до применения настроек (
          {status.live_processes
            .filter((p) => p.needs_restart)
            .map((p) => `${p.name} (PID ${p.pid})`)
            .join(", ")}
          ). Перезапустите их, чтобы они подхватили новые параметры.
        </p>
      )}

      <div className="zs-claude-privacy__tech">
        <button
          type="button"
          className="za-disclosure"
          aria-expanded={techOpen}
          onClick={() => setTechOpen((prev) => !prev)}
        >
          <Icon name="chev" size={14} />
          Технические параметры
        </button>
        <Collapse open={techOpen}>
          <div className="zs-claude-privacy__tech-body">
            <p className="zs-claude-privacy__layer-text">Переменные окружения:</p>
            <div className="zs-claude-privacy__chips">
              {envKeys.map((item) => (
                <span key={item} className="zs-claude-privacy__chip">
                  {item}
                </span>
              ))}
            </div>
            <p className="zs-claude-privacy__layer-text">Блокируемые адреса телеметрии:</p>
            <div className="zs-claude-privacy__chips">
              {networkHosts.map((host) => (
                <span key={host} className="zs-claude-privacy__chip">
                  {host}
                </span>
              ))}
            </div>
          </div>
        </Collapse>
      </div>
    </div>
  );
}
