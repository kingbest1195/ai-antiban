import { useCallback, useEffect, useState, type CSSProperties } from "react";
import { Badge, Banner, Button, Card, Icon } from "../../ui";
import type { BadgeTone, IconName } from "../../ui";
import { scanClaudeHiddenTrackers } from "../../utils/api/claudeTelemetry";
import type {
  ClaudeHiddenRadarReport,
  HiddenModuleFinding,
} from "../../utils/api/claudeTelemetry";

export interface ClaudeHiddenRadarCardProps {
  initialReport?: ClaudeHiddenRadarReport | null;
}

const REASON_LABELS: Record<string, string> = {
  known_tracker: "Известный трекер",
  suspicious_encrypted_payload: "Скрытый зашифрованный модуль",
  suspicious_wasm_module: "WASM-модуль",
  new_module_after_update: "Новый модуль после обновления",
};

const STYLES: Record<string, CSSProperties> = {
  card: { display: "flex", flexDirection: "column", gap: "var(--space-3)" },
  head: { display: "flex", alignItems: "flex-start", justifyContent: "space-between", flexWrap: "wrap", gap: "var(--space-2)" },
  titleWrap: { display: "flex", flexDirection: "column", gap: "var(--space-1)", minWidth: 0, flex: "1 1 220px" },
  titleRow: { display: "flex", alignItems: "center", flexWrap: "wrap", gap: "var(--space-2)" },
  title: { margin: 0, color: "var(--ink)", fontSize: "15px", fontWeight: 600, lineHeight: "20px" },
  lead: { margin: 0, color: "var(--ink-2)", fontSize: "12px", lineHeight: "18px" },
  meta: { display: "flex", alignItems: "center", flexWrap: "wrap", gap: "var(--space-2)", color: "var(--ink-3)", fontSize: "12px", lineHeight: "16px" },
  list: { display: "flex", flexDirection: "column", gap: "var(--space-2)" },
  row: { display: "flex", flexDirection: "column", gap: "var(--space-1)", padding: "var(--space-2) var(--space-3)", borderRadius: "var(--radius-md)", background: "var(--bg-2)" },
  rowTop: { display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "var(--space-2)" },
  rowLabel: { color: "var(--ink)", fontSize: "13px", fontWeight: 600, lineHeight: "18px" },
  rowPath: { color: "var(--ink-2)", fontFamily: "var(--font-mono)", fontSize: "12px", lineHeight: "16px", wordBreak: "break-all" },
  rowMeta: { display: "flex", flexWrap: "wrap", gap: "var(--space-2)", color: "var(--ink-3)", fontFamily: "var(--font-mono)", fontSize: "12px", lineHeight: "16px", fontVariantNumeric: "tabular-nums" },
  sectionLabel: { margin: 0, color: "var(--ink-3)", fontSize: "12px", fontWeight: 600, lineHeight: "16px" },
  grid: { display: "grid", gridTemplateColumns: "repeat(2, minmax(0, 1fr))", gap: "var(--space-2)" },
  tile: { display: "flex", alignItems: "flex-start", gap: "var(--space-2)", padding: "var(--space-2) var(--space-3)", borderRadius: "var(--radius-md)", background: "var(--bg-2)", minWidth: 0 },
  tileBody: { display: "flex", flexDirection: "column", gap: "2px", minWidth: 0 },
  tileTitle: { color: "var(--ink)", fontSize: "12px", fontWeight: 500, lineHeight: "16px" },
  tileDetail: { color: "var(--ink-3)", fontFamily: "var(--font-mono)", fontSize: "12px", lineHeight: "16px", wordBreak: "break-word" },
  tileOkIcon: { color: "var(--brand-text)", flex: "none", marginTop: "1px" },
  tileWarnIcon: { color: "var(--warn-text)", flex: "none", marginTop: "1px" },
};

function verdictBadgeOf(
  report: ClaudeHiddenRadarReport | null,
  scanning: boolean,
): { tone: BadgeTone; icon?: IconName; label: string; busy?: boolean } {
  if (!report && scanning) return { tone: "neutral", label: "Проверяем…", busy: true };
  if (!report) return { tone: "neutral", label: "Ожидает проверки" };
  switch (report.verdict) {
    case "clean":
      return { tone: "ok", icon: "shield", label: "Чисто" };
    case "known_tracker":
      return { tone: "danger", icon: "alert", label: "Обнаружен скрытый модуль" };
    case "suspicious_module":
      return { tone: "warn", icon: "alert", label: "Обнаружен скрытый модуль" };
    case "new_module_after_update":
      return { tone: "warn", icon: "info", label: "Новый модуль после обновления" };
    case "env_warning":
      return { tone: "warn", icon: "alert", label: "Конфликт среды" };
    case "not_installed":
    default:
      return { tone: "neutral", label: "Claude Desktop не найден" };
  }
}

function findingBadgeOf(f: HiddenModuleFinding): { tone: BadgeTone; icon: IconName; label: string } {
  if (f.severity === "high" || f.is_known_ioc) {
    return { tone: "danger", icon: "alert", label: "Высокий риск" };
  }
  if (f.severity === "medium") {
    return { tone: "warn", icon: "alert", label: "Средний" };
  }
  return { tone: "info", icon: "info", label: "Новый" };
}

function formatSizeKb(bytes: number): string {
  const kb = bytes / 1024;
  return `${kb >= 10 ? kb.toFixed(0) : kb.toFixed(1)} КБ`;
}

/**
 * Карточка «Радар скрытых модулей» DS v5.1:
 * read-only проверка `app.asar`, WASM/энтропии, diff между версиями и чистоты среды.
 */
export function ClaudeHiddenRadarCard({ initialReport = null }: ClaudeHiddenRadarCardProps) {
  const [report, setReport] = useState<ClaudeHiddenRadarReport | null>(initialReport);
  const [scanning, setScanning] = useState(false);

  const runScan = useCallback(async () => {
    setScanning(true);
    try {
      setReport(await scanClaudeHiddenTrackers());
    } catch {
      // Фоновая read-only проверка не блокирует экран.
    } finally {
      setScanning(false);
    }
  }, []);

  useEffect(() => {
    if (!initialReport) {
      void runScan();
    }
  }, [initialReport, runScan]);

  const badge = verdictBadgeOf(report, scanning);
  const findings = report?.findings ?? [];
  const flaggedDomains = report?.hosts_flagged_domains ?? [];
  const hostsClean = flaggedDomains.length === 0;
  const showUpdatedFrom =
    Boolean(report?.prev_app_version) && report?.prev_app_version !== report?.app_version;

  return (
    <Card className="zs-claude-radar" data-testid="claude-hidden-radar-card">
      <div style={STYLES.card}>
        <div style={STYLES.head}>
          <div style={STYLES.titleWrap}>
            <div style={STYLES.titleRow}>
              <h3 style={STYLES.title}>Радар скрытых модулей</h3>
              <Badge tone={badge.tone} icon={badge.icon} busy={badge.busy}>
                {badge.label}
              </Badge>
            </div>
            <p style={STYLES.lead}>
              Автоматическая read-only проверка app.asar и обновлений Claude Desktop — ловит и
              известные трекеры (umber-finch), и любые новые зашифрованные или WASM-модули (по
              энтропии и diff между версиями), не трогая файлы и подпись приложения.
            </p>
          </div>
          <Button size="sm" variant="secondary" icon="refresh" disabled={scanning} onClick={() => void runScan()}>
            {scanning ? "Проверяем…" : "Проверить снова"}
          </Button>
        </div>

        {report?.installed && (
          <div style={STYLES.meta}>
            <span>
              Claude {report.app_version ?? "—"} · проверено {report.scanned_entries_count} файлов
              {showUpdatedFrom ? ` · после ${report.prev_app_version}` : ""}
            </span>
          </div>
        )}

        {report?.scan_error && (
          <Banner tone="warn" icon="alert" title="Ошибка чтения архива Claude Desktop">
            {report.scan_error}
          </Banner>
        )}

        {report?.port_7890_open && (
          <Banner tone="warn" icon="alert" title="Конфликт локального порта 7890">
            На 127.0.0.1:7890 слушает сторонний прокси — его видит сигнатура Clash. Закройте
            сторонний клиент или смените порт, чтобы не повышать риск ограничений.
          </Banner>
        )}

        {findings.length > 0 && (
          <>
            <div style={STYLES.list}>
              {findings.map((f) => {
                const fBadge = findingBadgeOf(f);
                return (
                  <div key={`${f.path}-${f.reason}`} style={STYLES.row}>
                    <div style={STYLES.rowTop}>
                      <span style={STYLES.rowLabel}>
                        {REASON_LABELS[f.reason] ?? "Обнаруженный модуль"}
                      </span>
                      <Badge tone={fBadge.tone} icon={fBadge.icon}>
                        {fBadge.label}
                      </Badge>
                    </div>
                    <span style={STYLES.rowPath}>{f.path}</span>
                    <div style={STYLES.rowMeta}>
                      <span>{formatSizeKb(f.size_bytes)}</span>
                      {f.entropy >= 1 && <span>{f.entropy.toFixed(4)} бит/Б</span>}
                      {f.sha256 && <span>{f.sha256.slice(0, 8)}…</span>}
                    </div>
                  </div>
                );
              })}
            </div>
            <Banner tone="info" icon="shield" title="Рекомендация">
              Zastava не модифицирует app.asar и не ставит MITM-сертификат — это ломает подпись
              Claude и повышает риск бана. Обновите Claude Desktop до чистой сборки.
            </Banner>
          </>
        )}

        <p style={STYLES.sectionLabel}>Чистота среды (без риска бана)</p>
        <div style={STYLES.grid}>
          <div style={STYLES.tile}>
            <span style={STYLES.tileOkIcon}><Icon name="check" size={14} /></span>
            <div style={STYLES.tileBody}>
              <span style={STYLES.tileTitle}>Порт Zastava ≠ 7890</span>
            </div>
          </div>
          <div style={STYLES.tile}>
            <span style={STYLES.tileOkIcon}><Icon name="check" size={14} /></span>
            <div style={STYLES.tileBody}>
              <span style={STYLES.tileTitle}>Zero-MITM (без корневого CA)</span>
            </div>
          </div>
          <div style={STYLES.tile}>
            <span style={hostsClean ? STYLES.tileOkIcon : STYLES.tileWarnIcon}>
              <Icon name={hostsClean ? "check" : "alert"} size={14} />
            </span>
            <div style={STYLES.tileBody}>
              <span style={STYLES.tileTitle}>
                {hostsClean ? "Файл hosts чист" : "Файл hosts: найдены записи"}
              </span>
              {!hostsClean && <span style={STYLES.tileDetail}>{flaggedDomains.join(", ")}</span>}
            </div>
          </div>
          <div style={STYLES.tile}>
            <span style={STYLES.tileOkIcon}><Icon name="check" size={14} /></span>
            <div style={STYLES.tileBody}>
              <span style={STYLES.tileTitle}>Подпись Claude не тронута</span>
            </div>
          </div>
        </div>
      </div>
    </Card>
  );
}
