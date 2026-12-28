import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ClaudeHiddenRadarReport } from "../../utils/api/claudeTelemetry";
import { ClaudeHiddenRadarCard } from "./ClaudeHiddenRadarCard";
import { ClaudeV4Screen } from "./ClaudeV4Screen";

function makeReport(overrides: Partial<ClaudeHiddenRadarReport> = {}): ClaudeHiddenRadarReport {
  return {
    installed: true,
    app_version: "20.3155.1",
    prev_app_version: null,
    resources_dir: "/Applications/Claude.app/Contents/Resources",
    asar_scanned: true,
    scanned_entries_count: 2174,
    tracked_modules_count: 14,
    findings: [],
    newly_added_modules: [],
    newly_added_count: 0,
    hosts_flagged_domains: [],
    port_7890_open: false,
    verdict: "clean",
    scan_error: null,
    ...overrides,
  };
}

describe("ClaudeHiddenRadarCard", () => {
  it("renders clean state with environment hygiene grid and no findings banner", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudeHiddenRadarCard, { initialReport: makeReport() }),
    );

    expect(html).toContain('data-testid="claude-hidden-radar-card"');
    expect(html).toContain("Радар скрытых модулей");
    expect(html).toContain("Чисто");
    expect(html).toContain("Проверить снова");
    expect(html).toContain("Claude 20.3155.1 · проверено 2174 файлов");
    expect(html).toContain("Чистота среды (без риска бана)");
    expect(html).toContain("Порт Zastava ≠ 7890");
    expect(html).toContain("Zero-MITM (без корневого CA)");
    expect(html).toContain("Файл hosts чист");
    expect(html).toContain("Подпись Claude не тронута");
    expect(html).not.toContain("Обновите Claude Desktop до чистой сборки");
    expect(html).not.toContain("127.0.0.1:7890");
  });

  it("renders known_tracker state with umber-finch.bin details and calm recommendation", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudeHiddenRadarCard, {
        initialReport: makeReport({
          verdict: "known_tracker",
          findings: [
            {
              path: "resources/umber-finch.bin",
              size_bytes: 255597,
              entropy: 7.9975,
              sha256: "9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08",
              severity: "high",
              reason: "known_tracker",
              is_known_ioc: true,
              is_new_since_last_scan: false,
            },
          ],
        }),
      }),
    );

    expect(html).toContain("Обнаружен скрытый модуль");
    expect(html).toContain("Известный трекер");
    expect(html).toContain("Высокий риск");
    expect(html).toContain("resources/umber-finch.bin");
    expect(html).toContain("250 КБ");
    expect(html).toContain("7.9975 бит/Б");
    expect(html).toContain("9f95cf52…");
    expect(html).toContain("Zastava не модифицирует app.asar и не ставит MITM-сертификат");
  });

  it("renders suspicious_module state with unknown high-entropy file and entropy readout", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudeHiddenRadarCard, {
        initialReport: makeReport({
          verdict: "suspicious_module",
          findings: [
            {
              path: "resources/mystery-blob.enc",
              size_bytes: 65536,
              entropy: 7.9123,
              sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
              severity: "medium",
              reason: "suspicious_encrypted_payload",
              is_known_ioc: false,
              is_new_since_last_scan: false,
            },
          ],
        }),
      }),
    );

    expect(html).toContain("Обнаружен скрытый модуль");
    expect(html).toContain("Скрытый зашифрованный модуль");
    expect(html).toContain("Средний");
    expect(html).toContain("resources/mystery-blob.enc");
    expect(html).toContain("64 КБ");
    expect(html).toContain("7.9123 бит/Б");
    expect(html).toContain("abcdef01…");
  });

  it("renders new_module_after_update state with previous version meta and info badge", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudeHiddenRadarCard, {
        initialReport: makeReport({
          app_version: "20.3200.0",
          prev_app_version: "20.3155.1",
          verdict: "new_module_after_update",
          newly_added_modules: ["resources/telemetry-helper.node"],
          newly_added_count: 1,
          findings: [
            {
              path: "resources/telemetry-helper.node",
              size_bytes: 4096,
              entropy: 0.0,
              sha256: null,
              severity: "low",
              reason: "new_module_after_update",
              is_known_ioc: false,
              is_new_since_last_scan: true,
            },
          ],
        }),
      }),
    );

    expect(html).toContain("Новый модуль после обновления");
    expect(html).toContain("Claude 20.3200.0 · проверено 2174 файлов · после 20.3155.1");
    expect(html).toContain("Новый");
    expect(html).toContain("resources/telemetry-helper.node");
    expect(html).not.toContain("бит/Б");
  });

  it("renders third-party port 7890 warning and flagged hosts domains", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudeHiddenRadarCard, {
        initialReport: makeReport({
          verdict: "env_warning",
          port_7890_open: true,
          hosts_flagged_domains: ["claude.ai", "api.anthropic.com"],
        }),
      }),
    );

    expect(html).toContain("Конфликт среды");
    expect(html).toContain("На 127.0.0.1:7890 слушает сторонний прокси");
    expect(html).toContain("его видит сигнатура Clash");
    expect(html).toContain("Файл hosts: найдены записи");
    expect(html).toContain("claude.ai, api.anthropic.com");
  });

  it("is mounted inside ClaudeV4Screen right after ClaudePrivacyV4Card", () => {
    const html = renderToStaticMarkup(
      createElement(ClaudeV4Screen, {
        initialHiddenRadarReport: makeReport(),
      }),
    );

    const privacyIdx = html.indexOf('data-testid="claude-privacy-v4-card"');
    const radarIdx = html.indexOf('data-testid="claude-hidden-radar-card"');
    const profilesIdx = html.indexOf('data-tour="claude-profiles"');

    expect(privacyIdx).toBeGreaterThan(-1);
    expect(radarIdx).toBeGreaterThan(privacyIdx);
    expect(profilesIdx).toBeGreaterThan(radarIdx);
  });
});
