import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { AppCoverageItem, CoverageSnapshot } from "../../types";
import { CoverageAppRow } from "./CoverageAppRow";
import { CoverageSection } from "./CoverageSection";

const noop = () => {};

function makeSnap(over: Partial<CoverageSnapshot> = {}): CoverageSnapshot {
  return {
    sysproxy_enabled: true,
    cli_protection_enabled: true,
    chained_proxy: null,
    gateway_addr: "127.0.0.1:40111",
    pac_url: "http://127.0.0.1:40111/proxy.pac",
    generated_at_ms: 1,
    cli_mode: "ai_only",
    apps: [],
    ...over,
  };
}

function makeApp(over: Partial<AppCoverageItem>): AppCoverageItem {
  return {
    id: "claude-desktop",
    name: "Claude Desktop",
    category: "desktop",
    installed: true,
    status: "configured",
    requests_seen: 0,
    ai_requests: 0,
    pac_fetches: 0,
    last_seen_ms: null,
    manual_steps: [],
    detail: "Системный PAC включён, ждём первый запрос",
    ...over,
  };
}

describe("F0.2 & F0.4: CoverageAppRow и CoverageSection", () => {
  it("разделяет configured copy: для desktop/ide/cli без упоминания браузера, для browser — с браузером", () => {
    const snap = makeSnap();
    for (const category of ["desktop", "ide", "cli"] as const) {
      const html = renderToStaticMarkup(
        createElement(CoverageAppRow, {
          app: makeApp({ id: `test-${category}`, name: `App ${category}`, category }),
          snapshot: snap,
          waiting: {},
          now: 1000,
          open: false,
          onToggle: noop,
          copiedId: null,
          onCopy: noop,
          onConfirm: noop,
          busy: null,
          onEnable: noop,
          onAskDisable: noop,
          canControl: false,
          canRestart: false,
          restarting: false,
          onAskRestart: noop,
        }),
      );
      expect(html).toContain("Перезапустите приложение полностью и отправьте запрос в ИИ — статус станет «Подтверждено»");
      expect(html).not.toContain("Перезапустите браузер");
      expect(html).not.toContain("Cmd+Q");
    }

    const browserHtml = renderToStaticMarkup(
      createElement(CoverageAppRow, {
        app: makeApp({ id: "browsers", name: "Браузеры", category: "browser", detail: "" }),
        snapshot: snap,
        waiting: {},
        now: 1000,
        open: false,
        onToggle: noop,
        copiedId: null,
        onCopy: noop,
        onConfirm: noop,
        busy: null,
        onEnable: noop,
        onAskDisable: noop,
        canControl: false,
        canRestart: false,
        restarting: false,
        onAskRestart: noop,
      }),
    );
    expect(browserHtml).toContain("Перезапустите браузер");
  });

  it("показывает спокойную 1-строчную подсказку для desktop при sysproxy_enabled && system_proxy_effective === false", () => {
    const html = renderToStaticMarkup(
      createElement(CoverageAppRow, {
        app: makeApp({ id: "claude-desktop", name: "Claude Desktop", category: "desktop" }),
        snapshot: makeSnap({ sysproxy_enabled: true, system_proxy_effective: false }),
        waiting: {},
        now: 1000,
        open: false,
        onToggle: noop,
        copiedId: null,
        onCopy: noop,
        onConfirm: noop,
        busy: null,
        onEnable: noop,
        onAskDisable: noop,
        canControl: false,
        canRestart: false,
        restarting: false,
        onAskRestart: noop,
      }),
    );
    expect(html).toContain("Системный маршрут перебит сторонним VPN");
    expect(html).toContain("Через ваш VPN");
    expect(html).toContain("встроенное подключение");
    expect(html).not.toContain("Core Tunnel");
    expect(html).not.toContain("Системный PAC перебит");
  });

  it("CoverageSection рендерит спокойные p.zs-cov__hint для windows_vpn_advisory и direct_vpn_compat_hint без лишних баннеров", () => {
    const html = renderToStaticMarkup(
      createElement(CoverageSection, {
        variant: "overview",
        pending: false,
        initialSnapshot: makeSnap({
          apps: [makeApp({ id: "claude-desktop", name: "Claude Desktop", status: "confirmed", ai_requests: 2 })],
          windows_vpn_advisory: {
            adapters: ["Outline", "AmneziaWG"],
            outline_service_running: true,
            wininet_heal_suspended: true,
            summary: null,
          },
          direct_vpn_compat_hint: true,
        }),
        onToast: vi.fn(),
      }),
    );

    expect(html).toContain('class="zs-cov__hint zs-cov__vpn-line"');
    expect(html).toContain("Outline, AmneziaWG");
    expect(html).toContain("встроенное подключение");
    expect(html).toContain("В обычном режиме сторонний VPN может мешать трафику");
    expect(html).not.toContain("Core Tunnel");
    expect(html).not.toContain("В режиме Direct");
    expect(html).not.toContain("WinINet");

    const customSummaryHtml = renderToStaticMarkup(
      createElement(CoverageSection, {
        variant: "overview",
        pending: false,
        initialSnapshot: makeSnap({
          apps: [makeApp({ id: "claude-desktop", name: "Claude Desktop", status: "confirmed", ai_requests: 2 })],
          windows_vpn_advisory: { summary: "Обнаружен конфликт Windows VPN: включите «Через ваш VPN»." },
          direct_vpn_compat_hint: false,
        }),
      }),
    );
    expect(customSummaryHtml).toContain("Обнаружен конфликт Windows VPN: включите «Через ваш VPN».");
    expect(customSummaryHtml).not.toContain("В обычном режиме сторонний VPN может мешать трафику");
  });

  it("поддерживает категорию terminal, индикатор Запущено и подсказку needs_reopen_hint в CoverageAppRow и CoverageSection", () => {
    const terminalApp = makeApp({
      id: "terminal",
      name: "Terminal",
      category: "terminal",
      status: "configured",
      running: true,
      needs_reopen_hint: "Терминал открыт до включения защиты — перезапустите окно",
      manual_steps: ["reopen_terminal"],
    });
    const html = renderToStaticMarkup(
      createElement(CoverageSection, {
        variant: "overview",
        pending: false,
        initialSnapshot: makeSnap({
          apps: [terminalApp],
        }),
      }),
    );

    expect(html).toContain("Terminal");
    expect(html).toContain("Терминал");
    expect(html).toContain("Запущено");
    expect(html).toContain("Терминал открыт до включения защиты — перезапустите окно");
  });
});
