import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { providers as providerCopy, settings as copy, toast as toastCopy } from "../../shared/copy/ru";
import * as api from "../../utils/api";

vi.mock("../../ui/Modal", () => ({
  Modal: ({ open, title, children, footer }: { open: boolean; title: string; children?: unknown; footer?: unknown }) =>
    open ? createElement("div", { "data-modal": title }, children as never, footer as never) : null,
}));

import { SettingsModal } from "./SettingsModal";
import { BehaviorSection } from "./sections/BehaviorSection";
import { MonitoringSection } from "./sections/MonitoringSection";
import { TerminalSection } from "./sections/TerminalSection";
import { useSettingsExceptions } from "./useSettingsExceptions";
import { useStrictPinningSetting } from "./useStrictPinningSetting";

describe("SettingsModal: мониторинг сервисов и сохранённые исключения", () => {
  it("рендерит переключатели мониторинга Claude, ChatGPT, Gemini и пояснение про домены Google", () => {
    const html = renderToStaticMarkup(
      createElement(SettingsModal, {
        open: true,
        onClose: vi.fn(),
        autoUpdateEnabled: true,
        onToggleAutoUpdate: vi.fn(async () => {}),
        disabledProviders: ["gemini"],
        trustedExceptions: {},
      }),
    );

    expect(html).toContain(copy.monitoring.section);
    expect(html).toContain(providerCopy.anthropic.name);
    expect(providerCopy.openai.name).toBe("ChatGPT");
    expect(html).toContain(providerCopy.openai.name);
    expect(html).toContain(providerCopy.gemini.name);
    expect(html).toContain(providerCopy.antigravity.name);
    expect(html).toContain("Google");
    expect(html).toContain(`aria-label="${copy.monitoring.toggleLabel("Claude")}"`);
    expect(html).toContain(`aria-label="${copy.monitoring.toggleLabel("Gemini")}"`);
    expect(html).toContain(`aria-label="${copy.monitoring.toggleLabel("Antigravity")}"`);
    expect(html).toContain(copy.domains.githubOauthTitle);
    expect(html).toContain(copy.domains.xOauthTitle);
    expect(html).toContain(copy.domains.xOauthSub);
    expect(html).toContain('aria-checked="false"');
    expect(html).toContain(copy.trustedExceptions.empty);
  });

  it("F8: getProxyXOauth / setProxyXOauth, MonitoringSection и useSettingsExceptions переключают проксирование входа через X", async () => {
    await api.setProxyXOauth(false);
    expect(await api.getProxyXOauth()).toBe(false);

    const savedOn = await api.setProxyXOauth(true);
    expect(savedOn).toBe(true);
    expect(await api.getProxyXOauth()).toBe(true);

    const savedOff = await api.setProxyXOauth(false);
    expect(savedOff).toBe(false);
    expect(await api.getProxyXOauth()).toBe(false);

    const setXOauthSpy = vi.spyOn(api, "setProxyXOauth").mockResolvedValueOnce(true).mockResolvedValueOnce(false);
    const onStateUpdated = vi.fn(async () => {});
    const onToast = vi.fn();
    let captured!: ReturnType<typeof useSettingsExceptions>;
    function ExceptionsHarness() {
      captured = useSettingsExceptions({
        customDomains: [],
        setCustomDomains: vi.fn(),
        disabledProviders: [],
        setDisabledProviders: vi.fn(),
        trustedExceptions: {},
        setTrustedExceptions: vi.fn(),
        onStateUpdated,
        onToast,
      });
      return null;
    }

    renderToStaticMarkup(createElement(ExceptionsHarness));
    await captured.handleToggleProxyXOauth(true);
    expect(setXOauthSpy).toHaveBeenCalledWith(true);
    expect(onToast).toHaveBeenCalledWith(copy.domains.xOauthToastOn, copy.domains.xOauthToastTextOn, "success");

    await captured.handleToggleProxyXOauth(false);
    expect(setXOauthSpy).toHaveBeenCalledWith(false);
    expect(onToast).toHaveBeenCalledWith(copy.domains.xOauthToastOff, copy.domains.xOauthToastTextOff, "info");
    expect(onStateUpdated).toHaveBeenCalledTimes(2);
    setXOauthSpy.mockRestore();

    const onToggleProxyXOauth = vi.fn(async () => {});
    const sectionTree = MonitoringSection({
      disabledSet: new Set(),
      monitoringBusy: null,
      exceptionEntries: [],
      exceptionsBusy: false,
      customDomains: [],
      newDomainInput: "",
      domainBusy: false,
      proxyGithubOauth: false,
      proxyGithubOauthBusy: false,
      proxyXOauth: true,
      proxyXOauthBusy: false,
      providerLabel: (p) => p,
      onToggleProviderMonitoring: vi.fn(async () => {}),
      onToggleProxyGithubOauth: vi.fn(async () => {}),
      onToggleProxyXOauth,
      onRemoveTrustedException: vi.fn(async () => {}),
      onClearTrustedExceptions: vi.fn(async () => {}),
      onNewDomainInputChange: vi.fn(),
      onAddDomain: vi.fn(async () => {}),
      onRemoveDomain: vi.fn(async () => {}),
    });
    const html = renderToStaticMarkup(sectionTree);
    expect(html).toContain(copy.domains.xOauthTitle);
    expect(html).toContain(`aria-label="${copy.domains.xOauthTitle}"`);
  });

  it("рендерит сохранённые исключения (Сервис + IP) с кнопками удаления и «Очистить все»", () => {
    const html = renderToStaticMarkup(
      createElement(SettingsModal, {
        open: true,
        onClose: vi.fn(),
        autoUpdateEnabled: true,
        onToggleAutoUpdate: vi.fn(async () => {}),
        disabledProviders: [],
        trustedExceptions: {
          anthropic: ["185.220.101.5"],
          openai: ["95.165.10.22"],
        },
      }),
    );

    expect(html).toContain(copy.trustedExceptions.section);
    expect(html).toContain(copy.trustedExceptions.clearAll);
    expect(html).toContain("185.220.101.5");
    expect(html).toContain("95.165.10.22");
    expect(html).toContain(`aria-label="${copy.trustedExceptions.remove("Claude", "185.220.101.5")}"`);
    expect(html).toContain(`aria-label="${copy.trustedExceptions.remove("ChatGPT", "95.165.10.22")}"`);
  });

  it("маскирует IPv4 и IPv6 в сохранённых исключениях при hideIpMode=true и сворачивает Tier 2 по умолчанию", () => {
    const html = renderToStaticMarkup(
      createElement(SettingsModal, {
        open: true,
        onClose: vi.fn(),
        autoUpdateEnabled: true,
        onToggleAutoUpdate: vi.fn(async () => {}),
        hideIpMode: true,
        disabledProviders: [],
        trustedExceptions: {
          anthropic: ["185.220.101.5"],
          openai: ["2001:db8:85a3::7334"],
        },
      }),
    );

    expect(html).toContain("•••.•••.•••.5");
    expect(html).not.toContain("185.220.101.5");
    expect(html).toContain("••••:••••:…:7334");
    expect(html).not.toContain("2001:db8:85a3::7334");
    expect(html).toContain(copy.advanced.title);
    expect(html).toContain('aria-expanded="false"');
    expect(html).not.toContain('class="zs-xrow__body"');
    expect(html).not.toContain(copy.privacy.networkTitle);
    expect(html).not.toContain("split tunneling");
    expect(html).not.toContain("Start = 2");
    expect(html).not.toContain("--minimized");
  });

  it("§7.1: TerminalSection показывает «Совпадает с IP» и скрывает кнопку синхронизации при already_matches_target=true", () => {
    const htmlMatches = renderToStaticMarkup(
      createElement(TerminalSection, {
        cliMode: "ai_only",
        syncTz: true,
        keepOsTzOnExit: true,
        terminalBusy: false,
        osTzStatus: {
          synced: false,
          already_matches_target: true,
          current_os_tz: "Europe/London",
          original_os_tz: null,
          synced_target_tz: null,
          target_tz: "Europe/London",
          auto_restore_pending: false,
        },
        osTzLoading: false,
        osTzError: null,
        onCliModeChange: vi.fn(),
        onToggleSyncTz: vi.fn(),
        onSyncOsTimezone: vi.fn(async () => {}),
        onRestoreOsTimezone: vi.fn(async () => {}),
      }),
    );
    expect(htmlMatches).toContain(copy.terminal.osTz.alreadyMatches("Europe/London"));
    expect(htmlMatches).not.toContain("Не синхронизирован с IP");
    expect(htmlMatches).not.toContain(`>${copy.terminal.osTz.syncAction}<`);

    const htmlMismatch = renderToStaticMarkup(
      createElement(TerminalSection, {
        cliMode: "ai_only",
        syncTz: true,
        keepOsTzOnExit: true,
        terminalBusy: false,
        osTzStatus: {
          synced: false,
          already_matches_target: false,
          current_os_tz: "Europe/Moscow",
          original_os_tz: null,
          synced_target_tz: null,
          target_tz: "Europe/London",
          auto_restore_pending: false,
        },
        osTzLoading: false,
        osTzError: null,
        onCliModeChange: vi.fn(),
        onToggleSyncTz: vi.fn(),
        onSyncOsTimezone: vi.fn(async () => {}),
        onRestoreOsTimezone: vi.fn(async () => {}),
      }),
    );
    expect(htmlMismatch).toContain("Не синхронизирован с IP");
    expect(htmlMismatch).toContain(copy.terminal.osTz.syncAction);
  });

  it("SettingsModal и BehaviorSection всегда показывают тумблер строгого режима и подсказку, если IP не закреплён", () => {
    const htmlStrictUnpinned = renderToStaticMarkup(
      createElement(SettingsModal, {
        open: true,
        onClose: vi.fn(),
        autoUpdateEnabled: true,
        onToggleAutoUpdate: vi.fn(async () => {}),
        strictPinningEnabled: true,
        pinnedIp: null,
        pinnedIps: {},
      }),
    );

    expect(htmlStrictUnpinned).toContain(copy.strictPinning.title);
    expect(htmlStrictUnpinned).toContain(copy.strictPinning.sub);
    expect(htmlStrictUnpinned).toContain(`aria-label="${copy.strictPinning.label}"`);
    expect(htmlStrictUnpinned).toContain(copy.strictPinning.unpinnedNote);

    const htmlStrictPinned = renderToStaticMarkup(
      createElement(SettingsModal, {
        open: true,
        onClose: vi.fn(),
        autoUpdateEnabled: true,
        onToggleAutoUpdate: vi.fn(async () => {}),
        strictPinningEnabled: true,
        pinnedIp: "185.220.101.5",
      }),
    );

    expect(htmlStrictPinned).toContain(`aria-label="${copy.strictPinning.label}"`);
    expect(htmlStrictPinned).not.toContain(copy.strictPinning.unpinnedNote);
  });

  it("BehaviorSection и useStrictPinningSetting переключают строгий режим через toggleStrictPinning", async () => {
    const toggleSpy = vi.spyOn(api, "toggleStrictPinning").mockResolvedValue(undefined);
    const onToggleStrictPinning = vi.fn();

    const tree = BehaviorSection({
      behavior: "ask_popup",
      position: "top_right",
      strictPinningEnabled: false,
      strictPinningBusy: false,
      hasAnyPinnedIp: false,
      splitTunnelMode: false,
      splitTunnelBusy: false,
      onBehaviorChange: vi.fn(),
      onPositionChange: vi.fn(),
      onToggleStrictPinning,
      onToggleSplitTunnel: vi.fn(),
    });

    const findStrictSwitch = (node: unknown): { props: { onChange: () => void; disabled?: boolean; checked?: boolean } } | null => {
      if (!node || typeof node !== "object") return null;
      if (Array.isArray(node)) {
        for (const item of node) {
          const hit = findStrictSwitch(item);
          if (hit) return hit;
        }
        return null;
      }
      const el = node as { props?: Record<string, unknown> };
      if (el.props?.["aria-label"] === copy.strictPinning.label) {
        return el as { props: { onChange: () => void; disabled?: boolean; checked?: boolean } };
      }
      if (el.props?.trail) {
        const hit = findStrictSwitch(el.props.trail);
        if (hit) return hit;
      }
      if (el.props?.children) {
        return findStrictSwitch(el.props.children);
      }
      return null;
    };

    const strictSwitch = findStrictSwitch(tree);
    expect(strictSwitch).not.toBeNull();
    expect(strictSwitch!.props.disabled).toBe(false);
    expect(strictSwitch!.props.checked).toBe(false);
    strictSwitch!.props.onChange();
    expect(onToggleStrictPinning).toHaveBeenCalledTimes(1);

    // Проверка persist через useStrictPinningSetting -> toggleStrictPinning + onStateUpdated + тост
    const onStateUpdated = vi.fn(async () => {});
    const onToast = vi.fn();
    let captured!: ReturnType<typeof useStrictPinningSetting>;
    function StrictHarness(props: Parameters<typeof useStrictPinningSetting>[0]) {
      captured = useStrictPinningSetting(props);
      return null;
    }

    renderToStaticMarkup(
      createElement(StrictHarness, {
        open: true,
        propStrictPinningEnabled: false,
        propPinnedIp: null,
        onStateUpdated,
        onToast,
      }),
    );
    await captured.handleToggleStrictPinning();
    expect(toggleSpy).toHaveBeenCalledWith(true);
    expect(onStateUpdated).toHaveBeenCalledTimes(1);
    expect(onToast).toHaveBeenCalledWith(toastCopy.strictOn, toastCopy.strictOnText, "warning");

    renderToStaticMarkup(
      createElement(StrictHarness, {
        open: true,
        propStrictPinningEnabled: true,
        propPinnedIp: "1.2.3.4",
        onStateUpdated,
        onToast,
      }),
    );
    await captured.handleToggleStrictPinning();
    expect(toggleSpy).toHaveBeenCalledWith(false);
    expect(onToast).toHaveBeenCalledWith(toastCopy.strictOff, toastCopy.strictOffText, "info");
    toggleSpy.mockRestore();
  });
});
