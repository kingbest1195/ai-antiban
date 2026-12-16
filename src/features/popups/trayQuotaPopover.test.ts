import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { QUOTA_MODE_STORAGE_KEY } from "../../utils/api/quotaCockpit";
import { DEFAULT_TRAY_STATE, formatTrayQuotaForMode, formatTrayQuotaSummary, resolveTrayStatusMeta } from "./trayPopoverModel";
import { TrayPopoverWindow } from "./TrayPopoverWindow";

describe("F2 TrayPopover: компактная строка квот", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });
  it("formatTrayQuotaSummary ограничивает до 3 провайдеров и адаптивно сжимает разделители", () => {
    expect(formatTrayQuotaSummary(null)).toBeNull();
    expect(formatTrayQuotaSummary("   ")).toBeNull();

    expect(formatTrayQuotaSummary("Codex 84% · Claude 5ч · AG OK · DS $12")).toBe(
      "Codex 84% · Claude 5ч · AG OK",
    );

    const tightened = formatTrayQuotaSummary("Codex 84% · Claude 12.4k · AG 429", 30);
    expect(tightened).toBe("Codex 84%·Claude 12.4k·AG 429");

    const truncated = formatTrayQuotaSummary("Codex 84% (5ч) · Claude 12.4k · AG 429 (15м)", 32);
    expect(truncated?.length).toBeLessThanOrEqual(32);
    expect(truncated?.endsWith("…")).toBe(true);
  });

  it("TrayPopoverWindow рендерит кликабельную строку «Квоты ИИ» (.zp-row--action) при наличии quota_summary и скрывает при null", () => {
    const withQuota = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...DEFAULT_TRAY_STATE,
          quota_summary: "Codex: ост. 84% · Claude: активен · AG: готов",
        },
      }),
    );
    expect(withQuota).toContain('data-testid="tray-quota-summary"');
    expect(withQuota).toContain("zp-row zp-row--action");
    expect(withQuota).toContain("Квоты ИИ");
    expect(withQuota).toContain("Codex 16% · Claude: активен · AG: готов");

    const withoutQuota = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...DEFAULT_TRAY_STATE,
          quota_summary: null,
        },
      }),
    );
    expect(withoutQuota).not.toContain('data-testid="tray-quota-summary"');
  });

  it("TrayPopoverWindow и resolveTrayStatusMeta раздельно показывают ИИ: США и Остальное: напрямую при TZ Europe/Minsk и Europe/Moscow", () => {
    for (const tz of ["Europe/Minsk", "Europe/Moscow"]) {
      const state = {
        ...DEFAULT_TRAY_STATE,
        is_selective_ai_route: true,
        default_route_is_direct: false,
        ai_exit_country: "US",
        ai_exit_label: null,
        synced_target_tz: tz,
      };
      const meta = resolveTrayStatusMeta("ok", state);
      expect(meta.sub).toBe("ИИ: США · Остальное: напрямую");

      const html = renderToStaticMarkup(createElement(TrayPopoverWindow, { initialState: state }));
      expect(html).toContain("ИИ: США · Остальное: напрямую");
      expect(html).not.toContain(`Выход: ${tz}`);
    }
  });

  it("R2A: resolveTrayStatusMeta честно показывает «Через ваш VPN», гибрид и выключенную защиту при vpn_connected", () => {
    const userVpn = resolveTrayStatusMeta("ok", {
      ...DEFAULT_TRAY_STATE,
      vpn_connected: true,
      default_route_is_direct: true,
      key_routed_providers: [],
      is_selective_ai_route: false,
    });
    expect(userVpn.sub).toBe("Весь трафик: через ваш VPN");

    const hybridWithVpn = resolveTrayStatusMeta("ok", {
      ...DEFAULT_TRAY_STATE,
      vpn_connected: true,
      default_route_is_direct: true,
      key_routed_providers: ["Antigravity", "Gemini"],
      ai_exit_label: "США",
      is_selective_ai_route: true,
    });
    expect(hybridWithVpn.sub).toBe("Antigravity, Gemini: США · Остальное: через ваш VPN");

    const fullKeyWithVpn = resolveTrayStatusMeta("ok", {
      ...DEFAULT_TRAY_STATE,
      vpn_connected: true,
      default_route_is_direct: false,
      key_routed_providers: [],
      ai_exit_label: "Нидерланды",
      is_selective_ai_route: true,
    });
    expect(fullKeyWithVpn.sub).toBe("ИИ: Нидерланды · Остальное: через ваш VPN");

    const offWithVpn = resolveTrayStatusMeta("off", {
      ...DEFAULT_TRAY_STATE,
      protection_active: false,
      vpn_connected: true,
    });
    expect(offWithVpn.sub).toBe("Трафик идёт через ваш VPN");
  });

  it("синхронизирует режим Использовано / Осталось в строке «Квоты ИИ» поповера трея (по умолчанию used)", () => {
    expect(
      formatTrayQuotaForMode("Codex: ост. 62% · Claude: ост. 100% · AG: ост. 68%"),
    ).toBe("Codex 38% · Claude 0% · AG 32%");
    expect(
      formatTrayQuotaForMode("Codex 38% · Claude 0% · AG 32%", "remaining"),
    ).toBe("Codex: ост. 62% · Claude: ост. 100% · AG: ост. 68%");

    vi.stubGlobal("localStorage", {
      getItem: (k: string) => (k === QUOTA_MODE_STORAGE_KEY ? "remaining" : null),
    });
    const htmlRemaining = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...DEFAULT_TRAY_STATE,
          quota_summary: "Codex: ост. 62% · Claude: ост. 100% · AG: ост. 68%",
        },
      }),
    );
    expect(htmlRemaining).toContain("Codex: ост. 62% · Claude: ост. 100% · AG: ост. 68%");
  });
});
