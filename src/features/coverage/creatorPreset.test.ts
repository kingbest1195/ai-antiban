import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { RoutesSnapshot, RouteView } from "../../types";
import { setCreatorPresetEnabled } from "../../utils/api";
import { CREATOR_PRESET_DOMAINS, resolveCreatorPresetRoute } from "./creatorPresetRoute";
import { ProgramsCustomRulesCard } from "./ProgramsCustomRulesCard";

function makeRoute(over: Partial<RouteView> = {}): RouteView {
  return {
    id: "r-us-1",
    label: "США Прокси",
    country: "US",
    exit_ip: "198.51.100.10",
    enabled: true,
    added_at: 1_700_000_000,
    entries: [{ proto: "socks5", host: "198.51.100.10", port: 1080, has_password: false }],
    status: "active",
    is_default: true,
    bound_providers: [],
    is_profile_route: false,
    ...over,
  };
}

function makeSnapshot(over: Partial<RoutesSnapshot> = {}): RoutesSnapshot {
  return {
    routes: [],
    provider_routes: {},
    default_route_id: null,
    profile_route_id: null,
    effective: {
      anthropic: null,
      openai: null,
      gemini: null,
      antigravity: null,
    },
    dangling: [],
    ...over,
  };
}

describe("Проблема 3: Пресет «AI-Креатор» (маршрут, чипы 7 доменов и toast)", () => {
  afterEach(async () => {
    await setCreatorPresetEnabled(false);
    vi.restoreAllMocks();
  });

  it("вычисляет маршрут аналогично бэкенду: активный ключ Заставы, текущий VPN или Напрямую", () => {
    const withKey = resolveCreatorPresetRoute({
      routesSnapshot: makeSnapshot({
        routes: [makeRoute({ id: "r-us-1", label: "Быстрый ключ", country: "US" })],
        default_route_id: "r-us-1",
        effective: {
          anthropic: "r-us-1",
          openai: "__direct__",
          gemini: "__direct__",
          antigravity: "__direct__",
        },
      }),
      vpnConnected: true,
    });
    expect(withKey.mode).toBe("route");
    expect(withKey.rowSummary).toBe("Идут через ключ Заставы (Быстрый ключ · Соединенные Штаты)");
    expect(withKey.toastTarget).toBe("ключ Заставы (Быстрый ключ · Соединенные Штаты)");

    const onlyDirectVpn = resolveCreatorPresetRoute({
      routesSnapshot: makeSnapshot(),
      vpnConnected: true,
    });
    expect(onlyDirectVpn.mode).toBe("vpn");
    expect(onlyDirectVpn.rowSummary).toBe("Идут через ваш текущий VPN");

    const onlyDirectNoVpn = resolveCreatorPresetRoute({
      routesSnapshot: makeSnapshot(),
      vpnConnected: false,
    });
    expect(onlyDirectNoVpn.mode).toBe("direct");
    expect(onlyDirectNoVpn.rowSummary).toBe("Напрямую");
  });

  it("при отключённом anthropic пропускает его маршрут и учитывает disabledProviders", () => {
    const res = resolveCreatorPresetRoute({
      routesSnapshot: makeSnapshot({
        routes: [
          makeRoute({ id: "r-us", label: "US", country: "US" }),
          makeRoute({ id: "r-nl", label: "Нидерланды", country: "NL" }),
        ],
        default_route_id: null,
        effective: {
          anthropic: "r-us",
          openai: "r-nl",
          gemini: "__direct__",
          antigravity: "__direct__",
        },
      }),
      disabledProviders: ["anthropic"],
    });
    expect(res.mode).toBe("route");
    expect(res.rowSummary).toBe("Идут через ключ Заставы (Нидерланды)");
  });

  it("при включённом пресете отображает все 7 доменов чипами и строку маршрута", () => {
    const html = renderToStaticMarkup(
      createElement(ProgramsCustomRulesCard, {
        initialCreatorPreset: true,
        sysproxyActive: true,
        routesSnapshot: makeSnapshot({
          routes: [makeRoute({ id: "r-fr", label: "Франция", country: "FR" })],
          default_route_id: "r-fr",
          effective: { anthropic: "r-fr", openai: "r-fr", gemini: "r-fr", antigravity: "r-fr" },
        }),
      }),
    );

    for (const domain of CREATOR_PRESET_DOMAINS) {
      expect(html).toContain(domain);
    }
    expect(CREATOR_PRESET_DOMAINS).toHaveLength(7);
    expect(html).toContain("Идут через ключ Заставы (Франция)");
  });

  it("при выключенном пресете не показывает чипы 7 доменов", () => {
    const html = renderToStaticMarkup(
      createElement(ProgramsCustomRulesCard, {
        initialCreatorPreset: false,
      }),
    );
    expect(html).not.toContain('data-testid="creator-preset-details"');
    expect(html).not.toContain("app.runwayml.com");
  });

  it("при выключенной защите добавляет подсказку включить защиту в строке маршрута", () => {
    const html = renderToStaticMarkup(
      createElement(ProgramsCustomRulesCard, {
        initialCreatorPreset: true,
        sysproxyActive: false,
        vpnConnected: true,
        routesSnapshot: makeSnapshot(),
      }),
    );
    expect(html).toContain("Идут через ваш текущий VPN");
    expect(html).toContain("Защита выключена");
  });
});
