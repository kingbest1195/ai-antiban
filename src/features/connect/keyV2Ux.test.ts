import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { openUrl } from "@tauri-apps/plugin-opener";
import { connect as copy } from "../../shared/copy/ru";
import { getBotRenewUrl } from "../../shared/lib/zastavaKey";
import type { RiskInterceptPayload, RouteView } from "../../types";
import { AlertWindow } from "../alert/AlertWindow";

import { Button } from "../../ui";
import { RouteListSection } from "./RouteListSection";
import { ProviderRoutesSection } from "./ProviderRoutesSection";
import { classifyRouteExpiry, formatQuotaGb, getRouteTierLabel, isTrialRoute } from "./routeExpiry";

vi.mock("@tauri-apps/plugin-opener", () => ({
  openUrl: vi.fn(async () => {}),
}));

function makeRoute(overrides: Partial<RouteView> = {}): RouteView {
  return {
    id: "p_route_1",
    label: "US Static ISP",
    country: "US",
    exit_ip: "185.10.10.5",
    enabled: true,
    added_at: 1_760_000_000,
    entries: [{ proto: "https", host: "entry.example.net", port: 443, has_password: false, sni: "entry.example.net" }],
    status: "active",
    is_default: true,
    bound_providers: [],
    is_profile_route: false,
    health: { reachable: true, latency_ms: 42, checked_at: 1_760_000_010 },
    ...overrides,
  };
}

function collectButtons(node: unknown, out: Array<{ label: string; onClick?: () => void }> = []): Array<{ label: string; onClick?: () => void }> {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) collectButtons(item, out);
    return out;
  }
  const el = node as ReactElement<{ children?: unknown; onClick?: () => void }>;
  if (el.type === Button && typeof el.props?.onClick === "function") {
    const text = typeof el.props.children === "string" ? el.props.children : "";
    out.push({ label: text, onClick: el.props.onClick });
  }
  if (el.props?.children) collectButtons(el.props.children, out);
  return out;
}

describe("KeyV2 UX & routeExpiry", () => {
  it("classifies fresh 5d/72h trial keys as 'none' (>=24h) and transitions to 'soon' at <24h", () => {
    const now = 1_760_000_000;
    const trialByTier = makeRoute({ id: "r-trial-1", tier: "trial", expires_at: now + 120 * 3600 });
    expect(isTrialRoute(trialByTier)).toBe(true);
    expect(classifyRouteExpiry(trialByTier, now)).toBe("none");
    expect(classifyRouteExpiry(makeRoute({ id: "r-trial-1", tier: "trial", expires_at: now + 24 * 3600 }), now)).toBe("none");
    expect(classifyRouteExpiry(makeRoute({ id: "r-trial-1", tier: "trial", expires_at: now + 23 * 3600 + 59 * 60 }), now)).toBe("soon");
    expect(classifyRouteExpiry(makeRoute({ id: "r-trial-1", tier: "trial", expires_at: now + 12 * 3600 }), now)).toBe("soon");
    expect(classifyRouteExpiry(makeRoute({ id: "r-trial-1", tier: "trial", expires_at: now - 1 }), now)).toBe("expired");

    const trialByDuration = makeRoute({
      id: "r-short-5d",
      issued_at: now,
      expires_at: now + 5 * 86_400,
    });
    expect(isTrialRoute(trialByDuration)).toBe(true);
    expect(classifyRouteExpiry(trialByDuration, now + 4 * 86_400)).toBe("none");
    expect(classifyRouteExpiry(trialByDuration, now + 4 * 86_400 + 3600)).toBe("soon");

    expect(isTrialRoute(makeRoute({ id: "gift_abc" }))).toBe(true);
    expect(isTrialRoute(makeRoute({ id: "zst_gift_abc" }))).toBe(true);
  });

  it("computes non-trial threshold as min(3d, 20% of lifetime) when issued_at is valid", () => {
    const now = 1_760_000_000;
    // 30-day key -> min(3d, 6d) = 3d
    const monthly = makeRoute({
      id: "p_30d",
      tier: "isp",
      issued_at: now,
      expires_at: now + 30 * 86_400,
    });
    expect(isTrialRoute(monthly)).toBe(false);
    expect(classifyRouteExpiry(monthly, now + 26 * 86_400)).toBe("none");
    expect(classifyRouteExpiry(monthly, now + 28 * 86_400)).toBe("soon");
    expect(classifyRouteExpiry(monthly, now + 29 * 86_400 + 12 * 3600)).toBe("critical");

    // 5-day key -> min(3d, 20% of 5d = 1d) = 1d
    const fiveDay = makeRoute({
      id: "p_5d",
      tier: "isp",
      issued_at: now,
      expires_at: now + 5 * 86_400,
    });
    expect(isTrialRoute(fiveDay)).toBe(false);
    expect(classifyRouteExpiry(fiveDay, now + 3 * 86_400)).toBe("none"); // 48h left > 24h threshold
    expect(classifyRouteExpiry(fiveDay, now + 4 * 86_400 + 4 * 3600)).toBe("soon"); // 20h left < 24h threshold
  });

  it("formats tier labels and quota_gb cleanly", () => {
    expect(getRouteTierLabel("dedicated_isp")).toBe("Личный IP");
    expect(getRouteTierLabel("isp")).toBe("Общий IP");
    expect(getRouteTierLabel("residential")).toBe("Домашний IP");
    expect(getRouteTierLabel("trial")).toBe("Триал");
    expect(getRouteTierLabel("unknown_future_tier")).toBeNull();

    expect(formatQuotaGb(2)).toBe("2 ГБ");
    expect(formatQuotaGb(5)).toBe("5 ГБ");
    expect(formatQuotaGb(1.5)).toBe("1,5 ГБ");
    expect(formatQuotaGb(0)).toBeNull();
    expect(formatQuotaGb(null)).toBeNull();
  });

  it("RouteListSection renders calm badge for fresh 5d trial, warning at <24h, tier/quota badges and bot keepip CTA", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const freshTrial = makeRoute({
      id: "trial-72h",
      label: "Пробный ключ",
      tier: "trial",
      issued_at: nowSec,
      expires_at: nowSec + 72 * 3600,
    });
    const dedicated = makeRoute({
      id: "p_ded_01/bad?chars",
      label: "Claude Max IP",
      tier: "dedicated_isp",
      quota_gb: 5,
      issued_at: nowSec,
      expires_at: nowSec + 25 * 86_400,
    });
    const shared = makeRoute({
      id: "p_isp_02",
      label: "Старт",
      tier: "isp",
      quota_gb: 2,
      issued_at: nowSec,
      expires_at: nowSec + 25 * 86_400,
    });
    const residential = makeRoute({
      id: "p_res_03",
      label: "Резидент",
      tier: "residential",
      quota_gb: 1.5,
      issued_at: nowSec,
      expires_at: nowSec + 25 * 86_400,
    });

    const props = {
      routes: [freshTrial, dedicated, shared, residential],
      upstream: null,
      currentIp: "185.10.10.5",
      currentCountry: "US",
      hideIpMode: false,
      addScope: "all" as const,
      setAddScope: vi.fn(),
      inputKey: "",
      onInputKeyChange: vi.fn(),
      error: null,
      connecting: false,
      testingId: null,
      togglingId: null,
      deletingId: null,
      onAddKey: vi.fn(),
      onToggleRoute: vi.fn(),
      onTestRoute: vi.fn(),
      onSetDefaultRoute: vi.fn(),
      onRemoveRoute: vi.fn(),
      onLegacyToggle: vi.fn(),
      onLegacyDisconnect: vi.fn(),
    };

    const html = renderToStaticMarkup(createElement(RouteListSection, props));
    expect(html).not.toContain("Истекает");
    expect(html).toContain("Триал ·");
    expect(html).toContain("Триал");
    expect(html).toContain("Личный IP");
    expect(html).toContain("5 ГБ");
    expect(html).toContain("Общий IP");
    expect(html).toContain("2 ГБ");
    expect(html).toContain("Домашний IP");
    expect(html).toContain("1,5 ГБ");
    expect(html).toContain(copy.key.botRenew);

    // Click the bot CTA for dedicated route and verify sanitized URL opened via openExternal
    const tree = RouteListSection({ ...props, routes: [dedicated] });
    const botBtn = collectButtons(tree).find((b) => b.label === copy.key.botRenew);
    expect(botBtn).toBeDefined();
    botBtn!.onClick?.();
    expect(openUrl).toHaveBeenCalledWith(getBotRenewUrl(dedicated.id, { tier: dedicated.tier }));
    expect(getBotRenewUrl(dedicated.id, { tier: dedicated.tier })).toBe(
      "https://t.me/zastava_app_bot?start=keepip_p_ded_01badchars",
    );

    // Trial key at <24h transitions to warning "Истекает"
    const soonTrialHtml = renderToStaticMarkup(
      createElement(RouteListSection, {
        ...props,
        routes: [makeRoute({ id: "trial-soon", tier: "trial", issued_at: nowSec - 102 * 3600, expires_at: nowSec + 18 * 3600 })],
      }),
    );
    expect(soonTrialHtml).toContain("Истекает");
    expect(soonTrialHtml).toContain("zs-badge--warn");
  });

  it("RouteListSection and ProviderRoutesSection distinguish unchecked keys by host:port/username and fall back to health.observed_*", () => {
    const uncheckedA = makeRoute({
      id: "proxyma-1",
      label: "Proxyma",
      country: null,
      exit_ip: null,
      entries: [{ proto: "socks5", host: "proxy.proxyma.io", port: 10001, username: "u1***", has_password: true }],
    });
    const uncheckedB = makeRoute({
      id: "proxyma-2",
      label: "Proxyma",
      country: null,
      exit_ip: null,
      entries: [{ proto: "socks5", host: "proxy.proxyma.io", port: 10002, username: "u2***", has_password: true }],
    });
    const checkedFallback = makeRoute({
      id: "proxyma-3",
      label: "Proxyma Checked",
      country: null,
      exit_ip: null,
      health: {
        checked_at: 1_700_000_100,
        observed_exit_ip: "203.0.113.55",
        observed_country: "DE",
        latency_ms: 42,
      },
      entries: [{ proto: "socks5", host: "proxy.proxyma.io", port: 10003, username: "u3***", has_password: true }],
    });

    const listHtml = renderToStaticMarkup(
      createElement(RouteListSection, {
        routes: [uncheckedA, uncheckedB, checkedFallback],
        upstream: null,
        currentIp: "185.10.10.5",
        currentCountry: "US",
        hideIpMode: false,
        addScope: "all" as const,
        setAddScope: vi.fn(),
        inputKey: "",
        onInputKeyChange: vi.fn(),
        error: null,
        connecting: false,
        testingId: null,
        togglingId: null,
        deletingId: null,
        onAddKey: vi.fn(),
        onToggleRoute: vi.fn(),
        onTestRoute: vi.fn(),
        onSetDefaultRoute: vi.fn(),
        onRemoveRoute: vi.fn(),
        onLegacyToggle: vi.fn(),
        onLegacyDisconnect: vi.fn(),
      }),
    );

    expect(listHtml).toContain("proxy.proxyma.io:10001 · u1***");
    expect(listHtml).toContain("proxy.proxyma.io:10002 · u2***");
    expect(listHtml).toContain(copy.key.checkForIpHint);
    expect(listHtml).toContain("203.0.113.55");
    expect(listHtml).toContain("Германия (DE)");

    const providerHtml = renderToStaticMarkup(
      createElement(ProviderRoutesSection, {
        snapshot: {
          routes: [uncheckedA, uncheckedB, checkedFallback],
          provider_routes: {},
          effective: {},
          dangling: [],
        },
        routes: [uncheckedA, uncheckedB, checkedFallback],
        currentCountry: "US",
        hideIpMode: false,
        onBindProvider: vi.fn(),
      }),
    );

    expect(providerHtml).toContain("proxy.proxyma.io:10001 · u1***");
    expect(providerHtml).toContain("proxy.proxyma.io:10002 · u2***");
    expect(providerHtml).toContain("203.0.113.55");
    expect(providerHtml).toContain("Германия, DE");
  });

  it("alert-popup (AlertWindow) remains clean with 0 upsells, tier badges, or bot links", () => {
    const payload: RiskInterceptPayload = {
      id: "alert-clean-1",
      provider: "anthropic",
      host: "claude.ai",
      report: null,
      ttl_seconds: 60,
      scope: "ai",
      network_change: null,
      gate_reason: "Сменился IP выхода.",
      detected_at_ms: 1_760_000_000_000,
      phase: "ready",
    };
    const html = renderToStaticMarkup(
      createElement(AlertWindow, { initialPayload: payload, hideIpMode: false, onResolved: vi.fn() }),
    );
    for (const forbidden of ["Остаток / продлить", "Личный IP", "Общий IP", "Shared ISP", "Триал", "t.me/zastava_app_bot", "донат", "апселл"]) {
      expect(html.toLowerCase()).not.toContain(forbidden.toLowerCase());
    }
  });
});
