import { describe, expect, it } from "vitest";
import type { RouteView } from "../../types";
import {
  formatRouteEntryFallback,
  formatRouteIdentifier,
  resolveRouteCountry,
  resolveRouteExitIp,
} from "./routeDisplay";

function makeRoute(partial: Partial<RouteView> = {}): RouteView {
  return {
    id: "r1",
    label: "Proxyma",
    enabled: true,
    added_at: 1_700_000_000,
    entries: [{ proto: "socks5", host: "proxy.proxyma.io", port: 10001, username: "us***", has_password: true }],
    status: "active",
    is_default: false,
    bound_providers: [],
    is_profile_route: false,
    ...partial,
  };
}

describe("routeDisplay", () => {
  it("falls back to health.observed_exit_ip and health.observed_country when static fields are missing", () => {
    const route = makeRoute({
      exit_ip: null,
      country: null,
      health: {
        checked_at: 1_700_000_100,
        observed_exit_ip: "185.212.102.40",
        observed_country: "NL",
      },
    });
    expect(resolveRouteExitIp(route)).toBe("185.212.102.40");
    expect(resolveRouteCountry(route)).toBe("NL");
    expect(formatRouteIdentifier(route, false)).toBe("185.212.102.40");
    expect(formatRouteIdentifier(route, true)).toBe("•••.•••.•••.40");
  });

  it("formats host:port and masked username before exit_ip is checked", () => {
    const r1 = makeRoute({
      entries: [{ proto: "socks5", host: "proxy.proxyma.io", port: 10001, username: "alice_key", has_password: true }],
    });
    const r2 = makeRoute({
      entries: [{ proto: "socks5", host: "proxy.proxyma.io", port: 10002, username: "bo***", has_password: true }],
    });

    expect(formatRouteEntryFallback(r1, false)).toBe("proxy.proxyma.io:10001 · al***");
    expect(formatRouteEntryFallback(r2, false)).toBe("proxy.proxyma.io:10002 · bo***");
    expect(formatRouteIdentifier(r1, false)).toBe("proxy.proxyma.io:10001 · al***");
    expect(formatRouteIdentifier(r1, true)).toBe("•••.•••.•••.•••:10001 · al***");
  });
});
