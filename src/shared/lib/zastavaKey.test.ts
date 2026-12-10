import { describe, expect, it } from "vitest";
import {
  decodeZastavaKeyPreview,
  formatRemainingTimeRu,
  getBotKeepIpUrl,
  getBotRenewUrl,
  getRouteExpiryUrgency,
  isGiftRoute,
  isTrialKeyMeta,
  TRIAL_DURATION_CAP_SECONDS,
  TRIAL_EXPIRING_SOON_SECONDS,
  ZASTAVA_BOT_URL,
} from "./zastavaKey";

function encodeBase64Url(json: unknown): string {
  const utf8 = new TextEncoder().encode(JSON.stringify(json));
  let bin = "";
  for (const byte of utf8) bin += String.fromCharCode(byte);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

describe("zastavaKey", () => {
  it("decodes v2 zastava:// key preview without leaking credentials", () => {
    const raw =
      "zastava://" +
      encodeBase64Url({
        v: 2,
        id: "nl-edge-1",
        label: "Нидерланды Pro",
        country: "nl",
        exit_ip: "185.10.10.5",
        expires_at: 1800000000,
        entry: [
          { proto: "https", host: "entry.example.com", port: 443, username: "u1", password: "secret" },
          { proto: "socks5", host: "hop2.example.com", port: 1080 },
        ],
      });

    const preview = decodeZastavaKeyPreview(raw);
    expect(preview).toEqual({
      kind: "zastava",
      id: "nl-edge-1",
      label: "Нидерланды Pro",
      country: "NL",
      exit_ip: "185.10.10.5",
      expires_at: 1800000000,
      entrySummary: "https://entry.example.com:443 (+1)",
    });
    expect(JSON.stringify(preview)).not.toContain("secret");
  });

  it("decodes bare proxy url with fragment label and strips credentials", () => {
    const preview = decodeZastavaKeyPreview("socks5://alice:s3cret@198.51.100.4:1080#Germany%20VPS");
    expect(preview).toEqual({
      kind: "url",
      label: "Germany VPS",
      entrySummary: "socks5://198.51.100.4:1080",
    });
  });

  it("computes expiry urgency thresholds (<3d soon, <1d critical, <=0 expired)", () => {
    const now = 1_700_000_000;
    expect(getRouteExpiryUrgency(null, now)).toBe("none");
    expect(getRouteExpiryUrgency(now + 5 * 86_400, now)).toBe("none");
    expect(getRouteExpiryUrgency(now + 2 * 86_400, now)).toBe("soon");
    expect(getRouteExpiryUrgency(now + 12 * 3600, now)).toBe("critical");
    expect(getRouteExpiryUrgency(now - 10, now)).toBe("expired");
    expect(formatRemainingTimeRu(now + 5 * 3600, now)).toBe("осталось 5 ч.");
  });

  it("builds renew_ for VPN/generic routes and keepip_ for gift/trial/AI-proxy routes", () => {
    expect(getBotRenewUrl()).toBe(ZASTAVA_BOT_URL);
    expect(getBotRenewUrl("nl-edge-1")).toBe("https://t.me/zastava_app_bot?start=renew_nl-edge-1");
    expect(getBotRenewUrl("zst_vpn_42", { keepIp: true })).toBe("https://t.me/zastava_app_bot?start=renew_zst_vpn_42");
    expect(getBotRenewUrl("zst_gift_trial1")).toBe("https://t.me/zastava_app_bot?start=keepip_zst_gift_trial1");
    expect(getBotRenewUrl("zst_isp_12_ab")).toBe("https://t.me/zastava_app_bot?start=keepip_zst_isp_12_ab");
    expect(getBotRenewUrl("r-custom-1", { tier: "trial" })).toBe("https://t.me/zastava_app_bot?start=keepip_r-custom-1");
    expect(getBotKeepIpUrl("r-custom-1")).toBe("https://t.me/zastava_app_bot?start=keepip_r-custom-1");
    expect(getBotKeepIpUrl("zst_vpn_42")).toBe("https://t.me/zastava_app_bot?start=renew_zst_vpn_42");
  });

  it("uses 7d trial cap and 24h warning threshold, prioritizing tier", () => {
    const now = 1_700_000_000;
    expect(TRIAL_DURATION_CAP_SECONDS).toBe(7 * 86_400);
    expect(TRIAL_EXPIRING_SOON_SECONDS).toBe(24 * 3600);
    expect(isGiftRoute("zst_gift_trial1")).toBe(true);
    expect(isGiftRoute("nl-edge-1")).toBe(false);

    expect(isTrialKeyMeta({ tier: "trial", issuedAt: now, expiresAt: now + 5 * 86_400 })).toBe(true);
    expect(isTrialKeyMeta({ routeId: "p_5d", tier: "isp", issuedAt: now, expiresAt: now + 5 * 86_400 })).toBe(false);
    expect(isTrialKeyMeta({ routeId: "r-untiered", issuedAt: now, expiresAt: now + 7 * 86_400 })).toBe(true);
    expect(isTrialKeyMeta({ routeId: "r-untiered", issuedAt: now, expiresAt: now + 8 * 86_400 })).toBe(false);

    expect(getRouteExpiryUrgency(now + 120 * 3600, now, { routeId: "zst_gift_trial1" })).toBe("none");
    expect(getRouteExpiryUrgency(now + 24 * 3600, now, { routeId: "zst_gift_trial1" })).toBe("none");
    expect(getRouteExpiryUrgency(now + 23 * 3600, now, { routeId: "zst_gift_trial1" })).toBe("soon");
    expect(getRouteExpiryUrgency(now + 12 * 3600, now, { routeId: "zst_gift_trial1" })).toBe("soon");
    expect(getRouteExpiryUrgency(now - 1, now, { routeId: "zst_gift_trial1" })).toBe("expired");
  });
});
