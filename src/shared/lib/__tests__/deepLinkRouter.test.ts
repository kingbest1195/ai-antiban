import { describe, expect, it } from "vitest";
import { classifyDeepLink } from "../deepLinkRouter";

function encodeBase64Url(obj: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

describe("deepLinkRouter", () => {
  it("routes valid zastava://supporter/<payload>.<sig> links", () => {
    const payload = encodeBase64Url({
      v: 1,
      kid: "k1",
      tier: "guardian",
      goal_id: "goal_2026",
      issued_at: 1_760_000_000,
      nonce: "deadbeef",
      tg_hash: "0123456789abcdef0123456789abcdef",
    });
    const sig = "A".repeat(86);
    const url = `zastava://supporter/${payload}.${sig}`;

    expect(classifyDeepLink(url)).toEqual({
      kind: "supporter",
      rawUrl: url,
      token: `${payload}.${sig}`,
    });
  });

  it("routes valid zastava://preset/<base64url> links", () => {
    const payload = encodeBase64Url({ v: 1, name: "AI Clean", preferred_country: "NL" });
    const url = `zastava://preset/${payload}`;

    expect(classifyDeepLink(url)).toEqual({
      kind: "preset",
      rawUrl: url,
      payload,
    });
  });

  it("handles case-insensitive scheme/prefixes and surrounding whitespace while preserving token case", () => {
    const supporterToken = "AbCdEf_123-4.ZyXwVu_987-6";
    const supporterRoute = classifyDeepLink(`  ZASTAVA://Supporter/${supporterToken}\n`);
    expect(supporterRoute).toEqual({
      kind: "supporter",
      rawUrl: `ZASTAVA://Supporter/${supporterToken}`,
      token: supporterToken,
    });

    const presetPayload = "eyJ2IjoxLCJuYW1lIjoiVGVzdCJ9";
    const presetRoute = classifyDeepLink(`\tZastava://PRESET/${presetPayload}  `);
    expect(presetRoute).toEqual({
      kind: "preset",
      rawUrl: `Zastava://PRESET/${presetPayload}`,
      payload: presetPayload,
    });
  });

  it("routes real v3.2.x KeyV2 and padded base64 keys to route_key", () => {
    const keyV2Payload = encodeBase64Url({
      v: 2,
      id: "nl-edge-1",
      label: "NL Pro",
      country: "NL",
      exit_ip: "185.10.10.5",
      expires_at: 1800000000,
      entry: [{ proto: "https", host: "entry.example.com", port: 443 }],
    });
    const keyV2Url = `zastava://${keyV2Payload}`;
    expect(classifyDeepLink(keyV2Url)).toEqual({
      kind: "route_key",
      rawUrl: keyV2Url,
    });

    const paddedUrl = "  zastava://eyJ2IjoxfQ==  ";
    expect(classifyDeepLink(paddedUrl)).toEqual({
      kind: "route_key",
      rawUrl: "zastava://eyJ2IjoxfQ==",
    });
  });

  it("rejects malformed supporter/ links without falling through to route_key", () => {
    const malformed = [
      "zastava://supporter",
      "zastava://supporter/",
      "zastava://SUPPORTER/nodot",
      "zastava://supporter/.onlysig",
      "zastava://supporter/onlypayload.",
      "zastava://supporter/a.b.c",
      "zastava://supporter/abc.def?extra=1",
      "zastava://supporter/abc.def#frag",
      "zastava://supporter/abc+.def=",
    ];

    for (const url of malformed) {
      const route = classifyDeepLink(url);
      expect(route.kind, url).toBe("invalid");
    }
  });

  it("rejects malformed preset/ links without falling through to route_key", () => {
    const malformed = [
      "zastava://preset",
      "zastava://preset/",
      "zastava://PRESET/abc.def",
      "zastava://preset/abc?x=1",
      "zastava://preset/abc#frag",
      "zastava://preset/abc==",
      "zastava://preset/abc/def",
    ];

    for (const url of malformed) {
      const route = classifyDeepLink(url);
      expect(route.kind, url).toBe("invalid");
    }
  });

  it("rejects non-zastava schemes, empty strings, and whitespace-containing route keys", () => {
    expect(classifyDeepLink("").kind).toBe("invalid");
    expect(classifyDeepLink("   ").kind).toBe("invalid");
    expect(classifyDeepLink("zastava://").kind).toBe("invalid");
    expect(classifyDeepLink("zastava:///").kind).toBe("invalid");
    expect(classifyDeepLink("zastava://%20").kind).toBe("invalid");
    expect(classifyDeepLink("https://example.com").kind).toBe("invalid");
    expect(classifyDeepLink("socks5://1.2.3.4:1080").kind).toBe("invalid");
    expect(classifyDeepLink("zastava://abc def").kind).toBe("invalid");
    expect(classifyDeepLink("zastava://abc%20def").kind).toBe("invalid");
    expect(classifyDeepLink("zastava://import?foo=bar").kind).toBe("invalid");
    expect(classifyDeepLink("zastava://k/").kind).toBe("invalid");
    expect(classifyDeepLink("zastava://k#").kind).toBe("invalid");
  });

  it("handles Windows registry quotes, CRLF, trailing slashes, and percent-encoded keys", () => {
    expect(classifyDeepLink('  "ZASTAVA://eyJ2IjoxfQ==/"\r\n ')).toEqual({
      kind: "route_key",
      rawUrl: "ZASTAVA://eyJ2IjoxfQ==",
    });

    expect(classifyDeepLink("zastava://eyJ2IjoxfQ%3D%3D/")).toEqual({
      kind: "route_key",
      rawUrl: "zastava://eyJ2IjoxfQ==",
    });

    expect(classifyDeepLink("zastava://abc%2Bdef%2Fghi%3D%20")).toEqual({
      kind: "route_key",
      rawUrl: "zastava://abc+def/ghi=",
    });

    expect(classifyDeepLink("zastava://supporter/AbCdEf_123-4.ZyXwVu_987-6/")).toEqual({
      kind: "supporter",
      rawUrl: "zastava://supporter/AbCdEf_123-4.ZyXwVu_987-6",
      token: "AbCdEf_123-4.ZyXwVu_987-6",
    });

    expect(classifyDeepLink("zastava://preset/eyJ2IjoxLCJuYW1lIjoiVGVzdCJ9/")).toEqual({
      kind: "preset",
      rawUrl: "zastava://preset/eyJ2IjoxLCJuYW1lIjoiVGVzdCJ9",
      payload: "eyJ2IjoxLCJuYW1lIjoiVGVzdCJ9",
    });
  });

  it("unwraps zastava://import?... and zastava://k/... or zastava://k#... wrappers cleanly", () => {
    expect(classifyDeepLink("zastava://import?key=eyJ2IjoxfQ%3D%3D/")).toEqual({
      kind: "route_key",
      rawUrl: "zastava://eyJ2IjoxfQ==",
    });

    expect(classifyDeepLink("zastava://import/?src=tg&key=zastava%3A%2F%2Fabc%2Bdef%2Fghi%3D%3D/")).toEqual({
      kind: "route_key",
      rawUrl: "zastava://abc+def/ghi==",
    });

    expect(classifyDeepLink("zastava://import?preset=eyJ2IjoxfQ/")).toEqual({
      kind: "preset",
      rawUrl: "zastava://preset/eyJ2IjoxfQ",
      payload: "eyJ2IjoxfQ",
    });

    expect(classifyDeepLink("zastava://import?supporter=AbCdEf_1.ZyXwVu_2/")).toEqual({
      kind: "supporter",
      rawUrl: "zastava://supporter/AbCdEf_1.ZyXwVu_2",
      token: "AbCdEf_1.ZyXwVu_2",
    });

    expect(classifyDeepLink("zastava://k/eyJ2IjoxfQ%3D%3D/")).toEqual({
      kind: "route_key",
      rawUrl: "zastava://eyJ2IjoxfQ==",
    });

    expect(classifyDeepLink("zastava://k#eyJ2IjoxfQ==/")).toEqual({
      kind: "route_key",
      rawUrl: "zastava://eyJ2IjoxfQ==",
    });

    expect(classifyDeepLink("zastava://k/#preset/eyJ2IjoxfQ/")).toEqual({
      kind: "preset",
      rawUrl: "zastava://preset/eyJ2IjoxfQ",
      payload: "eyJ2IjoxfQ",
    });
  });

  it("routes valid zastava://pro/<payload>.<sig> and import?pro=... links to pro_token and rejects malformed ones", () => {
    expect(classifyDeepLink("zastava://pro/abc.def")).toEqual({
      kind: "pro_token",
      rawUrl: "zastava://pro/abc.def",
      token: "abc.def",
    });

    expect(classifyDeepLink("zastava://import?pro=AbCdEf_1.ZyXwVu_2/")).toEqual({
      kind: "pro_token",
      rawUrl: "zastava://pro/AbCdEf_1.ZyXwVu_2",
      token: "AbCdEf_1.ZyXwVu_2",
    });

    const malformed = [
      "zastava://pro",
      "zastava://pro/",
      "zastava://PRO/nodot",
      "zastava://pro/.onlysig",
      "zastava://pro/onlypayload.",
      "zastava://pro/a.b.c",
      "zastava://pro/abc.def?extra=1",
      "zastava://pro/abc.def#frag",
      "zastava://pro/abc+.def=",
    ];
    for (const url of malformed) {
      expect(classifyDeepLink(url).kind, url).toBe("invalid");
    }
  });
});
