import { describe, expect, it } from "vitest";
import { countryFlag } from "../../shared/lib/country";
import { detectTunnelSmartInput } from "./keyInputDetection";

function encodeZastavaPayload(payload: unknown): string {
  const utf8 = new TextEncoder().encode(JSON.stringify(payload));
  let bin = "";
  for (const byte of utf8) bin += String.fromCharCode(byte);
  return (
    "zastava://" +
    btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
  );
}

describe("keyInputDetection: zastava:// /key-meta/ vs /sub/", () => {
  it("классифицирует zastava:// с sub_url на /key-meta/ как zastava_route (route_or_pro)", () => {
    const keyMetaRoot = encodeZastavaPayload({
      v: 2,
      id: "zst_isp_1",
      country: "NL",
      sub_url: "https://bot.zastava.app/key-meta/abc123",
      entry: [{ proto: "https", host: "185.212.102.40", port: 443 }],
    });
    const res1 = detectTunnelSmartInput(keyMetaRoot);
    expect(res1.kind).toBe("zastava_route");
    expect(res1.handler).toBe("route_or_pro");
    expect(res1.supportsTarget).toBe(true);

    const keyMetaQuery = encodeZastavaPayload({
      v: 2,
      sub_url: "https://bot.zastava.app/api/key-meta?id=42",
      entry: [{ proto: "https", host: "185.212.102.40", port: 443 }],
    });
    const res2 = detectTunnelSmartInput(keyMetaQuery);
    expect(res2.kind).toBe("zastava_route");
    expect(res2.handler).toBe("route_or_pro");
    expect(res2.supportsTarget).toBe(true);
  });

  it("классифицирует zastava:// с sub_url на /sub/ или иной подпиской как zastava_sub (tunnel)", () => {
    const subKey = encodeZastavaPayload({
      v: 2,
      sub_url: "https://bot.zastava.app/sub/user42",
      entry: [{ proto: "https", host: "1.1.1.1", port: 443 }],
    });
    const res1 = detectTunnelSmartInput(subKey);
    expect(res1.kind).toBe("zastava_sub");
    expect(res1.handler).toBe("tunnel");
    expect(res1.supportsTarget).toBe(false);

    const customSubKey = encodeZastavaPayload({
      v: 2,
      sub_url: "https://bot.zastava.app/feed/nodes.yaml",
    });
    const res2 = detectTunnelSmartInput(customSubKey);
    expect(res2.kind).toBe("zastava_sub");
    expect(res2.handler).toBe("tunnel");
  });

  it("countryFlag корректно нормализует UK -> GB и возвращает emoji-флаг", () => {
    expect(countryFlag("NL")).toBe("🇳🇱");
    expect(countryFlag("UK")).toBe("🇬🇧");
    expect(countryFlag("gb")).toBe("🇬🇧");
    expect(countryFlag("--")).toBe("");
    expect(countryFlag(null)).toBe("");
  });
});
