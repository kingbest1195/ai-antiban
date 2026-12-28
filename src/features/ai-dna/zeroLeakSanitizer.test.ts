import { describe, expect, it } from "vitest";
import type { AiRhythmSummary } from "../../utils/api/aiDna";
import { buildAiRhythmViewModel } from "./aiDnaModel";
import {
  FLEX_CARD_FALLBACK_ICON_IDS,
  getFlexCardFallbackIconSvg,
  renderFlexCardToCanvas,
} from "./renderFlexCard";
import { resolveShareCardPalette } from "./shareCardPrimitives";
import { assertZeroLeakClean, sanitizeZeroLeakText, scanForLeaks } from "./zeroLeakSanitizer";

const E2E_08_DIRTY_CASES: Array<{ label: string; raw: string; host?: string }> = [
  { label: "ipv4", raw: "IP 192.168.1.42 detected" },
  { label: "ipv4_cidr_port", raw: "10.0.0.1/24 и 172.16.0.9:8080" },
  { label: "ipv6", raw: "addr 2001:0db8:85a3:0000:0000:8a2e:0370:7334" },
  { label: "ipv6_short", raw: "host [::1]:8443 или fe80::1ff:fe23:4567:890a" },
  { label: "mac_path_cyrillic_space", raw: "/Users/Иван/мой проект" },
  { label: "linux_path", raw: "/home/dev user/secret work/file.ts" },
  { label: "win_path_cyrillic_space", raw: "C:\\Users\\Олег\\My Project" },
  { label: "tilde_path", raw: "~/Рабочий стол/ключ.txt" },
  { label: "local_host", raw: "MacBook-Pro.local" },
  { label: "lan_host", raw: "workstation.lan и localhost:3000" },
  { label: "bare_host_dev_box", raw: "dev-box" },
  { label: "bare_host_my_macbook", raw: "my-macbook" },
  { label: "system_hostname", raw: "Офисный узел MYHOSTPC42", host: "MYHOSTPC42" },
  { label: "email", raw: "test@mail.com" },
  { label: "handle", raw: "пиши @secret_user" },
  { label: "sk_secret", raw: "sk-1234567890abcdef" },
  { label: "bearer_token", raw: "Bearer eyJhbGciOiJIUzI1NiJ9.payload" },
  { label: "key_hint", raw: "key_hint: sk-abc...9999" },
  { label: "foreign_url", raw: "https://evil.example.org/billing?id=1" },
  { label: "foreign_domain", raw: "api.internal.example.com" },
  { label: "pan_card", raw: "4276 3800 1234 5678" },
  { label: "bin_digits", raw: "427638" },
  { label: "money_usd", raw: "$200" },
  { label: "money_rub", raw: "19 900 ₽" },
  { label: "money_eur", raw: "€49.99" },
];

function makeSummary(overrides: Partial<AiRhythmSummary> = {}): AiRhythmSummary {
  const hours = Array(24).fill(0);
  hours[22] = 18;
  return {
    window_days: 7,
    product_totals: [
      { product: "claude", hits: 40, share_pct: 40 },
      { product: "chatgpt", hits: 20, share_pct: 20 },
      { product: "gemini", hits: 15, share_pct: 15 },
      { product: "antigravity", hits: 10, share_pct: 10 },
      { product: "codex", hits: 10, share_pct: 10 },
      { product: "cursor", hits: 5, share_pct: 5 },
    ],
    top_product: "claude",
    top_stack: ["claude", "chatgpt", "gemini"],
    peak_local_hour: 22,
    hours_local: hours,
    total_ai_hits: 100,
    active_days: 6,
    estimated_ai_hours: 12,
    longest_session_mins: 140,
    night_hours_count: 2,
    total_intercepted_leaks: 4,
    window_intercepted_leaks: 4,
    leak_free_streak_days: 14,
    payments_without_kyc: 0,
    is_first_session: false,
    ...overrides,
  };
}

function createMockCanvas() {
  const texts: string[] = [];
  const fills: string[] = [];
  const ctx = {
    fillStyle: "",
    strokeStyle: "",
    lineWidth: 1,
    font: "",
    globalAlpha: 1,
    lineCap: "round",
    lineJoin: "round",
    save: () => {},
    restore: () => {},
    translate: () => {},
    scale: () => {},
    beginPath: () => {},
    closePath: () => {},
    moveTo: () => {},
    lineTo: () => {},
    bezierCurveTo: () => {},
    arc: () => {},
    ellipse: () => {},
    quadraticCurveTo: () => {},
    roundRect: () => {},
    fillRect: () => { fills.push(String(ctx.fillStyle)); },
    fill: () => { fills.push(String(ctx.fillStyle)); },
    stroke: () => {},
    fillText: (text: string) => { texts.push(text); },
    measureText: (text: string) => ({ width: text.length * 10 }),
  };
  return {
    canvas: { width: 0, height: 0, getContext: () => ctx } as unknown as HTMLCanvasElement,
    texts,
    fills,
  };
}

describe("zeroLeakSanitizer (E2E-08)", () => {
  it("ловит и полностью вырезает весь грязный вектор E2E-08", () => {
    for (const tc of E2E_08_DIRTY_CASES) {
      const rawScan = scanForLeaks([tc.raw], { systemHostname: tc.host });
      expect(rawScan.clean, `expected leak detected for ${tc.label}: ${tc.raw}`).toBe(false);
      expect(rawScan.leakedKinds.length).toBeGreaterThan(0);

      const cleaned = sanitizeZeroLeakText(tc.raw, { systemHostname: tc.host });
      const postScan = scanForLeaks([cleaned], { systemHostname: tc.host });
      expect(postScan.clean, `residual leak after sanitize for ${tc.label}: "${cleaned}" (${postScan.leakedKinds.join(",")})`).toBe(true);
    }
  });

  it("пропускает белый список zastava.site, имена ИИ и время 22:00", () => {
    const clean = [
      "ЗАСТАВА · ВАША НЕДЕЛЯ В ИИ",
      "Claude ChatGPT Gemini Antigravity Codex Cursor",
      "zastava.site",
      "22:00",
      "14 дней под защитой",
      "4 сбоя предотвращено",
      "Без IP и личных данных",
    ];
    expect(scanForLeaks(clean)).toEqual({ clean: true, leakedKinds: [] });
    expect(() => assertZeroLeakClean(clean)).not.toThrow();
  });

  it("fail-closed блокирует экспорт при остаточной утечке", () => {
    expect(() => assertZeroLeakClean(["утечка test@mail.com"])).toThrow(/ZERO_LEAK_BLOCKED/);
    expect(() => assertZeroLeakClean(["192.168.1.42"])).toThrow(/ZERO_LEAK_BLOCKED/);
    expect(() => assertZeroLeakClean(["sk-1234567890abcdef"])).toThrow(/ZERO_LEAK_BLOCKED/);
    expect(() => assertZeroLeakClean(["my-host-box"], { systemHostname: "my-host-box" })).toThrow(/ZERO_LEAK_BLOCKED/);
  });
});

describe("renderFlexCard (Zero-Leak, 6 fallback иконок, 4:5/16:9, dark/light)", () => {
  it("подгружает все 6 fallback SVG иконок из src/assets/ai-icons/ без официальных лого", () => {
    expect(FLEX_CARD_FALLBACK_ICON_IDS).toEqual([
      "claude",
      "chatgpt",
      "gemini",
      "antigravity",
      "codex",
      "cursor",
    ]);
    for (const id of FLEX_CARD_FALLBACK_ICON_IDS) {
      const svg = getFlexCardFallbackIconSvg(id);
      expect(svg, `missing fallback svg for ${id}`).toContain("<svg");
      expect(svg).not.toContain("/official/");
    }
  });

  it("рендерит 1080×1350 (4:5) и 1600×900 (16:9) в dark/light и санирует грязные поля", () => {
    const dirtyModel = buildAiRhythmViewModel(makeSummary(), true);
    dirtyModel.archetype = {
      ...dirtyModel.archetype,
      title: "Ночной код 192.168.1.42 test@mail.com",
      tagline: "Проект /Users/Иван/мой проект на MacBook-Pro.local $200 19 900 ₽ 4276 3800 1234 5678",
    };

    const dark = createMockCanvas();
    const content45 = renderFlexCardToCanvas(
      dark.canvas,
      { model: dirtyModel, format: "4:5", theme: "dark", systemHostname: "dev-box" },
      resolveShareCardPalette("dark"),
    );
    expect(dark.canvas.width).toBe(1080);
    expect(dark.canvas.height).toBe(1350);
    expect(scanForLeaks(dark.texts, { systemHostname: "dev-box" }).clean).toBe(true);
    expect(content45.allTexts.join(" ")).toContain("zastava.site");
    expect(content45.allTexts.join(" ")).toContain("14");
    expect(content45.allTexts.join(" ")).toContain("Без IP и личных данных");

    const light = createMockCanvas();
    renderFlexCardToCanvas(
      light.canvas,
      { model: dirtyModel, format: "16:9", theme: "light", systemHostname: "dev-box" },
      resolveShareCardPalette("light"),
    );
    expect(light.canvas.width).toBe(1600);
    expect(light.canvas.height).toBe(900);
    expect(scanForLeaks(light.texts, { systemHostname: "dev-box" }).clean).toBe(true);
    expect(light.fills[0]).toBe(resolveShareCardPalette("light").bg0);
    expect(light.fills[0]).not.toBe(resolveShareCardPalette("dark").bg0);
  });
});
