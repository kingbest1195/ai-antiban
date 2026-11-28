import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../../ui/Modal", () => ({
  Modal: ({
    open,
    title,
    children,
    footer,
  }: {
    open: boolean;
    title: string;
    children?: unknown;
    footer?: unknown;
  }) => (open ? createElement("div", { "data-modal": title }, children as never, footer as never) : null),
}));

import { OFFLINE_CATALOG_ITEMS } from "../guides/providers";
import {
  fetchGoal1Progress,
  GOAL1_STATUS_URL,
  previewPresetDeepLink,
  type SupporterState,
} from "../../utils/api/supporter";
import {
  dispatchDeepLinkRoute,
  GIFT_72H_BOT_URL,
  PresetImportModal,
  StarNudgeBanner,
  SUPPORT_GOAL1_BOT_URL,
  SupporterModal,
} from "./index";

const SAMPLE_SUPPORTER: SupporterState = {
  v: 1,
  kid: "g1",
  tier: "guardian",
  goal_id: "goal1_apple_dev",
  issued_at: 1795790000,
  activated_at: 1795790100,
  nonce: "f9a1c3d802e4",
  tg_hash: "9b4e11a7c03d8f22",
};

describe("SupporterModal & Goal #1 progress", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("не рендерится и не делает сетевой запрос при open=false", () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const html = renderToStaticMarkup(
      createElement(SupporterModal, { open: false, onClose: vi.fn(), supporter: null }),
    );
    expect(html).toBe("");
    expect(fetchSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("рендерит Цель #1, форму активации ключа, бота и золотой щит Стража без сырых цветов", () => {
    const guestHtml = renderToStaticMarkup(
      createElement(SupporterModal, { open: true, onClose: vi.fn(), supporter: null }),
    );
    expect(guestHtml).toContain("Поддержать проект ❤️");
    expect(guestHtml).toContain("Цель #1: Apple Developer ID");
    expect(guestHtml).toContain("$99/год ≈ 10 000 ₽");
    expect(guestHtml).toContain("zastava://supporter/...");
    expect(guestHtml).toContain("Подарить другу 72ч");
    expect(guestHtml).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(guestHtml).not.toMatch(/\brgba?\s*\(/i);

    const guardianHtml = renderToStaticMarkup(
      createElement(SupporterModal, { open: true, onClose: vi.fn(), supporter: SAMPLE_SUPPORTER }),
    );
    expect(guardianHtml).toContain("Страж Заставы");
    expect(guardianHtml).toContain("Отвязать ключ");
    expect(guardianHtml).toContain('data-mascot-guardian="true"');
    expect(SUPPORT_GOAL1_BOT_URL).toBe("https://t.me/zastava_app_bot?start=support_goal1");
    expect(GIFT_72H_BOT_URL).toBe("https://t.me/zastava_app_bot?start=gift_create");
  });

  it("fetchGoal1Progress поддерживает оба поля guardians_count и supporters и безопасно обрабатывает ошибки", async () => {
    const fetchGuardians = vi.fn(async (url: RequestInfo | URL) => {
      expect(String(url)).toBe(GOAL1_STATUS_URL);
      return new Response(
        JSON.stringify({
          goal_id: "goal1_apple_dev",
          target_rub: 10000,
          raised_rub: 6500,
          guardians_count: 14,
          updated_at_utc: "2026-11-28T12:00:00Z",
        }),
        { status: 200 },
      );
    });
    const res1 = await fetchGoal1Progress(fetchGuardians as unknown as typeof fetch);
    expect(res1?.guardians_count).toBe(14);
    expect(res1?.supporters).toBe(14);
    expect(res1?.percent).toBe(65);

    const fetchSupporters = vi.fn(async () =>
      new Response(
        JSON.stringify({
          goal_id: "goal1_apple_dev",
          target_rub: 10000,
          raised_rub: 6200,
          supporters: 19,
        }),
        { status: 200 },
      ),
    );
    const res2 = await fetchGoal1Progress(fetchSupporters as unknown as typeof fetch);
    expect(res2?.guardians_count).toBe(19);
    expect(res2?.percent).toBe(62);

    const fetchFail = vi.fn(async () => {
      throw new Error("offline");
    });
    expect(await fetchGoal1Progress(fetchFail as unknown as typeof fetch)).toBeNull();
  });
});

describe("StarNudgeBanner anti-crisis invariant", () => {
  it("никогда не рендерится при isCrisis=true или visible=false", () => {
    expect(
      renderToStaticMarkup(createElement(StarNudgeBanner, { visible: true, isCrisis: true })),
    ).toBe("");
    expect(
      renderToStaticMarkup(createElement(StarNudgeBanner, { visible: false, isCrisis: false })),
    ).toBe("");
  });

  it("рендерит мягкий баннер при visible=true и !isCrisis", () => {
    const html = renderToStaticMarkup(
      createElement(StarNudgeBanner, { visible: true, isCrisis: false }),
    );
    expect(html).toContain("Поставить звезду ★");
    expect(html).toContain("Не сейчас");
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
  });
});

describe("PresetImportModal & previewPresetDeepLink", () => {
  it("скрыта при deepLinkUrl=null и рендерит проверку при наличии ссылки", () => {
    expect(
      renderToStaticMarkup(createElement(PresetImportModal, { deepLinkUrl: null, onClose: vi.fn() })),
    ).toBe("");

    const html = renderToStaticMarkup(
      createElement(PresetImportModal, {
        deepLinkUrl: "zastava://preset/eyJ2IjoxLCJuYW1lIjoiTkwiLCJhaV9kb21haW5zX29ubHkiOnRydWV9",
        onClose: vi.fn(),
      }),
    );
    expect(html).toContain("Импорт безопасного пресета");
  });

  it("previewPresetDeepLink декодирует корректный SafePresetV1 и отклоняет битую ссылку", async () => {
    const raw = JSON.stringify({
      v: 1,
      name: "Чистый NL",
      preferred_country: "NL",
      ai_domains_only: true,
    });
    const bytes = new TextEncoder().encode(raw);
    const b64 = btoa(String.fromCharCode(...bytes))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
    const parsed = await previewPresetDeepLink(`zastava://preset/${b64}`);
    expect(parsed.name).toBe("Чистый NL");
    expect(parsed.preferred_country).toBe("NL");
    await expect(previewPresetDeepLink("zastava://preset/not.valid")).rejects.toThrow();
  });
});

describe("useV33DeepLinks / dispatchDeepLinkRoute", () => {
  it("разводит supporter, preset и route_key до DeepLinkModal и не пропускает битые ссылки в route_key", () => {
    const onSupporterLink = vi.fn();
    const onPresetLink = vi.fn();
    const onRouteKey = vi.fn();
    const onInvalidDeepLink = vi.fn();
    const handlers = { onSupporterLink, onPresetLink, onRouteKey, onInvalidDeepLink };

    dispatchDeepLinkRoute("zastava://supporter/abc123.sig456", handlers);
    expect(onSupporterLink).toHaveBeenCalledWith("zastava://supporter/abc123.sig456");
    expect(onRouteKey).not.toHaveBeenCalled();

    dispatchDeepLinkRoute("zastava://preset/eyJ2IjoxfQ", handlers);
    expect(onPresetLink).toHaveBeenCalledWith("zastava://preset/eyJ2IjoxfQ");
    expect(onRouteKey).not.toHaveBeenCalled();

    dispatchDeepLinkRoute("zastava://eyJ2IjoyLCJob3N0IjoiMS4xLjEuMSJ9", handlers);
    expect(onRouteKey).toHaveBeenCalledTimes(1);

    onRouteKey.mockClear();
    dispatchDeepLinkRoute("zastava://supporter/malformed-no-dot", handlers);
    dispatchDeepLinkRoute("zastava://preset/bad.with.dot", handlers);
    expect(onInvalidDeepLink).toHaveBeenCalledTimes(2);
    expect(onRouteKey).not.toHaveBeenCalled();
  });
});

describe("Offline catalog entries in providers.ts", () => {
  it("содержит все 5 записей v3.3.0 с валидными URL", () => {
    const ids = OFFLINE_CATALOG_ITEMS.map((item) => item.id);
    expect(ids).toEqual([
      "trial_72h",
      "proxy_iproyal",
      "antigravity_unlock",
      "concierge_setup",
      "kupikod",
    ]);
    for (const item of OFFLINE_CATALOG_ITEMS) {
      expect(item.url.startsWith("https://")).toBe(true);
    }
  });
});
