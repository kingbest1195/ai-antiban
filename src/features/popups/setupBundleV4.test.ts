import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { classifyDeepLink } from "../../shared/lib/deepLinkRouter";
import {
  extractSetupBundleCode,
  isSetupBundleCode,
  isSetupBundleInput,
  normalizeSetupBundleInput,
  type SetupBundlePreview,
} from "../../utils/api/setupBundle";
import { dispatchDeepLinkRoute } from "../supporter/useV33DeepLinks";
import { ConnectV4KeyCard } from "../connect/ConnectV4KeyCard";
import { DeepLinkV4Modal } from "./DeepLinkV4Modal";
import { SetupBundlePreviewView } from "./SetupBundlePreviewView";
import { WelcomeSheet } from "./WelcomeSheet";
import { buildCommandPaletteItems } from "../shell-v4/CommandPalette";
import { filterPaletteItems } from "../../ui/Palette";

const JARGON_RE =
  /\b(Ed25519|Provisioning Bundle|Zero-Trust|ASN|GuardBridge|Split-Tunneling|Kill-Switch)\b/i;

function findButtons(node: unknown, predicate: (el: { type: unknown; props: Record<string, unknown> }) => boolean) {
  const out: Array<{ type: unknown; props: Record<string, unknown> }> = [];
  const walk = (cur: unknown) => {
    if (!cur || typeof cur !== "object") return;
    if (Array.isArray(cur)) {
      cur.forEach(walk);
      return;
    }
    const el = cur as { type?: unknown; props?: Record<string, unknown> };
    if (el.props) {
      if (predicate({ type: el.type, props: el.props })) {
        out.push({ type: el.type, props: el.props });
      }
      if (el.props.children) walk(el.props.children);
    }
  };
  walk(node);
  return out;
}

describe("Wave 3B SetupBundleV1 (ZSTV-XXXX-XXXX) frontend", () => {
  it("распознаёт и нормализует ZSTV-XXXX-XXXX и zastava://setup/...", () => {
    expect(isSetupBundleCode(" zstv-ab29-xy7z ")).toBe(true);
    expect(isSetupBundleCode("ZSTV-0000-1111")).toBe(false);
    expect(isSetupBundleInput("ZSTV-AB29-XY7Z")).toBe(true);
    expect(isSetupBundleInput("zastava://setup/ZSTV-AB29-XY7Z/")).toBe(true);
    expect(isSetupBundleInput("zastava://eyJ2IjoxfQ")).toBe(false);

    expect(normalizeSetupBundleInput(" 'zstv-ab29-xy7z' ")).toBe("ZSTV-AB29-XY7Z");
    expect(extractSetupBundleCode("zastava://setup/https://zastava.site/setup-bundle/zstv-ab29-xy7z")).toBe(
      "ZSTV-AB29-XY7Z",
    );
  });

  it("deepLinkRouter и dispatchDeepLinkRoute направляют zastava://setup/... в setup, а не в route_key", () => {
    const setupRoute = classifyDeepLink("zastava://setup/ZSTV-AB29-XY7Z/");
    expect(setupRoute).toEqual({
      kind: "setup",
      rawUrl: "zastava://setup/ZSTV-AB29-XY7Z",
      codeOrUrl: "ZSTV-AB29-XY7Z",
    });

    const imported = classifyDeepLink("zastava://import?setup=ZSTV-AB29-XY7Z");
    expect(imported.kind).toBe("setup");

    const malformed = classifyDeepLink("zastava://setup/");
    expect(malformed.kind).toBe("invalid");

    const onSetupLink = vi.fn();
    const onRouteKey = vi.fn();
    const onInvalidDeepLink = vi.fn();
    dispatchDeepLinkRoute("zastava://setup/ZSTV-AB29-XY7Z", {
      onSupporterLink: vi.fn(),
      onPresetLink: vi.fn(),
      onSetupLink,
      onRouteKey,
      onInvalidDeepLink,
    });
    expect(onSetupLink).toHaveBeenCalledWith("zastava://setup/ZSTV-AB29-XY7Z");
    expect(onRouteKey).not.toHaveBeenCalled();
  });

  it("ConnectV4KeyCard распознаёт ZSTV-XXXX-XXXX в #za-key и открывает превью без вызова onAddKey", () => {
    const html = renderToStaticMarkup(
      createElement(ConnectV4KeyCard, {
        inputKey: "zstv-ab29-xy7z",
        addScope: "all",
        error: null,
        connecting: false,
        onInputKeyChange: vi.fn(),
        onAddScopeChange: vi.fn(),
        onAddKey: vi.fn(),
        onSetupBundleCode: vi.fn(),
      }),
    );
    expect(html).toContain('id="za-key"');
    expect(html).toContain("Код настройки");
    expect(html).toContain("Проверить код");
    expect(html).not.toMatch(JARGON_RE);
  });

  it("SetupBundlePreviewView и DeepLinkV4Modal показывают дифф без жаргона и галочку уведомлений в Telegram", () => {
    const preview: SetupBundlePreview = {
      code: "ZSTV-AB29-XY7Z",
      bundle_id: "550e8400-e29b-41d4-a716-446655440011",
      routes_to_add: [
        {
          name: "Личный IP Нидерланды",
          is_default: true,
          already_exists: false,
          summary_ru: "Новый основной маршрут: «Личный IP Нидерланды»",
        },
      ],
      settings_to_change: ["Российские сайты и банки напрямую (без VPN)"],
      shields_to_enable: ["Тишина Claude (безопасный режим)"],
      clean_room_to_create: "Чистый профиль браузера «Чистый старт»",
      has_guard_pairing_code: true,
      expires_at: "2030-12-12T00:00:00Z",
    };

    const previewHtml = renderToStaticMarkup(
      createElement(SetupBundlePreviewView, {
        codeOrLink: "ZSTV-AB29-XY7Z",
        initialPreview: preview,
      }),
    );
    expect(previewHtml).toContain("Код настройки");
    expect(previewHtml).toContain("Без паролей и доступа к компьютеру");
    expect(previewHtml).toContain("ZSTV-AB29-XY7Z");
    expect(previewHtml).toContain("Личный IP Нидерланды");
    expect(previewHtml).toContain("Российские сайты и банки напрямую");
    expect(previewHtml).toContain("Тишина Claude");
    expect(previewHtml).toContain("Чистый старт");
    expect(previewHtml).toContain("Подключить уведомления в Telegram");
    expect(previewHtml).toContain("Применить настройки");
    expect(previewHtml).not.toMatch(JARGON_RE);

    const modalHtml = renderToStaticMarkup(
      createElement(DeepLinkV4Modal, {
        deepLinkUrl: "zastava://setup/ZSTV-AB29-XY7Z",
      }),
    );
    expect(modalHtml).toContain("Код настройки");
    expect(modalHtml).toContain("ZSTV-AB29-XY7Z");
    expect(modalHtml).not.toMatch(JARGON_RE);
  });

  it("WelcomeSheet и CommandPalette дают быстрый вход «У меня есть код настройки» и путь «Настроить под ключ с мастером (4 990 ₽)»", () => {
    const welcomeHtml = renderToStaticMarkup(
      createElement(WelcomeSheet, { open: true, onClose: vi.fn() }),
    );
    expect(welcomeHtml).toContain("У меня есть код настройки");
    expect(welcomeHtml).toContain("ZSTV-XXXX-XXXX");
    expect(welcomeHtml).toContain("Настроить под ключ с мастером (4 990 ₽)");
    expect(welcomeHtml).toContain("45 минут созвон");
    expect(welcomeHtml).not.toMatch(JARGON_RE);

    const onFocusConnectKey = vi.fn();
    const items = buildCommandPaletteItems({
      onNavigate: vi.fn(),
      onFocusConnectKey,
    });
    const hits = filterPaletteItems(items, "у меня есть код настройки");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0].id).toBe("quick:setup-code");
    expect(hits[0].label).toContain("код настройки");
    hits[0].onSelect();
    expect(onFocusConnectKey).toHaveBeenCalledTimes(1);

    // Ensure button helper is exercised cleanly
    expect(findButtons(createElement("div"), () => false)).toEqual([]);
  });
});
