import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import {
  ERROR_CATALOG,
  ErrorDetailsSpoiler,
  MAX_VISIBLE_TOASTS,
  TOAST_CALM_AUTO_HIDE_MS,
  TRANSIENT_AUTO_RECOVER_MS,
  humanizeAppError,
  selectVisibleToasts,
} from "./index";
import type { ErrorCode } from "./types";
import { RouteUnavailableBanner } from "../../features/connect/RouteUnavailableBanner";
import { ToastsOverlay } from "../../features/popups/ToastsAndErrorsViews";

const BRAND_LATIN_WHITELIST = new Set(["VPN", "IP", "Kill-Switch", "Direct"]);

function countWords(text: string): number {
  return text.trim().split(/\s+/).filter(Boolean).length;
}

function findNonBrandLatinWords(text: string): string[] {
  const words = text.match(/[A-Za-z]+(?:-[A-Za-z]+)*/g) ?? [];
  return words.filter((w) => !BRAND_LATIN_WHITELIST.has(w));
}

describe("ErrorCatalog & humanizeAppError (§8.2)", () => {
  it("все записи каталога соблюдают title <= 5 слов, description <= 12 слов и 0 сырой латиницы", () => {
    const entries = Object.values(ERROR_CATALOG);
    expect(entries.length).toBeGreaterThanOrEqual(20);

    for (const entry of entries) {
      expect(countWords(entry.title), `${entry.code} title`).toBeLessThanOrEqual(5);
      expect(countWords(entry.description), `${entry.code} description`).toBeLessThanOrEqual(12);
      expect(findNonBrandLatinWords(entry.title), `${entry.code} title latin`).toEqual([]);
      expect(findNonBrandLatinWords(entry.description), `${entry.code} desc latin`).toEqual([]);
      if (entry.actionLabel) {
        expect(findNonBrandLatinWords(entry.actionLabel), `${entry.code} action latin`).toEqual([]);
      }
    }
  });

  it.each<[string | { code: string; message: string }, ErrorCode]>([
    ["entry DNS lookup timed out", "DNS_TIMEOUT"],
    ["entry DNS fallback found no addresses", "DNS_TIMEOUT"],
    ["Connection refused", "ROUTE_CONNECTION_REFUSED"],
    ["Connection not allowed by ruleset", "ROUTE_CONNECTION_REFUSED"],
    ["chained proxy connect timed out", "UPSTREAM_TIMEOUT"],
    ["ETIMEDOUT", "UPSTREAM_TIMEOUT"],
    ["PermissionDenied (os error 13)", "OS_PERMISSION_DENIED"],
    ["Access is denied", "OS_PERMISSION_DENIED"],
    ["Invalid SOCKS version", "INVALID_PROXY_FORMAT"],
    ["invalid proxy url: empty host", "INVALID_PROXY_FORMAT"],
    ["Key has no entry nodes", "KEY_CONFIG_INVALID"],
    ["TLS setup failed: unexpected eof", "TLS_HANDSHAKE_FAILED"],
    ["catalog v2 HTTP status 502", "REMOTE_HTTP_ERROR"],
    ["[ERR:APP_DIR_NOT_FOUND] Failed to resolve app data dir", "APP_DIR_NOT_FOUND"],
    ["[ERR:BACKGROUND_TASK_FAILED] Bunker status task failed: cancelled", "BACKGROUND_TASK_FAILED"],
    ["pbcopy failed: Clipboard busy", "CLIPBOARD_ERROR"],
    ["Failed to bind audit entry relay", "PROXY_RELAY_FAILED"],
    ["Connection hold superseded", "CONNECTION_HELD_BY_GUARD"],
    ["route key has expired", "ROUTE_EXPIRED"],
    ["срок действия ключа истёк", "ROUTE_EXPIRED"],
    ["Failed to open macOS network settings", "OS_SETTINGS_OPEN_FAILED"],
    ["Invalid IPv4 octet", "INVALID_IP_FORMAT"],
    [{ code: "guard_not_running", message: "raw" }, "ALLOW_GUARD_NOT_RUNNING"],
    [{ code: "blocked_by_manual_killswitch", message: "raw" }, "ALLOW_BLOCKED_BY_MANUAL_KILLSWITCH"],
    [{ code: "alert_stale", message: "raw" }, "ALLOW_ALERT_STALE"],
    [{ code: "audit_pending", message: "raw" }, "ALLOW_AUDIT_PENDING"],
    ["DISABLE_ADMIN_AUTH: macOS требует пароль администратора для снятия прокси", "SYSPROXY_DISABLE_ADMIN_AUTH"],
    [
      "Часть системных настроек сейчас восстановить нельзя (например, активный VPN держит временные настройки DNS, или журнал занят).",
      "SYSPROXY_PARTIAL_RESTORE",
    ],
    ["completely unexpected failure 999", "UNKNOWN_ERROR"],
  ])("нормализует %o в %s без сырого текста в title/description", (raw, expectedCode) => {
    const res = humanizeAppError(raw);
    expect(res.code).toBe(expectedCode);
    expect(findNonBrandLatinWords(res.title)).toEqual([]);
    expect(findNonBrandLatinWords(res.description)).toEqual([]);
  });

  it("маскирует IP в rawDetail и ErrorDetailsSpoiler при hideIpMode=true", () => {
    const res = humanizeAppError("Connection refused to 185.212.102.40:1080", { hideIpMode: true });
    expect(res.rawDetail).not.toContain("185.212.102.40");

    const htmlClosed = renderToStaticMarkup(
      createElement(ErrorDetailsSpoiler, {
        rawDetail: "entry DNS lookup timed out via 185.212.102.40",
        hideIpMode: true,
        title: "Адрес сервера не отвечает",
      }),
    );
    expect(htmlClosed).toContain("Детали для поддержки");
    expect(htmlClosed).not.toContain("entry DNS lookup timed out");
    expect(htmlClosed).not.toContain("185.212.102.40");
  });
});

describe("§12.3 п.2 — 6 flow-сценариев Error UX + DOM-гард", () => {
  it("1) транзиентный сбой < 4000 мс остаётся на Уровне 0 (Silent Auto-Recover)", () => {
    const h = humanizeAppError("entry DNS lookup timed out", { elapsedMs: TRANSIENT_AUTO_RECOVER_MS - 500 });
    expect(h.level).toBe(0);
  });

  it("2) падение entry > 4000 мс эскалируется на Уровень 2 и рендерит RouteUnavailableBanner на русском без сырого текста", () => {
    const h = humanizeAppError("entry DNS lookup timed out", { elapsedMs: TRANSIENT_AUTO_RECOVER_MS + 500 });
    expect(h.level).toBe(2);

    const html = renderToStaticMarkup(
      createElement(RouteUnavailableBanner, {
        banner: {
          route_id: "r-1",
          provider: "anthropic",
          reason: "unreachable",
          message: "entry DNS lookup timed out",
          vpn_conflict: null,
        },
        dismissLabel: "Скрыть",
        onOpenConnect: vi.fn(),
        onDismiss: vi.fn(),
      }),
    );
    expect(html).toContain("Проверьте интернет или переключитесь на другой маршрут.");
    expect(html).toContain("Детали для поддержки");
    expect(html).not.toContain("entry DNS lookup timed out");
  });

  it("3) конфликт стороннего VPN рендерится спокойной подсказкой без сырых терминов", () => {
    const html = renderToStaticMarkup(
      createElement(RouteUnavailableBanner, {
        banner: {
          route_id: "zst_main",
          provider: "openai",
          reason: "unreachable",
          message: "Connection refused",
          vpn_conflict: "Outline VPN",
        },
        dismissLabel: "Скрыть",
        onOpenConnect: vi.fn(),
        onDismiss: vi.fn(),
      }),
    );
    expect(html).toContain("Outline VPN");
    expect(html).not.toContain("Connection refused");
  });

  it("4) невалидный ключ (Invalid SOCKS version) -> Уровень 1, автоскрытие 5200мс, максимум 3 видимых тоста", () => {
    const h = humanizeAppError("Invalid SOCKS version");
    expect(h.level).toBe(1);
    expect(TOAST_CALM_AUTO_HIDE_MS).toBe(5200);
    expect(MAX_VISIBLE_TOASTS).toBe(3);

    const many = [1, 2, 3, 4, 5].map((i) => ({
      id: String(i),
      tone: "warn" as const,
      title: `Тост ${i}`,
    }));
    expect(selectVisibleToasts(many)).toHaveLength(3);
    expect(selectVisibleToasts(many)[0]?.id).toBe("5");

    const html = renderToStaticMarkup(
      createElement(ToastsOverlay, {
        toasts: many,
        onDismiss: vi.fn(),
        onClearAll: vi.fn(),
      }),
    );
    expect(html).toContain("Закрыть все");
  });

  it("5) PermissionDenied / background task failed -> русский заголовок + 1 кнопка", () => {
    const perm = humanizeAppError("PermissionDenied (os error 13)");
    expect(perm.level).toBe(2);
    expect(perm.title).toBe("Недостаточно прав доступа");
    expect(perm.actionLabel).toBe("Разрешить с паролем");

    const task = humanizeAppError("[ERR:BACKGROUND_TASK_FAILED] Bunker status task failed: join");
    expect(task.level).toBe(1);
    expect(task.title).toBe("Операция не завершилась");
    expect(task.actionLabel).toBe("Повторить");
  });

  it("6) AllowError / CONNECTION_HELD_BY_GUARD -> Уровень 3 (Critical Block)", () => {
    const held = humanizeAppError("Connection hold superseded");
    expect(held.level).toBe(3);
    expect(held.title).toBe("Запрос приостановлен");

    const stale = humanizeAppError({ code: "alert_stale", message: "stale" });
    expect(stale.level).toBe(3);
    expect(stale.title).toBe("Не удалось разрешить");
  });

  it("7) RouteUnavailableBanner при reason='expired' рендерит «Оставить этот IP (продлить)» и «Обновить статус»", () => {
    const html = renderToStaticMarkup(
      createElement(RouteUnavailableBanner, {
        banner: {
          route_id: "zst_gift_trial1",
          provider: "anthropic",
          reason: "expired",
          message: "срок действия ключа истёк",
        },
        dismissLabel: "Скрыть",
        onOpenConnect: vi.fn(),
        onDismiss: vi.fn(),
      }),
    );
    expect(html).toContain(ERROR_CATALOG.ROUTE_EXPIRED.description);
    expect(html).toContain("🔒 Оставить этот IP (продлить)");
    expect(html).toContain("Обновить статус");
    expect(html).not.toContain("Проверить ещё раз");
  });
});
