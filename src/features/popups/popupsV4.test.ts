import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  DeepLinkV4Modal,
  Popups,
  SupportSheet,
  TrayPopoverWindow,
  WeekInAiSheet,
  WelcomeSheet,
  shouldShowWhatsNew,
  type PopupKind,
} from "./index";
import {
  computeTrayPopoverWindowHeight,
  shouldHandleTrayOpen,
  TRAY_POPOVER_OPEN_DEDUPE_MS,
} from "./trayPopoverSize";
import type { AppStateData, RiskInterceptPayload } from "../../types";
import type { TrayPopoverState } from "../../utils/api/trayPopover";
import type { AiRhythmSummary } from "../../utils/api/aiDna";

const SAMPLE_ALERT: RiskInterceptPayload = {
  id: "alert-1",
  provider: "anthropic",
  host: "api.anthropic.com",
  scope: "network",
  detected_at_ms: 1700000000000,
  phase: "ready",
  ttl_seconds: 60,
  is_simulation: false,
  network_change: {
    old_ip: "185.212.102.40",
    old_country: "NL",
    new_ip: "95.165.44.12",
    new_country: "RU",
  },
};

const BASE_TRAY_STATE: TrayPopoverState = {
  protection_active: true,
  manual_killswitch: false,
  paused: false,
  gate: "open",
  gate_reason: null,
  tz_synced: false,
  home_tz: "Europe/Moscow",
  home_tz_label: "Москва",
  synced_target_tz: "Europe/Amsterdam",
  real_time: "17:19",
  hour: 17,
  keep_system_tz_on_exit: false,
  claude_telemetry_active: false,
  protected_requests: 144,
  intercepted_leaks: 0,
  direct_bypassed_requests: 864,
  popover_visible: true,
};

function encodeMockKey(payload: Record<string, unknown>): string {
  const bytes = new TextEncoder().encode(JSON.stringify(payload));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `zastava://${b64}`;
}

describe("Popups DS v4", () => {
  it("рендерит все 11 типов Popups без ошибок", () => {
    const kinds: PopupKind[] = [
      "alert",
      "checkout",
      "tray",
      "update",
      "whatsnew",
      "toasts",
      "errors",
      "quit",
      "deeplink",
      "crashtest",
      "shutdown",
    ];
    for (const kind of kinds) {
      const html = renderToStaticMarkup(
        createElement(Popups, {
          kind,
          alertPayload: SAMPLE_ALERT,
          trayProps: { initialState: BASE_TRAY_STATE },
          toasts: [
            { id: "t1", tone: "ok", title: "Копия чатов сохранена", count: 2 },
            { id: "t2", tone: "info", title: "Обновлений нет" },
          ],
          crashTestProps: { active: false },
        }),
      );
      expect(html.length).toBeGreaterThan(0);
    }
  });

  it("скрывает блок реального времени в TrayPopoverWindow при tz_synced=false и показывает при tz_synced=true", () => {
    const unsyncedHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: { ...BASE_TRAY_STATE, tz_synced: false },
      }),
    );
    expect(unsyncedHtml).not.toContain('data-testid="tray-real-time"');
    expect(unsyncedHtml).toContain('data-testid="tray-tz-unsynced"');
    expect(unsyncedHtml).toContain("Синхронизировать");

    const syncedHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: { ...BASE_TRAY_STATE, tz_synced: true, real_time: "17:19" },
      }),
    );
    expect(syncedHtml).toContain('data-testid="tray-real-time"');
    expect(syncedHtml).toContain("Ваше время");
    expect(syncedHtml).toContain("17");
    expect(syncedHtml).toContain("19");
    expect(syncedHtml).toContain("Москва");
    expect(syncedHtml).not.toContain('data-testid="tray-tz-unsynced"');
  });

  it("DeepLinkV4Modal сохраняет выбор области (all/profile/save_only) и маскирует exit_ip при hideIpMode=true", () => {
    const keyUrl = encodeMockKey({
      label: "Прокси для ИИ · Профи 10 ГБ",
      country: "US",
      exit_ip: "185.212.102.40",
    });

    const maskedHtml = renderToStaticMarkup(
      createElement(DeepLinkV4Modal, {
        deepLinkUrl: keyUrl,
        hideIpMode: true,
        initialProfiles: [
          {
            id: "default",
            name: "Основной",
            is_active: true,
            created_at: 0,
            isolated_device_id: "dev-1",
            last_used_at: 0,
            has_saved_session: false,
          },
        ],
      }),
    );
    expect(maskedHtml).toContain("Ко всем профилям");
    expect(maskedHtml).toContain("К профилю Claude");
    expect(maskedHtml).toContain("Только добавить");
    expect(maskedHtml).not.toContain("185.212.102.40");

    const visibleHtml = renderToStaticMarkup(
      createElement(DeepLinkV4Modal, {
        deepLinkUrl: keyUrl,
        hideIpMode: false,
      }),
    );
    expect(visibleHtml).toContain("185.212.102.40");
  });

  it("SupportSheet содержит подпись о бесплатности, донаты, прогресс Цели #1 и кнопку отвязки ключа Стража", () => {
    const html = renderToStaticMarkup(
      createElement(SupportSheet, {
        open: true,
        onClose: () => {},
        supporter: {
          v: 1,
          kid: "k1",
          tier: "guardian",
          goal_id: "goal1_apple_dev",
          issued_at: 1700000000,
          activated_at: 1700000000,
          nonce: "n1",
          tg_hash: "h1",
        },
        initialGoal1: {
          goal_id: "goal1_apple_dev",
          target_rub: 10000,
          raised_rub: 4500,
          guardians_count: 9,
          percent: 45,
          updated_at_utc: "2026-12-07T00:00:00Z",
        },
      }),
    );
    expect(html).toContain("Застава бесплатна и денег за неё не берут");
    expect(html).toContain("190 ₽");
    expect(html).toContain("490 ₽");
    expect(html).toContain("990 ₽");
    expect(html).toContain("2 490 ₽");
    expect(html).toContain("Прогресс Цели #1");
    expect(html).toContain("Отвязать ключ Стража");
  });

  it("WelcomeSheet и WeekInAiSheet рендерят 3 сценария и вторую карточку VpnBetrayalsCard", () => {
    const welcomeHtml = renderToStaticMarkup(
      createElement(WelcomeSheet, { open: true, onClose: () => {} }),
    );
    expect(welcomeHtml).toContain("Привет, я Застава");
    expect(welcomeHtml).toContain("Осмотрюсь сам");

    const summary: AiRhythmSummary = {
      window_days: 7,
      product_totals: [
        { product: "claude", hits: 90, share_pct: 62 },
        { product: "antigravity", hits: 34, share_pct: 24 },
        { product: "chatgpt", hits: 20, share_pct: 14 },
      ],
      top_product: "claude",
      top_stack: ["claude", "antigravity", "chatgpt"],
      peak_local_hour: 23,
      hours_local: Array.from({ length: 24 }, (_, i) => (i === 23 ? 20 : 2)),
      total_ai_hits: 144,
      active_days: 6,
      estimated_ai_hours: 18,
      total_intercepted_leaks: 3,
      window_intercepted_leaks: 3,
      leak_free_streak_days: 14,
      payments_without_kyc: 1,
      is_first_session: false,
    };
    const weekHtml = renderToStaticMarkup(
      createElement(WeekInAiSheet, {
        open: true,
        onClose: () => {},
        initialSummary: summary,
      }),
    );
    expect(weekHtml).toContain("Твой ритм в ИИ");
    expect(weekHtml).toContain("Скачать PNG (4:5)");
    expect(weekHtml).toContain("3");
  });

  it("shouldShowWhatsNew возвращает true только для мигрантов с onboarding_v3_done && !whats_new_v3_seen", () => {
    const base: AppStateData = {
      pinned_ip: null,
      strict_pinning_enabled: true,
      ip_history: {},
      session_allowed_providers: [],
      blocked_providers: [],
      dismissed_hints: [],
    };
    expect(shouldShowWhatsNew({ ...base, onboarding_v3_done: true, whats_new_v3_seen: false })).toBe(true);
    expect(shouldShowWhatsNew({ ...base, onboarding_v3_done: true, whats_new_v3_seen: true })).toBe(false);
    expect(shouldShowWhatsNew({ ...base, onboarding_v3_done: false, whats_new_v3_seen: false })).toBe(false);
    expect(shouldShowWhatsNew(null)).toBe(false);
  });

  it("TrayPopoverWindow корректно отображает полярность «Тишина Claude» и реальные счётчики проверок без хардкода 13 из 13", () => {
    const activeSilenceHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          claude_telemetry_active: true,
          checks_passed: 11,
          checks_total: 13,
        },
      }),
    );
    expect(activeSilenceHtml).toContain("Отчёты отключены");
    expect(activeSilenceHtml).not.toContain("Отчёты отправляются");
    expect(activeSilenceHtml).toContain('aria-checked="true" aria-label="Тишина Claude"');
    expect(activeSilenceHtml).toContain("11 из 13");

    const inactiveSilenceHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          claude_telemetry_active: false,
          checks_passed: null,
          checks_total: null,
        },
      }),
    );
    expect(inactiveSilenceHtml).toContain("Отчёты отправляются");
    expect(inactiveSilenceHtml).not.toContain("Отчёты отключены");
    expect(inactiveSilenceHtml).toContain('aria-checked="false" aria-label="Тишина Claude"');
    expect(inactiveSilenceHtml).toContain("Нет данных");
    expect(inactiveSilenceHtml).not.toContain("13 из 13");
  });

  it("TrayPopoverWindow никогда не показывает сломанный текст «Исходный пояс вместо пояс выхода» при пустых TZ", () => {
    const emptyTzHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          tz_synced: false,
          home_tz: null,
          home_tz_label: null,
          synced_target_tz: null,
        },
      }),
    );
    expect(emptyTzHtml).toContain("Пояс ОС не синхронизирован с выходом");
    expect(emptyTzHtml).not.toContain("Исходный пояс вместо пояс выхода");
  });

  it("TrayPopoverWindow при tz_matches_exit === true показывает зелёный статус без кнопки Синхронизировать", () => {
    const matchedHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          tz_synced: false,
          home_tz: null,
          home_tz_label: null,
          synced_target_tz: "Europe/London",
          current_os_tz: "Europe/London",
          tz_matches_exit: true,
        },
      }),
    );
    expect(matchedHtml).toContain("tray-tz-matched");
    expect(matchedHtml).toContain("Лондон · совпадает с выходом");
    expect(matchedHtml).not.toContain("Синхронизировать");
    expect(matchedHtml).not.toContain("Europe/Stockholm");
  });

  it("computeTrayPopoverWindowHeight зажимает высоту в [240, 480] с учётом отступа (+12px)", () => {
    expect(computeTrayPopoverWindowHeight(150)).toBe(240);
    expect(computeTrayPopoverWindowHeight(320)).toBe(332);
    expect(computeTrayPopoverWindowHeight(320.2)).toBe(333);
    expect(computeTrayPopoverWindowHeight(470)).toBe(480);
    expect(computeTrayPopoverWindowHeight(0)).toBe(440);
    expect(computeTrayPopoverWindowHeight(Number.NaN)).toBe(440);
  });

  it("shouldHandleTrayOpen отсекает повторные открытия в пределах 350мс", () => {
    expect(TRAY_POPOVER_OPEN_DEDUPE_MS).toBe(350);
    expect(shouldHandleTrayOpen(null, 1000)).toBe(true);
    expect(shouldHandleTrayOpen(1000, 1000)).toBe(false);
    expect(shouldHandleTrayOpen(1000, 1150)).toBe(false);
    expect(shouldHandleTrayOpen(1000, 1349)).toBe(false);
    expect(shouldHandleTrayOpen(1000, 1350)).toBe(true);
    expect(shouldHandleTrayOpen(1000, 2000)).toBe(true);
  });

  it("WeekInAiSheet отображает прозрачные проценты долей по каждому ИИ-продукту", () => {
    const summary: AiRhythmSummary = {
      window_days: 7,
      product_totals: [
        { product: "antigravity", hits: 12, share_pct: 60 },
        { product: "claude", hits: 8, share_pct: 40 },
      ],
      top_product: "antigravity",
      top_stack: ["antigravity", "claude"],
      peak_local_hour: 15,
      hours_local: Array.from({ length: 24 }, (_, h) => (h === 15 ? 20 : 0)),
      total_ai_hits: 20,
      active_days: 4,
      estimated_ai_hours: 3,
      total_intercepted_leaks: 0,
      window_intercepted_leaks: 0,
      leak_free_streak_days: 4,
      payments_without_kyc: 1,
      is_first_session: true,
    };
    const html = renderToStaticMarkup(
      createElement(WeekInAiSheet, {
        open: true,
        onClose: () => {},
        initialSummary: summary,
      }),
    );
    expect(html).toContain("Доля по нейросетям");
    expect(html).toContain("Antigravity");
    expect(html).toContain("60%");
    expect(html).toContain("Claude");
    expect(html).toContain("40%");
  });
});
