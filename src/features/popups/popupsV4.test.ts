import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import {
  DeepLinkV4Modal,
  Popups,
  ReleaseNotesView,
  SupportSheet,
  TrayPopoverWindow,
  TraySandboxRow,
  UpdateModal,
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
      label: "Прокси для ИИ · Профи 12 ГБ",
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

  it("SupportSheet содержит подпись о бесплатности, донаты, прогресс Цели #2 и кнопку отвязки ключа Стража", () => {
    const html = renderToStaticMarkup(
      createElement(SupportSheet, {
        open: true,
        onClose: () => {},
        supporter: {
          v: 1,
          kid: "k1",
          tier: "guardian",
          goal_id: "goal2_win_signing",
          issued_at: 1700000000,
          activated_at: 1700000000,
          nonce: "n1",
          tg_hash: "h1",
        },
        initialGoal1: {
          goal_id: "goal2_win_signing",
          target_rub: 15000,
          raised_rub: 4500,
          carryover_rub: 1200,
          guardians_count: 9,
          percent: 30,
          goal1_completed: true,
          updated_at_utc: "2026-12-21T11:30:00Z",
        },
      }),
    );
    expect(html).toContain("Застава бесплатна и денег за неё не берут");
    expect(html).toContain("✓ Цель #1 (Apple Developer) собрана");
    expect(html).toContain("Цель #2 · Подпись Windows");
    expect(html).toContain("перенос из Цели #1");
    expect(html).toContain("190 ₽");
    expect(html).toContain("+7 дн. Pro");
    expect(html).toContain("490 ₽");
    expect(html).toContain("Золотой плащ + 1 мес. Pro");
    expect(html).toContain("990 ₽");
    expect(html).toContain("Изумруд + прокси + 3 мес. Pro");
    expect(html).toContain("2 490 ₽");
    expect(html).toContain("Все плащи + 2 инвайта + 6 мес. Pro");
    expect(html).toContain("Прогресс Цели #2");
    expect(html).toContain("Отвязать ключ Стража");
  });

  it("WelcomeSheet и WeekInAiSheet рендерят 3 сценария и вторую карточку VpnBetrayalsCard", () => {
    const welcomeHtml = renderToStaticMarkup(
      createElement(WelcomeSheet, { open: true, onClose: () => {} }),
    );
    expect(welcomeHtml).toContain("Если связь рвётся,");
    expect(welcomeHtml).toContain("У меня есть ключ или подписка");
    expect(welcomeHtml).toContain("Я работаю через свой VPN");
    expect(welcomeHtml).toContain("Прокси для ИИ, 5 дней бесплатно");
    expect(welcomeHtml).toContain("Разберусь сам");
    expect(welcomeHtml).not.toContain("4 990");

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
      longest_session_mins: 200,
      night_hours_count: 3,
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
    expect(weekHtml).toContain("Ваша неделя в ИИ");
    expect(weekHtml).toContain("4:5 (Threads)");
    expect(weekHtml).toContain("16:9");
    expect(weekHtml).toContain("Скрыть страну/VPN");
    expect(weekHtml).toContain("Сохранить PNG (4:5)");
    expect(weekHtml).toContain("Скопировать итоги текстом");
    expect(weekHtml).toContain("3ч 20м");
    expect(weekHtml).toContain('aria-checked="true" aria-label="Скрыть страну/VPN"');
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

  it("TrayPopoverWindow при tz_exit_pending === true (холодный старт) показывает нейтральный статус ожидания без ложного несовпадения", () => {
    const pendingHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          tz_synced: false,
          home_tz: null,
          home_tz_label: null,
          synced_target_tz: null,
          tz_matches_exit: false,
          tz_exit_pending: true,
        },
      }),
    );
    expect(pendingHtml).toContain('data-testid="tray-tz-pending"');
    expect(pendingHtml).toContain("Определяем пояс выхода…");
    expect(pendingHtml).not.toContain('data-testid="tray-tz-unsynced"');
    expect(pendingHtml).not.toContain("Синхронизировать");
  });

  it("computeTrayPopoverWindowHeight зажимает высоту в [240, 580] с учётом отступа (+12px)", () => {
    expect(computeTrayPopoverWindowHeight(150)).toBe(240);
    expect(computeTrayPopoverWindowHeight(320)).toBe(332);
    expect(computeTrayPopoverWindowHeight(320.2)).toBe(333);
    expect(computeTrayPopoverWindowHeight(575)).toBe(580);
    expect(computeTrayPopoverWindowHeight(0)).toBe(580);
    expect(computeTrayPopoverWindowHeight(Number.NaN)).toBe(580);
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
    expect(html).toContain("Баланс инструментов");
    expect(html).toContain("Antigravity");
    expect(html).toContain("60%");
    expect(html).toContain("Claude");
    expect(html).toContain("40%");

    const wideHtml = renderToStaticMarkup(
      createElement(WeekInAiSheet, {
        open: true,
        onClose: () => {},
        initialSummary: summary,
        initialFormat: "16:9",
      }),
    );
    expect(wideHtml).toContain('data-format="16:9"');
    expect(wideHtml).toContain("Сохранить PNG (16:9)");
    expect(wideHtml).toContain("za-share--wide");
  });

  it("F1: UpdateModal при отсутствии обновления показывает актуальную версию, без кнопки обновления и фолбэк-версии", () => {
    const html = renderToStaticMarkup(
      createElement(UpdateModal, {
        initialUpdate: {
          current_version: "4.1.0",
          latest_version: "4.1.0",
          update_available: false,
          release_name: "Zastava v4.1.0",
          release_notes: "",
          release_url: "https://github.com/kingbest1195/ai-antiban/releases/tag/v4.1.0",
        },
        onClose: () => {},
      }),
    );
    expect(html).toContain("Установлена актуальная версия v4.1.0");
    expect(html).toContain("Закрыть");
    expect(html).toContain("Проверить снова");
    expect(html).not.toContain("Обновить и перезапустить");
    expect(html).not.toContain("4.0.1");
    expect(html).not.toContain("4.0.2");
  });

  it("F1: UpdateModal при наличии обновления показывает кнопку «Обновить и перезапустить»", () => {
    const html = renderToStaticMarkup(
      createElement(UpdateModal, {
        initialUpdate: {
          current_version: "4.0.1",
          latest_version: "4.1.0",
          update_available: true,
          release_name: "Zastava v4.1.0",
          release_notes: "- Фикс автообновления",
          release_url: "https://github.com/kingbest1195/ai-antiban/releases/tag/v4.1.0",
        },
        onClose: () => {},
      }),
    );
    expect(html).toContain("Вышла Застава 4.1.0");
    expect(html).toContain("Обновить и перезапустить");
    expect(html).toContain("Фикс автообновления");
  });

  it("F6: TrayPopoverWindow и WeekInAiSheet пробрасывают статус Стража (guardian) в WatchdogMascot", () => {
    const trayGuardianHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: BASE_TRAY_STATE,
        isGuardian: true,
      }),
    );
    expect(trayGuardianHtml).toContain('data-mascot-guardian="true"');
    expect(trayGuardianHtml).toContain("is-gold");
    expect(trayGuardianHtml).toContain('data-mascot-mood="m-on"');

    // При выключенной защите в трее маскот переходит в сонное настроение m-off
    const trayOffHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: { ...BASE_TRAY_STATE, protection_active: false },
        isGuardian: true,
      }),
    );
    expect(trayOffHtml).toContain('data-mascot-mood="m-off"');
    expect(trayOffHtml).toContain("m-off");

    const weekSummary: AiRhythmSummary = {
      window_days: 7,
      product_totals: [{ product: "claude", hits: 20, share_pct: 100 }],
      top_product: "claude",
      top_stack: ["claude"],
      peak_local_hour: 22,
      hours_local: Array.from({ length: 24 }, (_, h) => (h === 22 ? 20 : 0)),
      total_ai_hits: 20,
      active_days: 5,
      estimated_ai_hours: 4,
      total_intercepted_leaks: 0,
      window_intercepted_leaks: 0,
      leak_free_streak_days: 5,
      payments_without_kyc: 1,
      is_first_session: false,
    };
    const weekGuardianHtml = renderToStaticMarkup(
      createElement(WeekInAiSheet, {
        open: true,
        onClose: () => {},
        initialSummary: weekSummary,
        isGuardian: true,
      }),
    );
    expect(weekGuardianHtml).toContain('data-mascot-guardian="true"');
    expect(weekGuardianHtml).toContain("is-gold");
    expect(weekGuardianHtml).toContain("Страж Заставы");
  });

  it("R4: TrayPopoverWindow и TraySandboxRow покрывают все состояния песочницы (нет профиля, готова, запущена, tainted, killswitch, ошибка)", () => {
    const emptyHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          clean_room_profile_id: null,
          clean_room_profile_label: null,
        },
      }),
    );
    expect(emptyHtml).toContain('data-testid="tray-sandbox-row"');
    expect(emptyHtml).toContain("Профиль ещё не создан");
    expect(emptyHtml).toContain("Выбрать");

    const readyHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          clean_room_profile_id: "cr-1",
          clean_room_profile_label: "Основная",
          clean_room_route_label: "Через ваш VPN",
          clean_room_profile_status: "clean",
          clean_room_sandbox_running: false,
        },
      }),
    );
    expect(readyHtml).toContain("Основная · Через ваш VPN");
    expect(readyHtml).toContain("Открыть");
    expect(readyHtml).not.toContain("Перезапустить");

    const runningHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          clean_room_profile_id: "cr-1",
          clean_room_profile_label: "Работа US",
          clean_room_route_label: "US Proxy 1",
          clean_room_profile_status: "clean",
          clean_room_sandbox_running: true,
        },
      }),
    );
    expect(runningHtml).toContain("Работа US · US Proxy 1 · Запущена");
    expect(runningHtml).toContain("Перезапустить");

    const taintedHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          clean_room_profile_id: "cr-2",
          clean_room_profile_label: "Старая",
          clean_room_profile_status: "tainted",
        },
      }),
    );
    expect(taintedHtml).toContain("Старая · Профиль отмечен");
    expect(taintedHtml).toContain("Открыть");

    const killswitchHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: {
          ...BASE_TRAY_STATE,
          manual_killswitch: true,
          clean_room_profile_id: "cr-1",
          clean_room_profile_label: "Основная",
          clean_room_profile_status: "clean",
        },
      }),
    );
    expect(killswitchHtml).toContain("Основная · ИИ на паузе");
    expect(killswitchHtml).toContain("disabled");

    const errorRowHtml = renderToStaticMarkup(
      createElement(TraySandboxRow, {
        profileId: "cr-1",
        profileLabel: "Основная",
        routeLabel: "US Proxy 1",
        profileStatus: "clean",
        sandboxRunning: false,
        manualKillswitch: false,
        launching: false,
        errorText: "Запуск песочницы заблокирован проверкой безопасности",
        onLaunch: () => {},
        onOpenCleanRoom: () => {},
      }),
    );
    expect(errorRowHtml).toContain('data-testid="tray-sandbox-error"');
    expect(errorRowHtml).toContain("Запуск песочницы заблокирован проверкой безопасности");
  });

  it("R5: UpdateModal и ReleaseNotesView рендерят полный Markdown без обрезки 4 строк и отсекают «Скачать и обновиться»", () => {
    const fullMarkdown = [
      "## Застава 4.1.0 — Большой релиз",
      "",
      "Релиз с **полной** поддержкой `Clean Room` и улучшенным треем.",
      "",
      "---",
      "",
      "### Что исправлено в 4.1.0",
      "",
      "#### Песочница и трей",
      "- Пункт первый: запуск из трея",
      "- Пункт второй: статус **Запущена**",
      "- Пункт третий: выбор профиля",
      "* Пункт четвёртый: `select_clean_profile`",
      "* Пункт пятый: не должен обрезаться!",
      "* Пункт шестой: скролл в мини-окне",
      "",
      "1. Шаг один",
      "2. Шаг два",
      "",
      "---",
      "",
      "### Скачать и обновиться",
      "",
      "| Платформа | Файл | Как установить |",
      "| :--- | :--- | :--- |",
      "| macOS | `Zastava_4.1.0_universal.dmg` | Откройте `.dmg` |",
      "| Windows | `Zastava_4.1.0_x64-setup.exe` / `Zastava_4.1.0_windows-x64-portable.zip` | Запустите |",
      "",
      "> **Честно об ограничениях:** подробности в [CHANGELOG.md](https://github.com/kingbest1195/ai-antiban/blob/main/CHANGELOG.md).",
    ].join("\n");

    const modalHtml = renderToStaticMarkup(
      createElement(UpdateModal, {
        initialUpdate: {
          current_version: "4.0.1",
          latest_version: "4.1.0",
          update_available: true,
          release_name: "Zastava v4.1.0",
          release_notes: fullMarkdown,
          release_url: "https://github.com/kingbest1195/ai-antiban/releases/tag/v4.1.0",
        },
        onClose: () => {},
      }),
    );

    expect(modalHtml).toContain('data-testid="release-notes-scroll"');
    expect(modalHtml).toContain("zp-rel--scroll");
    expect(modalHtml).toContain("Застава 4.1.0 — Большой релиз");
    expect(modalHtml).toContain("<strong>полной</strong>");
    expect(modalHtml).toContain("Clean Room");
    expect(modalHtml).toContain("Пункт пятый: не должен обрезаться!");
    expect(modalHtml).toContain("Пункт шестой: скролл в мини-окне");
    expect(modalHtml).toContain("<ol");
    expect(modalHtml).toContain("Шаг два");
    expect(modalHtml).toContain("<blockquote");
    expect(modalHtml).toContain('href="https://github.com/kingbest1195/ai-antiban/blob/main/CHANGELOG.md"');
    expect(modalHtml).not.toContain("Скачать и обновиться");
    expect(modalHtml).not.toContain(".dmg");
    expect(modalHtml).not.toContain(".exe");
    expect(modalHtml).not.toContain(".zip");

    const emptyViewHtml = renderToStaticMarkup(createElement(ReleaseNotesView, { notes: "   " }));
    expect(emptyViewHtml).toBe("");
  });

  it("F2: TrayPopoverWindow показывает статус «Рация в Telegram» (На связи / Выключена), подсказку ✕ и выход", () => {
    const offHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: BASE_TRAY_STATE,
        telegramConnected: false,
      }),
    );
    expect(offHtml).toContain('data-testid="tray-telegram-radio"');
    expect(offHtml).toContain("Рация в Telegram");
    expect(offHtml).toContain("Выключена");
    expect(offHtml).toContain("Крестик ✕ сворачивает в трей");
    expect(offHtml).toContain("Выйти и отключить защиту");

    const onHtml = renderToStaticMarkup(
      createElement(TrayPopoverWindow, {
        initialState: BASE_TRAY_STATE,
        telegramConnected: true,
      }),
    );
    expect(onHtml).toContain("Рация в Telegram");
    expect(onHtml).toContain("На связи");
    expect(onHtml).toContain("zp-row__s--ok");
  });

  it("L1B: QuitModal и ShutdownModal рендерятся в DS v5.1 (za5-sheet-dlg, za5-sh-dh, без legacy zp-win)", () => {
    const quitHtml = renderToStaticMarkup(
      createElement(Popups, {
        kind: "quit",
        quitProps: { tzSynced: true, homeTzLabel: "Москва" },
      }),
    );
    expect(quitHtml).toContain("za5-sheet-dlg");
    expect(quitHtml).toContain("za5-sh-dh");
    expect(quitHtml).toContain("za5-sh-db-wrap");
    expect(quitHtml).toContain("Выйти и отключить защиту?");
    expect(quitHtml).toContain("Часовой пояс вернём на Москва");
    expect(quitHtml).not.toContain("zp-win");

    const shutdownHtml = renderToStaticMarkup(
      createElement(Popups, {
        kind: "shutdown",
        shutdownProps: { homeTzLabel: "Москва" },
      }),
    );
    expect(shutdownHtml).toContain("za5-sheet-dlg");
    expect(shutdownHtml).toContain("za5-sh-dh");
    expect(shutdownHtml).toContain("za5-sh-list");
    expect(shutdownHtml).toContain('role="progressbar"');
    expect(shutdownHtml).toContain("Возвращаю настройки на место");
    expect(shutdownHtml).not.toContain("zp-win");
  });
});
