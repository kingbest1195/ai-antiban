import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { openUrl } from "@tauri-apps/plugin-opener";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { Button } from "../../ui";
import {
  getGuardBridgeStatus,
  onGuardBridgeChanged,
  pairGuardBridge,
  disconnectGuardBridge,
  resetMockGuardBridgeStatus,
} from "../../utils/api/guardBridge";
import { Sidebar } from "../shell-v4/Sidebar";
import type { ShellV4Status } from "../shell-v4/types";
import { TelegramGuardModal } from "./TelegramGuardModal";

const hookMock = vi.hoisted(() => ({ directCall: false }));

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useState: ((init: unknown) =>
      hookMock.directCall
        ? [typeof init === "function" ? (init as () => unknown)() : init, vi.fn()]
        : actual.useState(init)) as typeof actual.useState,
    useRef: ((init: unknown) =>
      hookMock.directCall ? { current: init } : actual.useRef(init)) as typeof actual.useRef,
    useEffect: ((fn: () => void) => {
      if (!hookMock.directCall) return actual.useEffect(fn);
      return undefined;
    }) as typeof actual.useEffect,
    useCallback: ((fn: unknown, deps: unknown) =>
      hookMock.directCall ? fn : actual.useCallback(fn as never, deps as never)) as typeof actual.useCallback,
  };
});

vi.mock("@tauri-apps/plugin-opener", () => ({
  openUrl: vi.fn(async () => {}),
}));

const JARGON_RE =
  /\b(GuardBridge|Long-poll|Zero-Trust|Kill-Switch|Ed25519|Provisioning Bundle|ASN|DNSBL|Split-Tunneling|Failover)\b/i;

const BASE_STATUS: ShellV4Status = {
  protectionOn: true,
  checksPassed: 12,
  checksTotal: 13,
  attentionCount: 0,
  version: "4.2.0",
};

function findElements(
  node: unknown,
  predicate: (el: ReactElement<Record<string, unknown>>) => boolean,
  out: Array<ReactElement<Record<string, unknown>>> = [],
): Array<ReactElement<Record<string, unknown>>> {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const item of node) findElements(item, predicate, out);
    return out;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if (el.props) {
    if (predicate(el)) out.push(el);
    if (el.props.children) findElements(el.props.children, predicate, out);
  }
  return out;
}

describe("Mascot Telegram radio badge & TelegramGuardModal", () => {
  beforeEach(() => {
    resetMockGuardBridgeStatus();
    vi.clearAllMocks();
  });

  it("рендерит спокойную рацию рядом с Маскотом в Sidebar без красных бейджей и без hex-цветов", () => {
    const offHtml = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        onOpenTelegramGuard: vi.fn(),
        telegramConnected: false,
        status: BASE_STATUS,
      }),
    );

    expect(offHtml).toContain("za-tg-radio");
    expect(offHtml).not.toContain("za-tg-radio--on");
    expect(offHtml).toContain("Рация в Telegram");
    expect(offHtml).not.toContain("Ты ушёл, а я на связи");
    expect(offHtml).not.toContain("za-dot--danger");
    expect(offHtml).not.toContain("za-count--danger");
    expect(offHtml).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);

    const onHtml = renderToStaticMarkup(
      createElement(Sidebar, {
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        onOpenTelegramGuard: vi.fn(),
        telegramConnected: true,
        telegramDeviceLabel: "MacBook Pro",
        status: BASE_STATUS,
      }),
    );

    expect(onHtml).toContain("za-tg-radio za-tg-radio--on");
    expect(onHtml).toContain("На связи в Telegram");
    expect(onHtml).toContain("za-tg-radio__dot");
    expect(onHtml).toContain("MacBook Pro");
    expect(onHtml).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
  });

  it("клик по значку рации в Sidebar вызывает onOpenTelegramGuard", () => {
    const onOpenTelegramGuard = vi.fn();
    hookMock.directCall = true;
    try {
      const tree = Sidebar({
        section: "overview",
        onSelectSection: vi.fn(),
        onOpenPalette: vi.fn(),
        onOpenTelegramGuard,
        status: BASE_STATUS,
      });
      const radioBtns = findElements(
        tree,
        (el) => el.type === "button" && String(el.props.className ?? "").includes("za-tg-radio"),
      );
      expect(radioBtns).toHaveLength(1);
      (radioBtns[0].props.onClick as (() => void) | undefined)?.();
      expect(onOpenTelegramGuard).toHaveBeenCalledTimes(1);
    } finally {
      hookMock.directCall = false;
    }
  });

  it("TelegramGuardModal (выключен): человеческое объяснение без жаргона, форма 6-значного кода и кнопка бота", () => {
    const html = renderToStaticMarkup(
      createElement(TelegramGuardModal, {
        open: true,
        onClose: vi.fn(),
        guardian: true,
        initialStatus: {
          enabled: false,
          connected: false,
          device_label: "Компьютер",
          endpoint_url: "",
          last_ack_at: null,
        },
      }),
    );

    expect(html).toContain("Ты ушёл, а я на связи");
    expect(html).toContain("za-tg-modal__list");
    expect(html).toContain("zs-rows");
    expect(html).not.toContain("za-tg-modal__cards");
    expect(html).toContain("Уведомления при сбое");
    expect(html).toContain("Напишет в Telegram, если оборвётся VPN или сработает блокировка.");
    expect(html).toContain("Пульт с телефона");
    expect(html).toContain("Маршруты по ИИ, рестарт программ, бэкап в Бункер и трекер прогрева 72ч.");
    expect(html).toContain("Дойдёт даже без VPN");
    expect(html).toContain("Сигнал идёт напрямую, пока есть интернет.");
    expect(html.replace(/\u00a0/g, " ")).toContain("Zastava Pro: 199 ₽/мес (490 ₽ / 3 мес), тест 3 дня в боте, до 3 ПК");
    expect(html).toContain("490\u00a0₽\u00a0/\u00a03\u00a0мес");
    expect(html).toContain("Личном домашнем IP (без соседей)");
    expect(html).not.toContain("390 ₽");
    expect(html).not.toContain("1/1");
    expect(html).toContain("Открыть бота");
    expect(html).toContain("Подключить");
    expect(html).toContain('aria-label="6-значный код из Telegram-бота"');
    expect(html).not.toMatch(JARGON_RE);
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);

    hookMock.directCall = true;
    try {
      const tree = TelegramGuardModal({
        open: true,
        onClose: vi.fn(),
        initialStatus: {
          enabled: false,
          connected: false,
          device_label: "Компьютер",
          endpoint_url: "",
          last_ack_at: null,
        },
      });
      const botBtns = findElements(
        tree,
        (el) => el.type === Button && el.props.children === "Открыть бота",
      );
      expect(botBtns).toHaveLength(1);
      (botBtns[0].props.onClick as (() => void) | undefined)?.();
      expect(openUrl).toHaveBeenCalledWith(V4_TARIFFS_COPY.deepLinks.zastavaPro);
    } finally {
      hookMock.directCall = false;
    }
  });

  it("TelegramGuardModal (подключён): статус устройства, кнопка «Отключить» и синхронное событие onGuardBridgeChanged", async () => {
    const html = renderToStaticMarkup(
      createElement(TelegramGuardModal, {
        open: true,
        onClose: vi.fn(),
        initialStatus: {
          enabled: true,
          connected: true,
          device_label: "MacBook Pro",
          endpoint_url: "https://zastava.site",
          last_ack_at: 1_765_000_000,
        },
      }),
    );

    expect(html).toContain("На связи в Telegram");
    expect(html).toContain("MacBook Pro");
    expect(html).toContain("Отключить");
    expect(html).not.toMatch(JARGON_RE);

    const events: boolean[] = [];
    const unlisten = await onGuardBridgeChanged((s) => {
      if (s) events.push(s.connected);
    });

    const paired = await pairGuardBridge("ab-12c9", "MacBook Pro");
    expect(paired.connected).toBe(true);
    const disconnected = await disconnectGuardBridge();
    expect(disconnected.connected).toBe(false);
    expect((await getGuardBridgeStatus()).connected).toBe(false);
    expect(events).toEqual([true, false]);
    unlisten();
  });
});
