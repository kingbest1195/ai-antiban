import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  disconnectGuardBridge,
  getGuardBridgeStatus,
  normalizeGuardPairingCode,
  pairGuardBridge,
  resetMockGuardBridgeStatus,
} from "../../../utils/api/guardBridge";
import { SettingsV4Screen } from "../SettingsV4Screen";
import { TelegramGuardRow } from "./TelegramGuardRow";

const JARGON_RE =
  /\b(GuardBridge|Long-poll|Zero-Trust|Kill-Switch|Ed25519|Provisioning Bundle|ASN|DNSBL|Split-Tunneling)\b/i;

describe("TelegramGuardRow & GuardBridge API (F3)", () => {
  beforeEach(() => {
    resetMockGuardBridgeStatus();
  });

  it("по умолчанию выключен и показывает спокойное объяснение без жаргона, замков и апселлов в SettingsV4Screen", () => {
    const html = renderToStaticMarkup(
      createElement(SettingsV4Screen, {
        autoUpdateEnabled: true,
        onToggleAutoUpdate: vi.fn(async () => {}),
      }),
    );

    expect(html).toContain("Уведомления и пульт в Telegram");
    expect(html).toContain(
      "Выключено по умолчанию — программа ничего не отправляет, пока вы сами не введёте 6-значный код из Telegram-бота",
    );
    expect(html).toContain("Подключить по коду");
    expect(html).toContain('aria-label="6-значный код из Telegram-бота"');
    expect(html).not.toMatch(JARGON_RE);
    expect(html).not.toContain("ограниченный режим");
  });

  it("рендерит подключённое состояние устройства и кнопку «Отключить» без красных точек и замков", () => {
    const html = renderToStaticMarkup(
      createElement(TelegramGuardRow, {
        initialStatus: {
          enabled: true,
          connected: true,
          device_label: "MacBook Pro",
          endpoint_url: "https://zastava.site",
          last_ack_at: 1_765_000_000,
        },
      }),
    );

    expect(html).toContain("Уведомления и пульт в Telegram");
    expect(html).toContain("MacBook Pro");
    expect(html).toContain("Отключить");
    expect(html).toContain("zs-row__icon--ok");
    expect(html).not.toContain("zs-row__icon--danger");
    expect(html).not.toContain("lucide-lock");
    expect(html).not.toMatch(JARGON_RE);
  });

  it("API-обёртки поддерживают нормализацию кода, подключение и отключение в browser-mock", async () => {
    expect(normalizeGuardPairingCode(" ab-12 c9 ")).toBe("AB12C9");

    const initial = await getGuardBridgeStatus();
    expect(initial.enabled).toBe(false);
    expect(initial.connected).toBe(false);

    await expect(pairGuardBridge("123")).rejects.toThrow("6-значный");

    const paired = await pairGuardBridge("ab-12c9", "My Mac");
    expect(paired.enabled).toBe(true);
    expect(paired.connected).toBe(true);
    expect(paired.device_label).toBe("My Mac");

    const afterDisconnect = await disconnectGuardBridge();
    expect(afterDisconnect.enabled).toBe(false);
    expect(afterDisconnect.connected).toBe(false);
    expect(afterDisconnect.last_ack_at).toBeNull();
  });
});
