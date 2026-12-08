import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import { RECOVERY_TOAST_AUTO_CLOSE_MS, RecoveryToastView } from "./RecoveryToastView";

describe("RecoveryToastView", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("рендерит зелёную карточку восстановления с IP и страной (с учётом hideIpMode)", () => {
    const htmlVisible = renderToStaticMarkup(
      createElement(RecoveryToastView, {
        payload: { ip: "185.212.102.40", country: "NL", pinned: true, restored_count: 1 },
        hideIpMode: false,
        onDismiss: () => {},
      }),
    );
    expect(htmlVisible).toContain("VPN вернулся — можно работать");
    expect(htmlVisible).toContain("Закреплён");
    expect(htmlVisible).toContain("185.212.102.40");
    expect(htmlVisible).toContain("zs-recovery-card");

    const htmlMasked = renderToStaticMarkup(
      createElement(RecoveryToastView, {
        payload: { ip: "185.212.102.40", country: "NL", pinned: false, restored_count: 1 },
        hideIpMode: true,
        onDismiss: () => {},
      }),
    );
    expect(htmlMasked).toContain("Доверен");
    expect(htmlMasked).not.toContain("185.212.102.40");
  });

  it("задаёт таймер автозакрытия ровно 4000 мс", () => {
    expect(RECOVERY_TOAST_AUTO_CLOSE_MS).toBe(4000);
  });
});
