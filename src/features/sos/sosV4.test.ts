import { createElement, type ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { openUrl } from "@tauri-apps/plugin-opener";
import { V4_TARIFFS_COPY } from "../../shared/copy/ru/v4ShellCopy";
import { Button } from "../../ui";
import { SosV4Screen } from "./SosV4Screen";
import { TurnkeyHelpCard } from "./TurnkeyHelpCard";

vi.mock("@tauri-apps/plugin-opener", () => ({
  openUrl: vi.fn(async () => {}),
}));

describe("SosV4Screen", () => {
  it("renders 4 Segmented tabs, anti-KYC PersonaBranch, and Gemini403Card", () => {
    const html = renderToStaticMarkup(
      createElement(SosV4Screen, {
        initialBranch: "persona",
        onNavigateToBunker: () => {},
      }),
    );

    expect(html).toContain("za-page");
    expect(html).toContain("za5-hero za5-ton za5-sos-hero is-wrn");
    expect(html).toContain("za5-sheet");
    expect(html).toContain("za5-hdog");
    expect(html).toContain("za5-hpw");
    expect(html).toContain("m-ask");
    expect(html).toContain("m-on");
    expect(html).toContain("za-seg");
    expect(html).toContain("zs-sos__tabs");
    expect(html).toContain("Проверка личности");
    expect(html).toContain("СМС");
    expect(html).toContain("Оплата");
    expect(html).toContain("Бан");
    expect(html).toContain("Открыть Бункер");
    expect(html).toContain("Мастер смены региона Antigravity (гео-лок)");
    expect(html).toContain("FAILED_PRECONDITION");
    expect(html).not.toContain("Neon /");
    expect(html).toContain("Отправить диагностику / отчёт");
  });

  it("renders BannedBranch with Clean Room jump and TurnkeyHelpCard when initialBranch=banned", () => {
    const html = renderToStaticMarkup(
      createElement(SosV4Screen, {
        initialBranch: "banned",
        onNavigateToCleanRoom: () => {},
      }),
    );

    expect(html).toContain("za5-hero za5-ton za5-sos-hero is-bad");
    expect(html).toContain("m-bad");
    expect(html).toContain("m-on");
    expect(html).toContain("Чистую комнату");
    expect(html).toContain("Мастер смены региона Antigravity (гео-лок)");
    expect(html).toContain("Отправить диагностику / отчёт");
    expect(html).toContain("Не хотите разбираться сами? Настройка под ключ — 4 990 ₽");
    expect(html).toContain("45 минут созвон под ваши задачи");
    expect(html).toContain("Заказать в боте");

    const tree = TurnkeyHelpCard();
    const stack: unknown[] = [tree];
    let clicked = false;
    while (stack.length > 0) {
      const node = stack.pop();
      if (!node || typeof node !== "object") continue;
      if (Array.isArray(node)) {
        stack.push(...node);
        continue;
      }
      const el = node as ReactElement<{ children?: unknown; onClick?: () => void }>;
      if (el.type === Button && typeof el.props?.onClick === "function") {
        el.props.onClick();
        clicked = true;
      }
      if (el.props?.children) stack.push(el.props.children);
    }
    expect(clicked).toBe(true);
    expect(openUrl).toHaveBeenCalledWith(V4_TARIFFS_COPY.deepLinks.conciergeSetup);
  });

  it("hides Gemini403Card in sms and payment branches and includes Cellfie eSIM in sms", () => {
    const smsHtml = renderToStaticMarkup(
      createElement(SosV4Screen, {
        initialBranch: "sms",
      }),
    );
    expect(smsHtml).toContain("Cellfie Грузия (+995)");
    expect(smsHtml).toContain("9eSIM");
    expect(smsHtml).not.toContain("Мастер смены региона Antigravity (гео-лок)");

    const paymentHtml = renderToStaticMarkup(
      createElement(SosV4Screen, {
        initialBranch: "payment",
        currentCountry: "US",
      }),
    );
    expect(paymentHtml).toContain("Ошибка оплаты / 3DS");
    expect(paymentHtml).not.toContain("Мастер смены региона Antigravity (гео-лок)");
  });
});
