import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

vi.mock("react", async () => {
  const actual = await vi.importActual<typeof import("react")>("react");
  return {
    ...actual,
    useRef: () => ({ current: null }),
    useEffect: () => {},
  };
});

import { GuidesV4SmsCard } from "./GuidesV4SmsCard";

describe("GuidesV4SmsCard navigation CTA", () => {
  it("рендерит 2 понятных блока с РФ +7 без светофора и жаргона", () => {
    const html = renderToStaticMarkup(
      createElement(GuidesV4SmsCard, {
        focused: false,
        onNavigateToCleanRoom: vi.fn(),
      }),
    );
    expect(html).toContain("Какой номер подойдёт под вашу задачу");
    expect(html).toContain("Чего точно не брать");
    expect(html).toContain("российский номер РФ");
    expect(html).toContain("+7");
    expect(html).toContain("не Казахстан");
    expect(html).toContain("Cellfie Грузия +995");
    expect(html).toContain("0–1 ₾");
    expect(html).toContain("Правило 90 дней");
    expect(html).toContain("9eSIM");
    expect(html).toContain("Открыть cellfie.ge ↗");
    expect(html).toContain("9eSIM ↗");
    expect(html).not.toContain("светофор");
    expect(html).not.toContain("HLR");
    expect(html).not.toContain("Non-VoIP");
  });

  it("клик по «Перейти в Чистую комнату (Шаг 2)» вызывает onNavigateToCleanRoom(2)", () => {
    const onNavigateToCleanRoom = vi.fn();
    const tree = GuidesV4SmsCard({
      focused: true,
      focusKey: 1,
      onNavigateToCleanRoom,
    });

    const stack: unknown[] = [tree];
    let clicked = false;
    while (stack.length > 0) {
      const node = stack.pop();
      if (!node || typeof node !== "object") continue;
      if (Array.isArray(node)) {
        stack.push(...node);
        continue;
      }
      const el = node as { props?: { children?: unknown; onClick?: () => void } };
      if (
        typeof el.props?.onClick === "function" &&
        el.props.children === "Перейти в Чистую комнату (Шаг 2)"
      ) {
        el.props.onClick();
        clicked = true;
      }
      if (el.props?.children) stack.push(el.props.children);
    }

    expect(clicked).toBe(true);
    expect(onNavigateToCleanRoom).toHaveBeenCalledTimes(1);
    expect(onNavigateToCleanRoom).toHaveBeenCalledWith(2);
  });
});
