import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { saveDiagnosticBundle, sendBugReport } from "../../utils/api/diagnostics";
import { BugReportV4Modal } from "./BugReportV4Modal";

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
  }) =>
    open
      ? createElement(
          "div",
          { "data-modal": title },
          createElement("h2", null, title),
          children as never,
          footer as never,
        )
      : null,
}));

describe("BugReportV4Modal & diagnostics API", () => {
  it("рендерит компактную форму баг-репорта без секретов с двумя кнопками", () => {
    const html = renderToStaticMarkup(
      createElement(BugReportV4Modal, {
        open: true,
        onClose: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    expect(html).toContain("Сообщить о проблеме");
    expect(html).toContain("Что случилось?");
    expect(html).toContain("Ваш Telegram для ответа (необязательно)");
    expect(html).toContain("@username");
    expect(html).toContain("Соберём версию, маршруты и логи без ключей, паролей и реальных IP");
    expect(html).toContain("Сохранить файл для лички");
    expect(html).toContain("Отправить в Telegram");
  });

  it("не рендерится при open=false", () => {
    const html = renderToStaticMarkup(
      createElement(BugReportV4Modal, {
        open: false,
        onClose: vi.fn(),
      }),
    );
    expect(html).toBe("");
  });

  it("saveDiagnosticBundle и sendBugReport возвращают корректные контракты в WebPreview", async () => {
    const saved = await saveDiagnosticBundle("Пропал доступ после сна", "@tester");
    expect(saved.filename).toMatch(/^zastava-diag-.*\.json$/);
    expect(saved.path).toContain(saved.filename);

    const sent = await sendBugReport("Пропал доступ после сна", "@tester");
    expect(sent.ok).toBe(true);
    expect(sent.message).toContain("Telegram");
  });
});
