import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { PersonaRiskReport } from "../../types";
import { AccountsRiskV4Screen } from "./index";

function makeReport(overrides: Partial<PersonaRiskReport> = {}): PersonaRiskReport {
  return {
    score: 12,
    level: "low",
    factors: [],
    self_check: {
      bought_or_grey_account: false,
      virtual_sms_used: false,
      reseller_payment_used: false,
      multi_account_same_browser: false,
    },
    recommended_actions: [],
    evaluated_at: 1_700_000_000,
    ...overrides,
  };
}

describe("AccountsRiskV4Screen (§11.5 #21 & DS v4)", () => {
  it("renders RiskRing (.za-ring), self-check list (.za-check), AntiKycWarningCard, and trace cleanup", () => {
    const html = renderToStaticMarkup(
      createElement(AccountsRiskV4Screen, {
        initialReport: makeReport({
          score: 38,
          level: "medium",
          self_check: {
            bought_or_grey_account: false,
            virtual_sms_used: true,
            reseller_payment_used: false,
            multi_account_same_browser: false,
          },
          factors: [
            {
              id: "tz_mismatch",
              source: "technical",
              label: "Часовой пояс не совпадает с IP",
              detail: "Москва вместо Амстердама",
              weight: 35,
              active: true,
              fix_target: "sync_os_tz",
            },
          ],
        }),
        onFixTarget: vi.fn(),
      }),
    );

    expect(html).toContain('data-testid="accounts-risk-v4-screen"');
    expect(html).toContain("za-ring");
    expect(html).toContain("za-ring--warn");
    expect(html).toContain("stroke-dasharray:");
    expect(html).toContain("38");
    expect(html).toContain("Средний");
    expect(html).toContain("Часовой пояс не совпадает с IP (+35)");
    expect(html).toContain("Синхронизировать пояс системы");
    expect(html).toContain("za-check");
    expect(html).toContain("za-check--on");
    expect(html).toContain("Следы на компьютере");
    expect(html).toContain("Claude Desktop");
    expect(html).toContain("ChatGPT Desktop");
    expect(html).toContain('data-explain="clean"');
    expect(html).toContain("Безопасный выход (смена IP / VPN)");
    expect(html).toContain("НЕ загружайте документы РФ");
  });

  it("renders High-Risk emergency banner with Bunker backup & Clean Room CTA", () => {
    const html = renderToStaticMarkup(
      createElement(AccountsRiskV4Screen, {
        initialReport: makeReport({
          score: 82,
          level: "high",
        }),
        onNavigateToCleanRoom: vi.fn(),
        onNavigateToBunker: vi.fn(),
      }),
    );

    expect(html).toContain("za-ring--danger");
    expect(html).toContain("82");
    expect(html).toContain("Высокий");
    expect(html).toContain("Экстренный бэкап в Бункер");
    expect(html).toContain("Перейти в Чистую комнату");
  });
});
