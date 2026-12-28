import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { subscription } from "../../shared/copy/ru";
import { listCleanProfiles } from "../../utils/api/cleanRoom";
import { cleanAntigravityAuthCache } from "../../utils/api/sos";
import { setMockScenario } from "../../utils/api/mocks/state";
import {
  BannedBranch,
  Gemini403Card,
  PaymentBranch,
  PersonaBranch,
  SmsBranch,
  SosScreen,
  executeBannedCleanRoomJump,
} from "./index";

describe("sos feature: 4-branch decision tree & Safety Charter", () => {
  beforeEach(() => {
    setMockScenario("clean");
  });

  it("Branch 1A (RU-only): мягкое предупреждение iOS parity + 3 шага (Бункер + отмена + BYOK/OpenRouter)", () => {
    const html = renderToStaticMarkup(
      createElement(PersonaBranch, { initialChoice: "ru_only", onToast: vi.fn() }),
    );
    expect(html).toContain("Только свои документы");
    expect(html).toContain("Что сделать прямо сейчас");
    expect(html).not.toContain("STOP — НЕ ЗАГРУЖАЙТЕ");
    expect(html).not.toContain("почти гарантированно");
    expect(html).toContain("Создать копию сейчас");
    expect(html).toContain("reportaproblem.apple.com");
    expect(html).toContain("OpenRouter");
    expect(html).toContain("Скопировать промпт переноса");
    expect(html).toContain("zs-seg");
  });

  it("Branch 1B (ВНЖ / иностранный паспорт): 4-пунктовый Pre-Flight чек-лист согласования реальных данных", () => {
    const html = renderToStaticMarkup(
      createElement(PersonaBranch, { initialChoice: "foreign_legal", onToast: vi.fn() }),
    );
    expect(html).toContain("Чек-лист перед проверкой для легального ВНЖ / иностранного паспорта");
    expect(html).toContain("1. Страна выходного IP Заставы строго совпадает со страной документа");
    expect(html).toContain("2. Часовой пояс системы и браузера совпадает со страной документа");
    expect(html).toContain("3. Имя и фамилия в адресе оплаты карты совпадают с документом");
    expect(html).toContain("4. Реальная камера, ровный свет, без OBS Virtual Camera");
  });

  it("Branch 2 (SMS): предупреждение о VoIP-пулах, рекомендации по физической SIM/eSIM и кнопка перехода к гайду", () => {
    const onNavigateToSmsGuide = vi.fn();
    const html = renderToStaticMarkup(createElement(SmsBranch, { onNavigateToSmsGuide }));
    expect(html).toContain("Не приходит SMS или номер отклонён");
    expect(html).toContain("интернет-телефония");
    expect(html).toContain("физическую SIM-карту или легальную eSIM");
    expect(html).toContain("Как решить вопрос с номером SMS");

    const tree = SmsBranch({ onNavigateToSmsGuide });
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
      if (typeof el.props?.onClick === "function" && el.props.children === "Как решить вопрос с номером SMS") {
        el.props.onClick();
        clicked = true;
      }
      if (el.props?.children) stack.push(el.props.children);
    }
    expect(clicked).toBe(true);
    expect(onNavigateToSmsGuide).toHaveBeenCalledTimes(1);
  });

  it("Branch 3 (Оплата / 3DS): содержит CardCheck, AddressCard (без US-штатов по умолчанию) и не подставляет NL при --", () => {
    const html = renderToStaticMarkup(
      createElement(PaymentBranch, { currentCountry: "US", onToast: vi.fn() }),
    );
    expect(html).toContain("Ошибка оплаты / 3DS / Your card was declined");
    expect(html).toContain("двойной туннель ломает 3DS");
    expect(html).toContain(subscription.address.nonUsTitle);
    expect(html).toContain(subscription.address.nonUsUnknownText);
    expect(html).not.toContain("subs-state-tab-DE");
    expect(html).not.toContain("19801");

    const unknownCountryHtml = renderToStaticMarkup(
      createElement(PaymentBranch, { currentCountry: "--", onToast: vi.fn() }),
    );
    expect(unknownCountryHtml).toContain("Маршрут VPN не выбран");
    expect(unknownCountryHtml).not.toContain("Нидерланды");
  });

  it("Branch 4 (Бан): BannedBranch и executeBannedCleanRoomJump помечают IP tainted и прыгают в Чистую комнату (Шаг 1)", async () => {
    const html = renderToStaticMarkup(
      createElement(BannedBranch, { onToast: vi.fn(), onNavigateToCleanRoom: vi.fn() }),
    );
    expect(html).toContain("Account disabled / Organization suspended");
    expect(html).toContain("Открыть Чистую комнату");

    const onNavigate = vi.fn();
    const onToast = vi.fn();
    await executeBannedCleanRoomJump(onNavigate, onToast);

    expect(onNavigate).toHaveBeenCalledWith(1);
    expect(onToast).toHaveBeenCalledTimes(1);

    const state = await listCleanProfiles();
    expect(Object.keys(state.tainted_ips).length).toBeGreaterThan(0);
  });

  it("SosScreen рендерит HintCard sos_intro и все 4 вкладки ситуаций", () => {
    const html = renderToStaticMarkup(
      createElement(SosScreen, {
        dismissedHints: [],
        onDismissHint: vi.fn(),
        onNavigateToCleanRoom: vi.fn(),
        onToast: vi.fn(),
      }),
    );
    expect(html).toContain("Выберите вашу ситуацию ниже");
    expect(html).toContain("Проверка личности");
    expect(html).toContain("SMS на номер");
    expect(html).toContain("Ошибка оплаты");
    expect(html).toContain("Бан аккаунта");
    expect(html).toContain("Мастер смены региона Antigravity (гео-лок)");
    expect(html).toContain("policies.google.com/country-association-form");
    expect(html).toContain("policies.google.com/terms");
    expect(html).toContain("myaccount.google.com/connections");
    expect(html).toContain("OpenCode");
  });

  it("Gemini403Card и BannedBranch: 3-шаговый Мастер смены региона, честный CleanResult и свёрнутый <details> апелляции", async () => {
    const cleanRes = await cleanAntigravityAuthCache();
    expect(cleanRes.success).toBe(true);
    expect(cleanRes.provider).toBe("gemini");
    expect(cleanRes.backup_path).toBeTruthy();
    expect(cleanRes.preserved_sections?.length).toBeGreaterThan(0);

    const cardHtml = renderToStaticMarkup(
      createElement(Gemini403Card, {
        onToast: vi.fn(),
        initialGeoReport: {
          provider: "antigravity",
          overall_status: "green",
          trust_score: 98,
          telemetry: { ip: "198.51.100.10", country_code: "US", resolved_at: 1 },
          geo_result: { status: "ok", code: "GEO_OK", message: "Регион US поддерживается Antigravity." },
          pinning_result: { status: "ok", code: "PIN_OK", message: "ok" },
          travel_result: { status: "ok", code: "TRAVEL_OK", message: "ok" },
          dnsbl_result: { status: "ok", code: "DNSBL_OK", message: "ok" },
          dnsbl_clean_count: "10/10",
          asn_result: { status: "ok", code: "ASN_OK", message: "ok" },
          ipv6_result: { status: "ok", code: "IPV6_OK", message: "ok" },
          timezone_result: { status: "ok", code: "TZ_OK", message: "ok" },
          checks: [],
        },
      }),
    );
    expect(cardHtml).toContain("Мастер смены региона Antigravity (гео-лок)");
    expect(cardHtml).toContain("Шаг 1. Проверка маршрута для Antigravity");
    expect(cardHtml).toContain("Подходит для Antigravity");
    expect(cardHtml).toContain("Шаг 2. Официальная форма смены региона");
    expect(cardHtml).toContain('href="https://policies.google.com/country-association-form"');
    expect(cardHtml).toContain('href="https://policies.google.com/terms"');
    expect(cardHtml).toContain("Заявка подана");
    expect(cardHtml).toContain("бинарные патчеры с GitHub");
    expect(cardHtml).toContain("Шаг 3. Очистка сессии и перезапуск после одобрения");
    expect(cardHtml).toContain("Очистить сессию и перезапустить");
    expect(cardHtml).toContain("GEMINI.md");
    expect(cardHtml).not.toContain("policies.google.com/country\"");
    // Апелляция убрана в свёрнутый <details> без атрибута open
    expect(cardHtml).toContain("<details");
    expect(cardHtml).not.toMatch(/<details[^>]*\bopen\b/);
    expect(cardHtml).toContain("Если аккаунт уже заблокирован: апелляция и сторонние клиенты");
    expect(cardHtml).toContain("One-Time Appeal Policy");
    expect(cardHtml).toContain('href="https://myaccount.google.com/connections"');

    const bannedHtml = renderToStaticMarkup(
      createElement(BannedBranch, { onToast: vi.fn(), onNavigateToCleanRoom: vi.fn() }),
    );
    expect(bannedHtml).toContain("Перенести память и правила в другой ИИ");
    expect(bannedHtml).toContain("Скопировать промпт и выгрузить");
  });
});
