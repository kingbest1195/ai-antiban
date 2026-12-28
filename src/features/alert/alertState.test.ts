import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { EnrichedPayload, RiskInterceptPayload } from "../../types";
import { alertDialog } from "../../shared/copy/ru";
import { formatCountryWithCode } from "../../shared/lib/country";
import { Dialog } from "../../ui";
import { AlertWindow } from "./AlertWindow";
import { alertReducer, allowErrorText, canAllow, classifyAllowError, initialAlertState, isFailed, isHighRiskAlert } from "./alertState";
import { isRedundantAlertReason, sanitizeGateReason } from "./alertReason";

function detecting(id = "a1"): RiskInterceptPayload {
  return {
    id,
    provider: "anthropic",
    host: "api.anthropic.com:443",
    report: null,
    ttl_seconds: 60,
    scope: "network",
    network_change: { old_ip: "1.1.1.1", old_country: "NL", new_ip: "2.2.2.2", new_country: null },
    detected_at_ms: 1,
    phase: "detecting",
  };
}

function enriched(over: Partial<EnrichedPayload> = {}): EnrichedPayload {
  return {
    id: "a1",
    epoch: 5,
    phase: "ready",
    report: null,
    network_change: { old_ip: "1.1.1.1", old_country: "NL", new_ip: "2.2.2.2", new_country: "DE" },
    ...over,
  };
}

describe("alertReducer", () => {
  it("пустое состояние до первого события: ничего не показывается и Allow недоступна", () => {
    expect(initialAlertState.payload).toBeNull();
    expect(canAllow(initialAlertState)).toBe(false);
    expect(alertReducer(initialAlertState, { type: "enriched", payload: enriched() })).toBe(initialAlertState);
  });

  it("detecting -> ready: страна приходит из enriched, Allow открывается", () => {
    const s1 = alertReducer(initialAlertState, { type: "detected", payload: detecting() });
    expect(s1.payload?.phase).toBe("detecting");
    expect(s1.payload?.network_change?.new_country).toBeNull();
    expect(canAllow(s1)).toBe(false);
    const s2 = alertReducer(s1, { type: "enriched", payload: enriched() });
    expect(s2.payload?.phase).toBe("ready");
    expect(s2.payload?.network_change?.new_country).toBe("DE");
    expect(canAllow(s2)).toBe(true);
    expect(s2.generation).toBe(s1.generation);
  });

  it("устаревшая эпоха игнорируется", () => {
    let s = alertReducer(initialAlertState, { type: "detected", payload: detecting() });
    s = alertReducer(s, { type: "enriched", payload: enriched({ epoch: 5 }) });
    const after = alertReducer(s, {
      type: "enriched",
      payload: enriched({ epoch: 4, phase: "failed", network_change: { new_country: "RU" } }),
    });
    expect(after).toBe(s);
    expect(canAllow(after)).toBe(true);
  });

  it("чужой id игнорируется", () => {
    const s = alertReducer(initialAlertState, { type: "detected", payload: detecting() });
    expect(alertReducer(s, { type: "enriched", payload: enriched({ id: "other" }) })).toBe(s);
  });

  it("failed блокирует Allow", () => {
    let s = alertReducer(initialAlertState, { type: "detected", payload: detecting() });
    s = alertReducer(s, { type: "enriched", payload: enriched({ phase: "failed" }) });
    expect(isFailed(s)).toBe(true);
    expect(canAllow(s)).toBe(false);
  });

  it("смена id сбрасывает состояние и эпоху", () => {
    let s = alertReducer(initialAlertState, { type: "detected", payload: detecting("a1") });
    s = alertReducer(s, { type: "enriched", payload: enriched({ epoch: 9 }) });
    const next = alertReducer(s, { type: "detected", payload: detecting("b2") });
    expect(next.payload?.id).toBe("b2");
    expect(next.payload?.phase).toBe("detecting");
    expect(next.enrichedEpoch).toBeNull();
    expect(next.generation).toBe(s.generation + 1);
    // эпоха нового алерта может быть меньше прежней
    const ok = alertReducer(next, { type: "enriched", payload: enriched({ id: "b2", epoch: 1 }) });
    expect(canAllow(ok)).toBe(true);
  });

  it("поздний снимок detecting не откатывает уже полученный ready", () => {
    let s = alertReducer(initialAlertState, { type: "detected", payload: detecting() });
    s = alertReducer(s, { type: "enriched", payload: enriched() });
    expect(alertReducer(s, { type: "detected", payload: detecting() })).toBe(s);
  });

  it("F3: dialogMountKey растёт только при открытии из null и не меняется при detecting -> ready/failed (даже при смене id)", () => {
    expect(initialAlertState.dialogMountKey).toBe(0);
    const s1 = alertReducer(initialAlertState, { type: "detected", payload: detecting("a1") });
    expect(s1.dialogMountKey).toBe(1);

    const s2 = alertReducer(s1, { type: "enriched", payload: enriched({ id: "a1", phase: "ready" }) });
    expect(s2.dialogMountKey).toBe(1);

    // При смене id пока диалог открыт (detecting -> ready/failed) dialogMountKey остаётся прежним.
    const s3 = alertReducer(s1, { type: "detected", payload: { ...detecting("a2"), phase: "ready" } });
    expect(s3.dialogMountKey).toBe(1);

    const sCleared = alertReducer(s3, { type: "cleared" });
    expect(sCleared.payload).toBeNull();
    expect(sCleared.dialogMountKey).toBe(1);

    const sNextSession = alertReducer(sCleared, { type: "detected", payload: detecting("a3") });
    expect(sNextSession.dialogMountKey).toBe(2);
  });
});

describe("classifyAllowError", () => {
  it("устаревший алерт", () => {
    expect(classifyAllowError({ code: "alert_stale", message: "x" })).toBe("stale");
  });
  it("аудит не завершён", () => {
    expect(classifyAllowError({ code: "audit_pending", message: "x" })).toBe("pending");
  });
  it("ручной Kill-Switch", () => {
    expect(classifyAllowError({ code: "blocked_by_manual_killswitch", message: "x" })).toBe("killswitch");
  });
  it("прочие коды и незнакомые значения", () => {
    expect(classifyAllowError({ code: "internal", message: "x" })).toBe("generic");
    expect(classifyAllowError({ code: "guard_not_running", message: "x" })).toBe("generic");
    expect(classifyAllowError({ code: "constructor", message: "x" })).toBe("generic");
    expect(classifyAllowError(undefined)).toBe("generic");
    expect(classifyAllowError(null)).toBe("generic");
  });
  it("текст сообщения больше не разбирается", () => {
    expect(classifyAllowError("this alert is no longer current")).toBe("generic");
    expect(classifyAllowError(new Error("the network audit is not finished"))).toBe("generic");
    expect(classifyAllowError({ code: "internal", message: "this alert is no longer current" })).toBe("generic");
  });
});

describe("allowErrorText", () => {
  it("у каждого вида свой текст из copy/ru", () => {
    const texts = (["stale", "pending", "killswitch", "generic"] as const).map(allowErrorText);
    expect(new Set(texts).size).toBe(4);
    expect(allowErrorText("killswitch")).toBe(alertDialog.allowErrorKillswitch);
  });
});

describe("isHighRiskAlert & formatCountryWithCode", () => {
  it("форматирует страну с ISO-кодом и не дублирует неизвестные коды", () => {
    expect(formatCountryWithCode("NL")).toBe("Нидерланды (NL)");
    expect(formatCountryWithCode("ru")).toBe("Россия (RU)");
    expect(formatCountryWithCode("--")).toBe("");
    expect(formatCountryWithCode(null)).toBe("");
  });

  it("считает RU, BY и red высоким риском", () => {
    expect(isHighRiskAlert(null)).toBe(false);
    expect(isHighRiskAlert({ ...detecting(), phase: "ready", network_change: { new_country: "RU" } })).toBe(true);
    expect(isHighRiskAlert({ ...detecting(), phase: "ready", network_change: { new_country: "BY" } })).toBe(true);
    expect(
      isHighRiskAlert({
        ...detecting(),
        phase: "ready",
        network_change: { new_country: "TR" },
        report: {
          provider: "anthropic",
          overall_status: "red",
          trust_score: 20,
          telemetry: { ip: "2.2.2.2", country_code: "TR", resolved_at: 1 },
          geo_result: { status: "ok", code: "OK", message: "ok" },
          pinning_result: { status: "critical", code: "PIN", message: "pin" },
          travel_result: { status: "ok", code: "OK", message: "ok" },
          dnsbl_result: { status: "ok", code: "OK", message: "ok" },
          dnsbl_clean_count: "",
          asn_result: { status: "ok", code: "OK", message: "ok" },
          ipv6_result: { status: "ok", code: "OK", message: "ok" },
          timezone_result: { status: "ok", code: "OK", message: "ok" },
          checks: [],
        },
      }),
    ).toBe(true);
    expect(isHighRiskAlert({ ...detecting(), phase: "ready", network_change: { new_country: "TR" } })).toBe(false);
  });
});

describe("Dialog & AlertWindow (Было → Стало, 2 кнопки)", () => {
  it("Dialog рисует 2 кнопки и блок Было → Стало при наличии previous", () => {
    const html = renderToStaticMarkup(
      createElement(Dialog, {
        title: alertDialog.title,
        text: alertDialog.textDrop,
        service: "Claude",
        ip: "185.220.101.5",
        country: "Турция (TR)",
        previous: { ip: "185.212.102.40", country: "Нидерланды (NL)", label: "Было" },
        actions: [
          { label: alertDialog.block, onSelect: () => {} },
          { label: alertDialog.allow, variant: "danger", onSelect: () => {} },
        ],
      }),
    );
    expect(html).toContain("zs-route-diff");
    expect(html).toContain("Нидерланды (NL)");
    expect(html).toContain("185.212.102.40");
    expect(html).toContain("Турция (TR)");
    expect(html).toContain("185.220.101.5");
    expect(html).toContain(alertDialog.block);
    expect(html).toContain(alertDialog.allow);
    expect(html).not.toContain("Открыть инструкцию");
  });

  it("AlertWindow показывает Было → Стало при смене IP и fallback без old_ip", () => {
    const withOld = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: {
          ...detecting(),
          phase: "ready",
          network_change: { old_ip: "185.212.102.40", old_country: "NL", new_ip: "185.220.101.5", new_country: "RU" },
        },
      }),
    );
    expect(withOld).toContain("Было");
    expect(withOld).toContain("Стало");
    expect(withOld).toContain("Нидерланды (NL)");
    expect(withOld).toContain("Россия (RU)");
    expect(withOld).toContain(alertDialog.block);
    expect(withOld).toContain(alertDialog.allow);
    expect(withOld).not.toContain("Открыть инструкцию");

    const withoutOld = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: {
          ...detecting(),
          scope: "provider",
          phase: "ready",
          network_change: { old_ip: null, old_country: null, new_ip: "185.220.101.5", new_country: "TR" },
        },
      }),
    );
    expect(withoutOld).toContain("zs-route");
    expect(withoutOld).not.toContain("zs-route-diff");
    expect(withoutOld).toContain("Турция (TR)");
    expect(withoutOld).toContain("185.220.101.5");
  });

  it("пока phase === detecting, кнопка Разрешить принудительно отключена", () => {
    const html = renderToStaticMarkup(createElement(AlertWindow, { initialPayload: detecting() }));
    expect(html).toContain("disabled");
  });

  it("при phase === detecting и new_ip === null, new_country === null рендерит диалог со Skeleton и без Разрешить, а enriched заполняет данные", () => {
    const initialDetecting: RiskInterceptPayload = {
      ...detecting("a-instant"),
      network_change: { old_ip: "185.212.102.40", old_country: "NL", new_ip: null, new_country: null },
      gate_reason: "Смена внешнего IP или сетевого интерфейса — выполняется проверка безопасности",
    };

    const s1 = alertReducer(initialAlertState, { type: "detected", payload: initialDetecting });
    expect(s1.payload).not.toBeNull();
    expect(canAllow(s1)).toBe(false);

    const htmlDetecting = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: s1.payload ?? undefined,
      }),
    );
    expect(htmlDetecting).toContain("zs-dialog");
    expect(htmlDetecting).toContain("zs-route-diff");
    expect(htmlDetecting).toContain("185.212.102.40");
    expect(htmlDetecting).toContain("Нидерланды (NL)");
    expect(htmlDetecting).toContain("zp-shimmer");
    expect(htmlDetecting).toContain(alertDialog.detectingIp);
    expect(htmlDetecting).toContain(alertDialog.detectingBadge);
    expect(htmlDetecting).not.toContain(alertDialog.unknownIp);
    expect(htmlDetecting).toContain(alertDialog.textDetecting);
    expect(htmlDetecting).toContain(alertDialog.secondaryDisabledNote);
    expect(htmlDetecting).toContain("disabled");

    // Enriched ready fills in new_ip, new_country, report and enables Allow.
    const s2 = alertReducer(s1, {
      type: "enriched",
      payload: enriched({
        id: "a-instant",
        epoch: 1,
        phase: "ready",
        network_change: { old_ip: "185.212.102.40", old_country: "NL", new_ip: "185.220.101.5", new_country: "RU" },
        gate_reason: "GEO_BLOCKED: RU",
      }),
    });
    expect(canAllow(s2)).toBe(true);
    const htmlReady = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: s2.payload ?? undefined,
      }),
    );
    expect(htmlReady).toContain("185.220.101.5");
    expect(htmlReady).toContain("Россия (RU)");
    expect(htmlReady).not.toContain("zs-skeleton");
    expect(htmlReady).not.toContain("disabled");

    // Enriched failed (offline): removes Skeleton, shows unknownIp/unknownCountry/failedText, keeps Allow disabled.
    const sFailed = alertReducer(s1, {
      type: "enriched",
      payload: enriched({
        id: "a-instant",
        epoch: 1,
        phase: "failed",
        report: null,
        network_change: { old_ip: "185.212.102.40", old_country: "NL", new_ip: null, new_country: null },
        gate_reason: "Нет подключения к сети после смены маршрута — запросы временно остановлены",
      }),
    });
    expect(isFailed(sFailed)).toBe(true);
    expect(canAllow(sFailed)).toBe(false);
    const htmlFailed = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: sFailed.payload ?? undefined,
      }),
    );
    expect(htmlFailed).not.toContain("zs-skeleton");
    expect(htmlFailed).toContain(alertDialog.unknownIp);
    expect(htmlFailed).toContain(alertDialog.unknownCountry);
    expect(htmlFailed).toContain("disabled");
  });

  it("AlertWindow рендерит длинное название страны в Было → Стало и обе горячие клавиши 1 и 2", () => {
    const html = renderToStaticMarkup(
      createElement(AlertWindow, {
        initialPayload: {
          ...detecting(),
          phase: "ready",
          network_change: { old_ip: "185.212.102.40", old_country: "NL", new_ip: "104.28.14.99", new_country: "US" },
        },
      }),
    );
    expect(html).toContain("zs-route-diff");
    expect(html).toContain(formatCountryWithCode("US"));
    expect(html).toContain('aria-keyshortcuts="1"');
    expect(html).toContain('aria-keyshortcuts="2"');
    expect(html).toContain(alertDialog.block);
  });

  it("alertReducer и AlertWindow сохраняют и отображают gate_reason", () => {
    const s1 = alertReducer(initialAlertState, {
      type: "detected",
      payload: { ...detecting(), gate_reason: "Первичная причина" },
    });
    const s2 = alertReducer(s1, {
      type: "enriched",
      payload: enriched({ gate_reason: "Адрес выхода сменился на RU" }),
    });
    expect(s2.payload?.gate_reason).toBe("Адрес выхода сменился на RU");

    const html = renderToStaticMarkup(
      createElement(AlertWindow, {
        initialPayload: s2.payload ?? undefined,
      }),
    );
    expect(html).toContain("zs-alert-reason");
    expect(html).toContain("Адрес выхода сменился на RU");
    expect(html).toContain("Держать на паузе");
  });

  it("маскирует currentIp, previousIp и gate_reason при hideIpMode=true", () => {
    const html = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: true,
        initialPayload: {
          ...detecting(),
          phase: "ready",
          gate_reason: "IP сменился на 185.220.101.5",
          network_change: { old_ip: "185.212.102.40", old_country: "NL", new_ip: "185.220.101.5", new_country: "TR" },
        },
      }),
    );

    expect(html).not.toContain("185.212.102.40");
    expect(html).not.toContain("185.220.101.5");
    expect(html).toContain("•••.•••.•••.40");
    expect(html).toContain("•••.•••.•••.5");
  });

  it("маскирует IPv6 в currentIp, previousIp и gate_reason при hideIpMode=true", () => {
    const html = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: true,
        initialPayload: {
          ...detecting(),
          phase: "ready",
          gate_reason: "Обнаружен IPv6 2001:db8:85a3::7334",
          network_change: {
            old_ip: "2a01:4f8:c0c::1",
            old_country: "NL",
            new_ip: "2001:db8:85a3::7334",
            new_country: "DE",
          },
        },
      }),
    );

    expect(html).not.toContain("2a01:4f8:c0c::1");
    expect(html).not.toContain("2001:db8:85a3::7334");
    expect(html).toContain("••••:••••:…:1");
    expect(html).toContain("••••:••••:…:7334");
  });

  it("P2: при hideIpMode === undefined (холодный старт alert-popup) маскирует IP до ответа fetchAppState", () => {
    const html = renderToStaticMarkup(
      createElement(AlertWindow, {
        initialPayload: {
          ...detecting(),
          phase: "ready",
          gate_reason: "IP сменился на 185.220.101.5",
          network_change: {
            old_ip: "185.212.102.40",
            old_country: "NL",
            new_ip: "185.220.101.5",
            new_country: "TR",
          },
        },
      }),
    );

    expect(html).not.toContain("185.212.102.40");
    expect(html).not.toContain("185.220.101.5");
    expect(html).toContain("•••.•••.•••.40");
    expect(html).toContain("•••.•••.•••.5");
  });

  it("§7.6: по умолчанию persistException выключен и текст подтверждения не обещает автосохранение исключения", () => {
    expect(alertDialog.persistExceptionLabel).toContain("Запомнить для этого IP");
    expect(alertDialog.persistExceptionLabel).toContain("Отменить можно в «Настройках»");
    expect(alertDialog.confirmForceText).not.toContain("Сохранить исключение для этого адреса автоматически");
  });

  it("single-provider BlockUntilNetworkChange не вызывает глобальный pauseUntilNetworkChange", () => {
    const rawFiles = import.meta.glob(
      ["./AlertWindow.tsx", "../../shared/hooks/useInterception.ts"],
      { query: "?raw", import: "default", eager: true },
    ) as Record<string, string>;
    const alertSrc = rawFiles["./AlertWindow.tsx"];
    const hookSrc = rawFiles["../../shared/hooks/useInterception.ts"];
    expect(alertSrc).toBeTruthy();
    expect(hookSrc).toBeTruthy();
    expect(alertSrc).not.toContain("pauseUntilNetworkChange");
    expect(hookSrc).not.toContain("pauseUntilNetworkChange");
  });

  it("санитизирует gate_reason (убирает КОД: и жаргон Strict Pinning / VPS), но сохраняет raw в ErrorDetailsSpoiler", () => {
    expect(sanitizeGateReason("PIN_MISMATCH: Strict Pinning для VPS")).toBe("строгий режим IP для VPN-сервер");
    expect(isRedundantAlertReason(alertDialog.textDrop, alertDialog.textDrop)).toBe(true);

    const html = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: {
          ...detecting(),
          phase: "ready",
          gate_reason: "PIN_MISMATCH: Strict Pinning сработал для VPS 1.2.3.4",
          network_change: { old_ip: "5.6.7.8", old_country: "NL", new_ip: "1.2.3.4", new_country: "DE" },
        },
      }),
    );

    expect(html).toContain("строгий режим IP сработал для VPN-сервер");
    expect(html).not.toContain("PIN_MISMATCH: строгий режим");
    // Спойлер деталей присутствует (сырое значение gate_reason передаётся в ErrorDetailsSpoiler)
    expect(html).toContain("Детали для поддержки");
  });

  it("не дублирует gate_reason, если он по смыслу совпадает с textBody", () => {
    const html = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: {
          ...detecting(),
          phase: "ready",
          gate_reason: alertDialog.textRegion,
          network_change: { new_ip: "1.2.3.4", new_country: "RU" },
        },
      }),
    );

    expect(html).not.toContain("zs-alert-reason");
    expect(html).toContain(alertDialog.textRegion);
  });

  it("отображает объединённые сервисы affected_providers (2 и >=3 провайдера)", () => {
    const twoHtml = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: {
          ...detecting(),
          provider: "openai",
          affected_providers: ["openai", "anthropic"],
          phase: "ready",
        },
      }),
    );
    expect(twoHtml).toContain("ChatGPT, Claude");

    const threeHtml = renderToStaticMarkup(
      createElement(AlertWindow, {
        hideIpMode: false,
        initialPayload: {
          ...detecting(),
          provider: "openai",
          affected_providers: ["openai", "anthropic", "gemini"],
          phase: "ready",
        },
      }),
    );
    expect(threeHtml).toContain("ChatGPT, Claude и ещё 1");
  });
});
