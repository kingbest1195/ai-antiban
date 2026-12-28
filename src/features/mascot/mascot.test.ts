// @ts-expect-error type error without @types/node package
import { readFileSync } from "node:fs";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  CleanRoomRadarAnim,
  EXPLAIN_HIDE_DELAY_MS,
  EXPLAIN_SHOW_DELAY_MS,
  GUARDIAN_CLOAK_STORAGE_KEY,
  GUARDIAN_EASTER_REPLIES,
  GUARDIAN_REPLY_DURATION_MS,
  KillSwitchAnim,
  MASCOT_REACTIONS,
  MascotSayBubble,
  SmartScreenGuide,
  SplitRoutingAnim,
  WatchdogMascot,
  WatchdogPaws,
  createExplainController,
  getGuardianEasterReply,
  shouldPauseMascot,
  useMascotPause,
} from "./index";
import { EX_TEXTS } from "../../shared/copy/ru/exTexts";
import type { MascotExpressiveMood, MascotMoodV51, MascotState } from "./index";

const mascotCssRaw = readFileSync(new URL("./mascot.css", import.meta.url), "utf8");
const zaMascotCssRaw = readFileSync(new URL("../../styles/za-mascot.css", import.meta.url), "utf8");

describe("WatchdogMascot 6-state FSM", () => {
  const states: MascotState[] = ["protected", "scanning", "alert", "sleep", "warmup", "night"];

  it.each(states)("рендерит состояние %s с корректным CSS-классом и без сырых цветов", (state) => {
    const html = renderToStaticMarkup(createElement(WatchdogMascot, { state }));
    expect(html).toContain(`zs-mascot--${state}`);
    expect(html).toContain(`data-mascot-state="${state}"`);
    expect(html).toContain('role="img"');
    expect(html).toContain("aria-label=");
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(html).not.toMatch(/\brgba?\s*\(/i);
  });

  it("поддерживает размеры 48, 64, 96 и декоративный режим aria-hidden", () => {
    for (const size of [48, 64, 96] as const) {
      const html = renderToStaticMarkup(createElement(WatchdogMascot, { state: "protected", size, decorative: true }));
      expect(html).toContain(`width:${size}px;height:${size}px`);
      expect(html).toContain('aria-hidden="true"');
      expect(html).not.toContain('role="img"');
    }
  });

  it("добавляет .zs-mascot--paused при явной паузе", () => {
    const html = renderToStaticMarkup(createElement(WatchdogMascot, { state: "scanning", paused: true }));
    expect(html).toContain("zs-mascot--paused");
    expect(html).toContain('data-mascot-paused="true"');
  });

  it("поддерживает ночной бейдж (night) и Золотой щит Стража (guardian) без сырых цветов", () => {
    const nightHtml = renderToStaticMarkup(createElement(WatchdogMascot, { state: "night" }));
    expect(nightHtml).toContain("zs-mascot__night-badge");
    expect(nightHtml).toContain("var(--mascot-night-cloak)");
    expect(nightHtml).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);

    const guardianHtml = renderToStaticMarkup(
      createElement(WatchdogMascot, { state: "protected", guardian: true }),
    );
    expect(guardianHtml).toContain("zs-mascot--guardian");
    expect(guardianHtml).toContain('data-mascot-guardian="true"');
    expect(guardianHtml).toContain("var(--warn)");
    expect(guardianHtml).toContain("var(--warn-text)");
    expect(guardianHtml).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(guardianHtml).not.toMatch(/\brgba?\s*\(/i);
  });

  it("поддерживает expressive-режимы (curious / talking / happy), независимую анатомию SVG и паузу анимаций", () => {
    const moods: MascotExpressiveMood[] = ["curious", "talking", "happy"];
    for (const expressive of moods) {
      const html = renderToStaticMarkup(
        createElement(WatchdogMascot, { state: "protected", size: 40, expressive, guardian: true }),
      );
      expect(html).toContain("zs-mascot--expressive");
      expect(html).toContain(`zs-mascot--expressive-${expressive}`);
      expect(html).toContain(`data-mascot-expressive="${expressive}"`);
      expect(html).toContain("zs-mascot__ear-l");
      expect(html).toContain("zs-mascot__ear-r");
      expect(html).toContain("zs-mascot__head");
      expect(html).toContain("zs-mascot__brows");
      expect(html).toContain("zs-mascot__eyes");
      expect(html).toContain("zs-mascot__pupils");
      expect(html).toContain("zs-mascot__mouth");
      expect(html).toContain("zs-mascot__guardian-shield");
      expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
      expect(html).not.toMatch(/\brgba?\s*\(/i);
    }

    const pausedExpr = renderToStaticMarkup(
      createElement(WatchdogMascot, { state: "protected", expressive: "talking", paused: true }),
    );
    expect(pausedExpr).toContain("zs-mascot--paused");
    expect(pausedExpr).toContain("zs-mascot--expressive-talking");

    expect(mascotCssRaw).toContain(".zs-mascot--expressive-curious");
    expect(mascotCssRaw).toContain(".zs-mascot--expressive-talking");
    expect(mascotCssRaw).toContain(".zs-mascot--expressive-happy");
    expect(mascotCssRaw).toContain("transform-origin:35px 31px");
    expect(mascotCssRaw).toContain("transform-origin:61px 31px");
    expect(mascotCssRaw).toContain(".zs-mascot--paused *");
    expect(mascotCssRaw).toContain("prefers-reduced-motion:reduce");
    const mascotCssNoComments = mascotCssRaw.replace(/\/\*[\s\S]*?\*\//g, "");
    expect(mascotCssNoComments).not.toMatch(/\b(?:blur|drop-shadow)\s*\(/i);
    expect(mascotCssNoComments).not.toMatch(/\bfilter\s*:/i);
  });
});

describe("useMascotPause и auto-pause логика", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("ставит анимацию на паузу при hidden, blur, reduced-motion и forcePaused", () => {
    expect(
      shouldPauseMascot({ visibilityState: "visible", windowFocused: true, reducedMotion: false }),
    ).toBe(false);
    expect(
      shouldPauseMascot({ visibilityState: "hidden", windowFocused: true, reducedMotion: false }),
    ).toBe(true);
    expect(
      shouldPauseMascot({ visibilityState: "visible", windowFocused: false, reducedMotion: false }),
    ).toBe(true);
    expect(
      shouldPauseMascot({ visibilityState: "visible", windowFocused: true, reducedMotion: true }),
    ).toBe(true);
    expect(
      shouldPauseMascot({ visibilityState: "visible", windowFocused: true, reducedMotion: false, forcePaused: true }),
    ).toBe(true);
  });

  it("хук useMascotPause считывает document.visibilityState === 'hidden' и prefers-reduced-motion", () => {
    function Probe({ forcePaused = false }: { forcePaused?: boolean }) {
      const { paused, pauseClassName } = useMascotPause(forcePaused);
      return createElement("div", { className: pauseClassName, "data-paused": String(paused) });
    }

    vi.stubGlobal("document", {
      visibilityState: "hidden",
      hasFocus: () => true,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal("window", {
      matchMedia: () => ({ matches: false, addEventListener: vi.fn(), removeEventListener: vi.fn() }),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });

    const hiddenHtml = renderToStaticMarkup(createElement(Probe));
    expect(hiddenHtml).toContain('data-paused="true"');
    expect(hiddenHtml).toContain("zs-mascot--paused");

    vi.stubGlobal("document", {
      visibilityState: "visible",
      hasFocus: () => true,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
    vi.stubGlobal("window", {
      matchMedia: (q: string) => ({
        matches: q.includes("prefers-reduced-motion"),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      }),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });

    const reducedHtml = renderToStaticMarkup(createElement(Probe));
    expect(reducedHtml).toContain('data-paused="true"');
    expect(reducedHtml).toContain("zs-mascot--paused");
  });
});

describe("Функциональные анимации Заставы", () => {
  it("SplitRoutingAnim показывает два потока: AI через щит и обычные сайты напрямую", () => {
    const html = renderToStaticMarkup(createElement(SplitRoutingAnim, { active: true }));
    expect(html).toContain("zs-anim-split--active");
    expect(html).toContain("Claude");
    expect(html).toContain("Сбербанк");
    expect(html).toContain("Щит Заставы");
    expect(html).toContain("Напрямую");
  });

  it("KillSwitchAnim отображает мгновенный перехват 0.04 мс", () => {
    const html = renderToStaticMarkup(createElement(KillSwitchAnim, { triggered: true, compact: true }));
    expect(html).toContain("zs-anim-ks--triggered");
    expect(html).toContain("zs-anim-ks--compact");
    expect(html).toContain("0.04 мс");
  });

  it("CleanRoomRadarAnim рендерит 4 локализованных слоя аудита (без MSIX на macOS)", () => {
    const html = renderToStaticMarkup(createElement(CleanRoomRadarAnim, { scanning: true, activeLayerIndex: 1 }));
    expect(html).toContain("zs-anim-radar--scanning");
    expect(html).toContain("Браузеры");
    expect(html).toContain("Приложения ИИ");
    expect(html).toContain("IP и DNS");
    expect(html).toContain("Время и язык");
    expect(html).not.toContain("MSIX");
  });

  it("SmartScreenGuide рендерит 2 кадра для Windows и macOS и поддерживает сворачивание", () => {
    const winHtml = renderToStaticMarkup(createElement(SmartScreenGuide, { platform: "windows" }));
    expect(winHtml).toContain("Подробнее");
    expect(winHtml).toContain("Выполнить в любом случае");

    const macHtml = renderToStaticMarkup(createElement(SmartScreenGuide, { platform: "macos" }));
    expect(macHtml).toContain("Всё равно открыть");
    expect(macHtml).toContain("Открыть");

    const collapsedHtml = renderToStaticMarkup(
      createElement(SmartScreenGuide, { collapsible: true, defaultExpanded: false }),
    );
    expect(collapsedHtml).toContain('aria-expanded="false"');
    expect(collapsedHtml).not.toContain("Выполнить в любом случае");
  });
});

describe("WatchdogMascot v4, 9 реакций, бейдж проверок и .za-say", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("рендерит v4 mascot.svg на токенах --mascot-* без сырых hex и со всеми 9 реакциями", () => {
    const html = renderToStaticMarkup(
      createElement(WatchdogMascot, {
        variant: "v4",
        state: "protected",
        size: 48,
        reactions: MASCOT_REACTIONS,
        badgeText: "12/13",
        badgeTone: "warn",
      }),
    );

    expect(html).toContain('viewBox="14 14 68 72"');
    expect(html).toContain("m-cape");
    expect(html).toContain("m-head");
    expect(html).toContain("m-ear-l");
    expect(html).toContain("m-eyes");
    expect(html).toContain("m-zz");
    expect(html).toContain("za-mascot__badge--warn");
    expect(html).toContain("12/13");

    for (const reaction of MASCOT_REACTIONS) {
      expect(html).toContain(`za-mascot--${reaction}`);
    }

    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(html).not.toMatch(/\brgba?\s*\(/i);
  });

  it("показывает облачко .za-say через >= 650ms и скрывает через 160ms", () => {
    vi.useFakeTimers();
    const history: Array<string | null> = [];
    const ctrl = createExplainController({ onChange: (k) => history.push(k) });

    ctrl.scheduleShow("stop");
    vi.advanceTimersByTime(EXPLAIN_SHOW_DELAY_MS - 1);
    expect(ctrl.getActiveKey()).toBeNull();

    vi.advanceTimersByTime(1);
    expect(ctrl.getActiveKey()).toBe("stop");

    ctrl.scheduleHide();
    vi.advanceTimersByTime(EXPLAIN_HIDE_DELAY_MS - 1);
    expect(ctrl.getActiveKey()).toBe("stop");

    vi.advanceTimersByTime(1);
    expect(ctrl.getActiveKey()).toBeNull();

    // Отмена до истечения 650ms не показывает подсказку
    ctrl.scheduleShow("pin");
    vi.advanceTimersByTime(300);
    ctrl.scheduleHide();
    vi.advanceTimersByTime(EXPLAIN_SHOW_DELAY_MS);
    expect(ctrl.getActiveKey()).toBeNull();
    expect(history).toEqual(["stop", null]);
    ctrl.destroy();
  });

  it("рендерит MascotSayBubble (.za-say и .za-say--compact) для ключа exTexts", () => {
    const html = renderToStaticMarkup(
      createElement(MascotSayBubble, { entry: EX_TEXTS.stop, compact: true }),
    );
    expect(html).toContain("za-say za-say--compact");
    expect(html).toContain("za-dot--warn");
    expect(html).toContain(EX_TEXTS.stop.title);
    expect(html).toContain(EX_TEXTS.stop.text);
  });
});

describe("F6: Страж Заставы — тени плаща, облики (gold/emerald/obsidian), приоритет alert/off, size={56} и пасхалки", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("в v4 при guardian=true рисует тёплую золотую тень var(--mascot-gold-shade) и поддерживает облики obsidian и emerald", () => {
    const goldHtml = renderToStaticMarkup(
      createElement(WatchdogMascot, { variant: "v4", state: "protected", guardian: true, size: 56 }),
    );
    expect(goldHtml).toContain("za-mascot--gold");
    expect(goldHtml).toContain('data-mascot-cloak="gold"');
    expect(goldHtml).toContain('fill="var(--mascot-gold)"');
    expect(goldHtml).toContain('fill="var(--mascot-gold-shade)"');
    expect(goldHtml).not.toContain('fill="var(--mascot-cloak-shade)"');
    expect(goldHtml).toContain("width:56px;height:56px");

    const obsidianHtml = renderToStaticMarkup(
      createElement(WatchdogMascot, { variant: "v4", state: "protected", guardian: true, cloak: "obsidian" }),
    );
    expect(obsidianHtml).toContain("za-mascot--obsidian");
    expect(obsidianHtml).not.toContain("za-mascot--gold");
    expect(obsidianHtml).toContain('data-mascot-cloak="obsidian"');
    expect(obsidianHtml).toContain('fill="var(--mascot-obsidian)"');
    expect(obsidianHtml).toContain('fill="var(--mascot-obsidian-shade)"');

    const emeraldHtml = renderToStaticMarkup(
      createElement(WatchdogMascot, { variant: "v4", state: "protected", guardian: true, cloak: "emerald" }),
    );
    expect(emeraldHtml).toContain("za-mascot--emerald");
    expect(emeraldHtml).not.toContain("za-mascot--gold");
    expect(emeraldHtml).toContain('data-mascot-cloak="emerald"');
    expect(emeraldHtml).toContain('fill="var(--mascot-cloak)"');
    expect(emeraldHtml).toContain('fill="var(--mascot-cloak-shade)"');
  });

  it("читает выбранный облик плаща из localStorage по ключу zastava.guardian_cloak", () => {
    vi.stubGlobal("localStorage", {
      getItem: (key: string) => (key === GUARDIAN_CLOAK_STORAGE_KEY ? "obsidian" : null),
    });
    const html = renderToStaticMarkup(
      createElement(WatchdogMascot, { variant: "v4", state: "protected", guardian: true }),
    );
    expect(html).toContain("za-mascot--obsidian");
    expect(html).toContain('fill="var(--mascot-obsidian-shade)"');
  });

  it("состояния alert и sleep/off перекрывают золотой и обсидиановый плащ в SVG и CSS, а .za-mascot svg не перебивает size={56}", () => {
    for (const cloak of ["gold", "obsidian"] as const) {
      const alertHtml = renderToStaticMarkup(
        createElement(WatchdogMascot, { variant: "v4", state: "alert", guardian: true, cloak }),
      );
      expect(alertHtml).toContain("za-mascot--alert");
      expect(alertHtml).toContain('fill="var(--danger)"');
      expect(alertHtml).toContain('fill="var(--danger-soft)"');

      const offHtml = renderToStaticMarkup(
        createElement(WatchdogMascot, { variant: "v4", state: "sleep", guardian: true, cloak }),
      );
      expect(offHtml).toContain("za-mascot--off");
      expect(offHtml).toContain('fill="var(--mascot-sleep-cloak)"');
      expect(offHtml).toContain('fill="var(--bg-2)"');
    }

    // В za-mascot.css состояния alert/off имеют более высокую специфичность и идут после обликов плаща
    const goldPos = zaMascotCssRaw.indexOf(".za-mascot--gold .m-cape");
    const obsidianPos = zaMascotCssRaw.indexOf(".za-mascot--obsidian .m-cape");
    const offPos = zaMascotCssRaw.indexOf(".za-mascot.za-mascot--off .m-cape");
    const alertPos = zaMascotCssRaw.indexOf(".za-mascot.za-mascot--alert .m-cape");
    expect(goldPos).toBeGreaterThan(-1);
    expect(obsidianPos).toBeGreaterThan(-1);
    expect(offPos).toBeGreaterThan(obsidianPos);
    expect(alertPos).toBeGreaterThan(obsidianPos);

    // 48px ограничено сайдбаром (.za-side .za-mascot), а общий .za-mascot svg использует 100%
    expect(zaMascotCssRaw).toContain(".za-side .za-mascot");
    expect(zaMascotCssRaw).toMatch(/\.za-mascot\s+svg\s*\{[^}]*width:\s*100%;\s*height:\s*100%;/);
    expect(zaMascotCssRaw).toContain(".za-mascot-btn");
  });

  it("mascotExplain возвращает 6 тёплых реплик-пасхалок только при guardian: true", () => {
    expect(GUARDIAN_EASTER_REPLIES.length).toBeGreaterThanOrEqual(5);
    expect(GUARDIAN_EASTER_REPLIES.length).toBeLessThanOrEqual(7);
    expect(getGuardianEasterReply(false, 0)).toBeNull();

    const seen = new Set<string>();
    for (let i = 0; i < GUARDIAN_EASTER_REPLIES.length; i += 1) {
      const reply = getGuardianEasterReply(true, i);
      expect(reply).not.toBeNull();
      expect(reply?.tone).toBe("ok");
      seen.add(reply!.text);
    }
    expect(seen.size).toBe(GUARDIAN_EASTER_REPLIES.length);

    vi.useFakeTimers();
    expect(GUARDIAN_REPLY_DURATION_MS).toBeGreaterThan(1000);
  });
});

describe("WatchdogMascot v5.1 и WatchdogPaws", () => {
  const moods: MascotMoodV51[] = ["m-on", "m-scan", "m-ask", "m-bad", "m-cool", "m-off", "m-happy", "m-talk"];

  it.each(moods)("рендерит variant='v51' для настроения %s без сырых hex/rgb", (mood) => {
    const html = renderToStaticMarkup(
      createElement(WatchdogMascot, { variant: "v51", state: "protected", mood, badgeText: "12/13" }),
    );
    expect(html).toContain("za-v51-mascot");
    expect(html).toContain(`data-mascot-mood="${mood}"`);
    expect(html).toContain(`class="dg ${mood}"`);
    expect(html).toContain('viewBox="0 0 240 210"');
    expect(html).toContain("12/13");
    expect(html).toContain('role="img"');
    expect(html).toContain("aria-label=");
    expect(html).not.toContain("za-mascot ");
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(html).not.toMatch(/\brgba?\s*\(/i);
  });

  it("поддерживает плащи Стража (gold/obsidian) и паузу в variant='v51'", () => {
    const goldHtml = renderToStaticMarkup(
      createElement(WatchdogMascot, { variant: "v51", state: "protected", guardian: true, cloak: "gold", paused: true }),
    );
    expect(goldHtml).toContain("is-gold");
    expect(goldHtml).toContain("zs-mascot--paused");
    expect(goldHtml).toContain('data-mascot-paused="true"');

    const obsidianHtml = renderToStaticMarkup(
      createElement(WatchdogMascot, { variant: "v51", state: "protected", guardian: true, cloak: "obsidian" }),
    );
    expect(obsidianHtml).toContain("is-obsidian");
  });

  it.each(moods)("рендерит WatchdogPaws для настроения %s без сырых цветов и с поддержкой paused", (mood) => {
    const html = renderToStaticMarkup(createElement(WatchdogPaws, { mood }));
    expect(html).toContain(`class="paws pw ${mood}"`);
    expect(html).toContain('viewBox="0 0 240 40"');
    expect(html).toContain('aria-hidden="true"');
    expect(html).toContain('data-mascot-paused="false"');
    expect(html).not.toMatch(/#(?:[0-9a-fA-F]{3,8})\b/);
    expect(html).not.toMatch(/\brgba?\s*\(/i);

    const pausedHtml = renderToStaticMarkup(createElement(WatchdogPaws, { mood, paused: true }));
    expect(pausedHtml).toContain("zs-mascot--paused");
    expect(pausedHtml).toContain('data-mascot-paused="true"');
  });
});
