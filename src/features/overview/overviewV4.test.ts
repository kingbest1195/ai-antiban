import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { createOffConfirmController, OFF_CONFIRM_SECONDS } from "./useOffConfirm";
import { buildOverviewIpMenuItems, formatHeroPinBadge } from "./overviewIpMenu";
import { balanceOverviewColumns } from "./overviewColumnBalance";
import { ShellV4Layout, useShellV4Compact } from "../shell-v4";
import { getProxyPerplexity, setProxyPerplexity } from "../../utils/api";

function createFakeIntervalTimers() {
  let nextId = 1;
  const tasks = new Map<number, () => void>();
  return {
    timers: {
      setInterval: (fn: () => void, _ms: number) => {
        const id = nextId++;
        tasks.set(id, fn);
        return id as unknown as ReturnType<typeof setInterval>;
      },
      clearInterval: (id: ReturnType<typeof setInterval>) => {
        tasks.delete(id as unknown as number);
      },
    },
    tickSeconds(n: number) {
      for (let i = 0; i < n; i++) {
        for (const fn of Array.from(tasks.values())) {
          fn();
        }
      }
    },
    activeCount: () => tasks.size,
  };
}

describe("useOffConfirm (2-клик подтверждение выключения)", () => {
  it("1-й клик не выключает защиту, запускает отсчёт 4 → 1 с и вызывает onFirstClick", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();
    const onFirstClick = vi.fn();

    const res = ctrl.handleToggle({
      on: true,
      onEnable,
      onDisable,
      onFirstClick,
    });

    expect(res).toBe("armed");
    expect(ctrl.getState()).toEqual({ offConfirm: true, offLeft: OFF_CONFIRM_SECONDS });
    expect(onDisable).not.toHaveBeenCalled();
    expect(onFirstClick).toHaveBeenCalledTimes(1);
    expect(fake.activeCount()).toBe(1);

    fake.tickSeconds(1);
    expect(ctrl.getState()).toEqual({ offConfirm: true, offLeft: 3 });
    fake.tickSeconds(2);
    expect(ctrl.getState()).toEqual({ offConfirm: true, offLeft: 1 });
  });

  it("2-й клик за < 4 с выключает защиту и сбрасывает таймер", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();

    ctrl.handleToggle({ on: true, onEnable, onDisable });
    fake.tickSeconds(2);
    expect(ctrl.getState().offLeft).toBe(2);

    const res2 = ctrl.handleToggle({ on: true, onEnable, onDisable });
    expect(res2).toBe("disabled");
    expect(onDisable).toHaveBeenCalledTimes(1);
    expect(ctrl.getState()).toEqual({ offConfirm: false, offLeft: OFF_CONFIRM_SECONDS });
    expect(fake.activeCount()).toBe(0);
  });

  it("1-й клик + 4 с без повторного клика отменяет подтверждение", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();

    ctrl.handleToggle({ on: true, onEnable, onDisable });
    fake.tickSeconds(4);

    expect(onDisable).not.toHaveBeenCalled();
    expect(ctrl.getState()).toEqual({ offConfirm: false, offLeft: OFF_CONFIRM_SECONDS });
    expect(fake.activeCount()).toBe(0);
  });

  it("включение при выключенной защите срабатывает в 1 клик без подтверждения", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();

    const res = ctrl.handleToggle({ on: false, onEnable, onDisable });
    expect(res).toBe("enabled");
    expect(onEnable).toHaveBeenCalledTimes(1);
    expect(ctrl.getState().offConfirm).toBe(false);
  });

  it("игнорирует клик при locked === true", () => {
    const fake = createFakeIntervalTimers();
    const ctrl = createOffConfirmController({ timers: fake.timers });
    const onEnable = vi.fn();
    const onDisable = vi.fn();

    const res = ctrl.handleToggle({ on: true, locked: true, onEnable, onDisable });
    expect(res).toBe("ignored");
    expect(onEnable).not.toHaveBeenCalled();
    expect(onDisable).not.toHaveBeenCalled();
  });
});

describe("overviewIpMenu (меню адреса и бейдж пина)", () => {
  it("скрывает пункт строгого режима, если адрес не закреплён (pinned === false)", () => {
    const items = buildOverviewIpMenuItems({
      pinned: false,
      strictPin: false,
      onCopyIp: vi.fn(),
      onTogglePin: vi.fn(),
      onToggleStrictPin: vi.fn(),
    });

    expect(items.map((i) => i.id)).toEqual(["copy-ip", "toggle-pin"]);
    expect(items.find((i) => i.id === "toggle-strict")).toBeUndefined();
    expect(items[1]?.label).toBe("Закрепить адрес");
    expect(formatHeroPinBadge(false, false).label).toBe("Адрес не закреплён");
  });

  it("показывает пункт строгого режима при pinned === true", () => {
    const itemsOff = buildOverviewIpMenuItems({
      pinned: true,
      strictPin: false,
      onCopyIp: vi.fn(),
      onTogglePin: vi.fn(),
      onToggleStrictPin: vi.fn(),
    });
    expect(itemsOff.map((i) => i.id)).toEqual(["copy-ip", "toggle-pin", "toggle-strict"]);
    expect(itemsOff[1]?.label).toBe("Открепить адрес");
    expect(itemsOff[2]?.label).toBe("Включить строгий режим");
    expect(formatHeroPinBadge(true, false).label).toBe("Адрес закреплён");

    const itemsOn = buildOverviewIpMenuItems({
      pinned: true,
      strictPin: true,
      onCopyIp: vi.fn(),
      onTogglePin: vi.fn(),
      onToggleStrictPin: vi.fn(),
    });
    expect(itemsOn[2]?.label).toBe("Выключить строгий режим");
    expect(formatHeroPinBadge(true, true).label).toBe("Закреплён · строгий");
  });
});

describe("overviewColumnBalance (балансировка колонок Обзора)", () => {
  it("при малом количестве советов отправляет карточки в более короткую правую колонку и подстраивает feedRows (5..10)", () => {
    const res = balanceOverviewColumns({
      compact: false,
      attnCount: 0,
      showWeek: true,
      showStar: true,
    });
    expect(res.weekRight).toBe(true);
    expect(res.weekLeft).toBe(false);
    expect(res.starRight).toBe(true);
    expect(res.starLeft).toBe(false);
    expect(res.feedRows).toBeGreaterThanOrEqual(5);
    expect(res.feedRows).toBeLessThanOrEqual(10);
  });

  it("при большом количестве советов переносит «Твою неделю в ИИ» в более короткую левую колонку", () => {
    const res = balanceOverviewColumns({
      compact: false,
      attnCount: 3,
      showWeek: true,
      showStar: true,
    });
    expect(res.weekLeft).toBe(true);
    expect(res.weekRight).toBe(false);
    expect(res.feedRows).toBeGreaterThanOrEqual(5);
    expect(res.feedRows).toBeLessThanOrEqual(10);
  });

  it("в compact-режиме всегда фиксирует 6 строк ленты и правую/единую колонку", () => {
    const res = balanceOverviewColumns({
      compact: true,
      attnCount: 4,
      showWeek: true,
      showStar: true,
    });
    expect(res.feedRows).toBe(6);
    expect(res.weekRight).toBe(true);
    expect(res.starRight).toBe(true);
  });

  it("ShellV4Layout пробрасывает isCompact через useShellV4Compact()", () => {
    function CompactProbe() {
      const compact = useShellV4Compact();
      return createElement("div", { "data-probe-compact": String(compact) });
    }

    const compactHtml = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection: vi.fn(),
          status: {
            protectionOn: true,
            version: "4.0.1",
          },
          compact: true,
        },
        createElement(CompactProbe),
      ),
    );
    expect(compactHtml).toContain('data-compact="true"');
    expect(compactHtml).toContain('data-probe-compact="true"');

    const wideHtml = renderToStaticMarkup(
      createElement(
        ShellV4Layout,
        {
          section: "overview",
          onSelectSection: vi.fn(),
          status: {
            protectionOn: true,
            version: "4.0.1",
          },
          compact: false,
        },
        createElement(CompactProbe),
      ),
    );
    expect(wideHtml).toContain('data-compact="false"');
    expect(wideHtml).toContain('data-probe-compact="false"');
  });
});

describe("B1-4: getProxyPerplexity / setProxyPerplexity", () => {
  it("по умолчанию выключен и сохраняет переключение в mock-слое", async () => {
    expect(await getProxyPerplexity()).toBe(false);
    expect(await setProxyPerplexity(true)).toBe(true);
    expect(await getProxyPerplexity()).toBe(true);
    expect(await setProxyPerplexity(false)).toBe(false);
    expect(await getProxyPerplexity()).toBe(false);
  });
});
