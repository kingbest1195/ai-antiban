import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { settings as copy } from "../../../shared/copy/ru";
import { UpdatesSection } from "./UpdatesSection";

function renderUpdates(over: Partial<Parameters<typeof UpdatesSection>[0]> = {}) {
  return renderToStaticMarkup(
    createElement(UpdatesSection, {
      appVersion: "4.1.0",
      autoUpdateEnabled: true,
      updatingToggle: false,
      onToggleAutoUpdate: vi.fn(),
      rollbackReleases: [],
      rollbackLoading: false,
      rollbackLoaded: false,
      rollbackError: null,
      rollingBackVersion: null,
      installingUpdate: false,
      updateProgress: null,
      updaterStatus: null,
      confirmRollbackVersion: null,
      setConfirmRollbackVersion: vi.fn(),
      onCheckUpdates: vi.fn(),
      onOpenUpdateModal: vi.fn(),
      ...over,
    }),
  );
}

describe("UpdatesSection (F1)", () => {
  it("убирает устаревшую отсылку к меню «Ещё» в copy.updates.off", () => {
    expect(copy.updates.off).not.toContain("Ещё");
  });

  it("рендерит кнопку «Проверить обновления» и спиннер при проверке", () => {
    const idleHtml = renderUpdates();
    expect(idleHtml).toContain(copy.updates.checkAction);
    expect(idleHtml).not.toContain("zs-spinner");

    const busyHtml = renderUpdates({ checkingUpdate: true });
    expect(busyHtml).toContain("zs-spinner");
    expect(busyHtml).toContain(copy.updates.checkingAction);
  });

  it("показывает явный результат: актуальная версия, доступное обновление или ошибка", () => {
    const upToDateHtml = renderUpdates({
      updateInfo: {
        current_version: "4.1.0",
        latest_version: "4.1.0",
        update_available: false,
        release_name: "v4.1.0",
        release_notes: "",
        release_url: "https://example.com",
      },
    });
    expect(upToDateHtml).toContain("У вас последняя версия v4.1.0");

    const availableHtml = renderUpdates({
      updateInfo: {
        current_version: "4.0.1",
        latest_version: "4.1.0",
        update_available: true,
        release_name: "v4.1.0",
        release_notes: "",
        release_url: "https://example.com",
      },
    });
    expect(availableHtml).toContain("Доступна v4.1.0 — Обновить");

    const errorHtml = renderUpdates({
      lastCheckError: "Нет связи с GitHub",
      updateInfo: {
        current_version: "4.1.0",
        latest_version: "4.1.0",
        update_available: false,
        release_name: "v4.1.0",
        release_notes: "",
        release_url: "https://example.com",
      },
    });
    expect(errorHtml).toContain(copy.updates.checkErrorTitle);
    expect(errorHtml).toContain("Нет связи с GitHub");
    expect(errorHtml).not.toContain("У вас последняя версия");
  });

  it("не дублирует текст кнопки в versionSub при доступном обновлении и во время проверки (H6)", () => {
    const busyHtml = renderUpdates({ checkingUpdate: true });
    expect(busyHtml).toContain(`<p class="zs-row__sub">${copy.updates.checkingSub}</p>`);
    expect(busyHtml).not.toContain(`<p class="zs-row__sub">${copy.updates.checkingAction}</p>`);

    const availableHtml = renderUpdates({
      updateInfo: {
        current_version: "5.0.0-5",
        latest_version: "5.0.0",
        update_available: true,
        release_name: "v5.0.0",
        release_notes: "",
        release_url: "https://example.com",
      },
    });
    expect(availableHtml).toContain(`<p class="zs-row__sub">${copy.updates.availableSub("5.0.0")}</p>`);
    expect(availableHtml).not.toContain(`<p class="zs-row__sub">${copy.updates.availableAction("5.0.0")}</p>`);
  });

  it("добавляет zs-row--wrap и zs-settings__rollback-row обеим строкам с несколькими кнопками (H6)", () => {
    const html = renderUpdates({
      rollbackReleases: [
        {
          version: "4.9.0",
          tag: "v4.9.0",
          name: "v4.9.0",
          published_at: "2026-12-01T00:00:00Z",
          notes_url: null,
        },
      ],
      rollbackLoaded: true,
      confirmRollbackVersion: "4.9.0",
    });
    const matches = html.match(/class="[^"]*zs-row--wrap[^"]*zs-settings__rollback-row[^"]*"/g) ?? [];
    expect(matches).toHaveLength(2);
  });
});
