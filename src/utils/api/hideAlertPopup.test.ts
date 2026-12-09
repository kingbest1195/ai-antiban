import { beforeEach, describe, expect, it, vi } from "vitest";

const tauriMocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  hide: vi.fn(async () => {}),
  isTauri: vi.fn(() => true),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: tauriMocks.invoke,
  isTauri: tauriMocks.isTauri,
}));

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({ hide: tauriMocks.hide }),
}));

import { hideAlertPopup } from "./interception";

describe("hideAlertPopup (F1)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (globalThis as unknown as { window: Record<string, unknown> }).window = {};
    tauriMocks.isTauri.mockReturnValue(true);
  });

  it("вызывает нативную команду hide_alert_popup_cmd в Tauri-среде", async () => {
    tauriMocks.invoke.mockResolvedValueOnce(undefined);
    await hideAlertPopup();
    expect(tauriMocks.invoke).toHaveBeenCalledWith("hide_alert_popup_cmd");
    expect(tauriMocks.hide).not.toHaveBeenCalled();
  });

  it("откатывается на getCurrentWindow().hide() при ошибке hide_alert_popup_cmd", async () => {
    tauriMocks.invoke.mockRejectedValueOnce(new Error("command not found"));
    await hideAlertPopup();
    expect(tauriMocks.invoke).toHaveBeenCalledWith("hide_alert_popup_cmd");
    expect(tauriMocks.hide).toHaveBeenCalledTimes(1);
  });

  it("не делает IPC-вызовов вне Tauri", async () => {
    tauriMocks.isTauri.mockReturnValue(false);
    await hideAlertPopup();
    expect(tauriMocks.invoke).not.toHaveBeenCalled();
    expect(tauriMocks.hide).not.toHaveBeenCalled();
  });
});
