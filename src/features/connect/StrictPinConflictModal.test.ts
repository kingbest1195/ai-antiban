import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("react-dom", async () => {
  const actual = await vi.importActual<typeof import("react-dom")>("react-dom");
  return {
    ...actual,
    createPortal: ((node: unknown) => node) as typeof actual.createPortal,
  };
});

import { StrictPinConflictModal } from "./StrictPinConflictModal";

describe("StrictPinConflictModal", () => {
  const prevDoc = globalThis.document;

  beforeEach(() => {
    vi.stubGlobal("document", {
      body: {},
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    });
  });

  afterEach(() => {
    if (prevDoc === undefined) {
      vi.unstubAllGlobals();
    } else {
      vi.stubGlobal("document", prevDoc);
    }
  });

  it("renders null when conflict is null", () => {
    const html = renderToStaticMarkup(
      createElement(StrictPinConflictModal, {
        conflict: null,
        onCancel: vi.fn(),
        onConfirm: vi.fn(),
      }),
    );
    expect(html).toBe("");
  });

  it("renders Russian copy, masks IP when hideIpMode is true, and handles busy + vless (no exit IP)", () => {
    const html = renderToStaticMarkup(
      createElement(StrictPinConflictModal, {
        conflict: {
          pinned_ip: "70.34.208.239",
          pinned_country: "SE",
          target_name: "zVIP",
          target_exit_ip: null,
        },
        hideIpMode: true,
        busy: true,
        onCancel: vi.fn(),
        onConfirm: vi.fn(),
      }),
    );
    expect(html).toContain("Обновить закреплённый IP?");
    expect(html).toContain("Швеция (SE)");
    expect(html).toContain("zVIP");
    expect(html).toContain("•••.•••.•••.239");
    expect(html).not.toContain("70.34.208.239");
    expect(html).toContain("Обновляем…");
    expect(html).toContain("Отмена");
  });
});
