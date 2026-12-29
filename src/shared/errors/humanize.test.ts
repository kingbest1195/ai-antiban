import { describe, expect, it } from "vitest";
import { ERROR_CATALOG, humanizeAppError, humanizeErrorText } from "./index";
import type { ErrorCode } from "./types";

describe("humanizeAppError & humanizeErrorText (UpdateFailure + BugReport)", () => {
  it.each<[{ kind: string; message?: string }, ErrorCode, string]>([
    [{ kind: "network" }, "UPDATE_NETWORK", "network"],
    [{ kind: "signature" }, "UPDATE_SIGNATURE", "signature"],
    [{ kind: "no-release" }, "UPDATE_NO_RELEASE", "no-release"],
    [{ kind: "install", message: "permission denied" }, "UPDATE_INSTALL", "permission denied"],
    [
      { kind: "install-restored", message: "disk full" },
      "UPDATE_INSTALL_RESTORED",
      "disk full",
    ],
    [{ kind: "install", message: "   " }, "UPDATE_INSTALL", "install"],
  ])("разбирает структурированный UpdateFailure %o -> %s", (err, expectedCode, expectedDetail) => {
    const h = humanizeAppError(err);
    expect(h.code).toBe(expectedCode);
    expect(h.title).toBe(ERROR_CATALOG[expectedCode].title);
    expect(h.description).toBe(ERROR_CATALOG[expectedCode].description);
    expect(h.rawDetail).toBe(expectedDetail);
    expect(humanizeErrorText(err)).toBe(
      `${ERROR_CATALOG[expectedCode].title}. ${ERROR_CATALOG[expectedCode].description}`,
    );
  });

  it("не матчит неизвестный UpdateFailure kind и откатывается к message / UNKNOWN_ERROR", () => {
    const unknownWithMsg = humanizeAppError({ kind: "future-kind", message: "boom" });
    expect(unknownWithMsg.code).toBe("UNKNOWN_ERROR");
    expect(unknownWithMsg.rawDetail).toBe("boom");

    const unknownWithKnownMsg = humanizeAppError({
      kind: "future-kind",
      message: "[ERR:BUG_REPORT_NETWORK] connect failed",
    });
    expect(unknownWithKnownMsg.code).toBe("BUG_REPORT_NETWORK");
    expect(unknownWithKnownMsg.rawDetail).toBe("connect failed");
  });

  it.each<[string, ErrorCode, string]>([
    [
      "[ERR:BUG_REPORT_NETWORK] all attempts failed: direct=timeout, route=connect",
      "BUG_REPORT_NETWORK",
      "all attempts failed: direct=timeout, route=connect",
    ],
    [
      "[ERR:BUG_REPORT_RATE_LIMIT] HTTP 429 too many requests",
      "BUG_REPORT_RATE_LIMIT",
      "HTTP 429 too many requests",
    ],
    [
      "[ERR:BUG_REPORT_TOO_LARGE] HTTP 413 payload too large",
      "BUG_REPORT_TOO_LARGE",
      "HTTP 413 payload too large",
    ],
    [
      "[ERR:BUG_REPORT_VALIDATION] HTTP 422 invalid description",
      "BUG_REPORT_VALIDATION",
      "HTTP 422 invalid description",
    ],
    [
      "[ERR:REMOTE_HTTP_ERROR] HTTP 502 bad gateway",
      "REMOTE_HTTP_ERROR",
      "HTTP 502 bad gateway",
    ],
  ])("разбирает код баг-репорта %s -> %s", (raw, expectedCode, expectedDetail) => {
    const h = humanizeAppError(raw);
    expect(h.code).toBe(expectedCode);
    expect(h.rawDetail).toBe(expectedDetail);
    expect(h.title).toBe(ERROR_CATALOG[expectedCode].title);
    expect(h.description).toBe(ERROR_CATALOG[expectedCode].description);
    expect(humanizeErrorText(raw)).not.toContain("[ERR:");
  });

  it("маскирует IP в rawDetail при hideIpMode=true для баг-репорта", () => {
    const h = humanizeAppError("[ERR:BUG_REPORT_NETWORK] connect failed to 185.212.102.40:443", {
      hideIpMode: true,
    });
    expect(h.code).toBe("BUG_REPORT_NETWORK");
    expect(h.rawDetail).not.toContain("185.212.102.40");
  });
});
