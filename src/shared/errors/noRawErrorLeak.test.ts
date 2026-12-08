// @ts-expect-error type error without @types/node package
import { readdirSync, readFileSync, statSync } from "node:fs";
// @ts-expect-error type error without @types/node package
import { join, resolve } from "node:path";
// @ts-expect-error type error without @types/node package
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = resolve(fileURLToPath(new URL("../../..", import.meta.url)));
const SCAN_DIRS = ["src/app", "src/features", "src/shared/hooks"];

const RAW_LEAK_CALL_RE =
  /(showToast|onToast|toast|set\w*Error)(?:\?\.)?\s*\([^)]*(?:err\.message|err\?\.message|error\.message|String\s*\(\s*err\s*\)|String\s*\(\s*error\s*\))/g;

function collectTsFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (entry === "__tests__" || entry === "node_modules") continue;
      collectTsFiles(full, acc);
    } else if (/\.(ts|tsx)$/.test(entry) && !/\.test\.(ts|tsx)$/.test(entry)) {
      acc.push(full);
    }
  }
  return acc;
}

describe("noRawErrorLeak static guard (§8.3)", () => {
  it("запрещает прямой проброс err.message / String(err) в showToast, onToast, toast и set*Error", () => {
    const violations: string[] = [];

    for (const relDir of SCAN_DIRS) {
      const files = collectTsFiles(join(ROOT, relDir));
      for (const file of files) {
        const content = readFileSync(file, "utf8");
        const matches = content.match(RAW_LEAK_CALL_RE);
        if (matches && matches.length > 0) {
          violations.push(`${file.replace(`${ROOT}/`, "")}: ${matches[0].slice(0, 120)}`);
        }
      }
    }

    expect(violations).toEqual([]);
  });
});
