import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ConnectV4Showcase } from "./ConnectV4Showcase";

describe("ConnectV4Showcase", () => {
  it("рендерит флаги и русские названия стран вместо сырых ISO-кодов", () => {
    const html = renderToStaticMarkup(
      createElement(ConnectV4Showcase, {
        routes: [],
        snapshot: null,
        hasRoutes: false,
        isLegacyConfigured: false,
        onOpenGuide: vi.fn(),
      }),
    );
    expect(html).toContain("🇳🇱 Нидерланды");
    expect(html).toContain("🇩🇪 Германия");
    expect(html).toContain("🇸🇪 Швеция");
    expect(html).toContain("🇵🇱 Польша");
    expect(html).toContain("🇬🇧 Великобритания");
    expect(html).toContain("🇫🇷 Франция");
    expect(html).toContain("🇺🇸 США");
    expect(html).toContain("🇨🇦 Канада");
    expect(html).toContain("🇯🇵 Япония");
    expect(html).not.toContain("NL, DE, SE, PL, GB, FR, US, CA, JP");
  });
});
