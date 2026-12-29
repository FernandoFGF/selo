import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("App shell (real-only build)", () => {
  it("starts at the access gate while the saved session is checked", () => {
    // Effects do not run during static markup, so the first paint is the
    // loading gate; the access screen (create account / 24 words) or the
    // app itself follows once the keystore check resolves.
    const html = renderToStaticMarkup(<App />);
    expect(html).toContain("SELO");
    expect(html).toContain("Opening your saved session");
    expect(html).not.toContain("Onboarding");
    expect(html).not.toContain("INV-2026-118");
    expect(html).not.toContain("simulated");
  });
});
