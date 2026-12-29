import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("App shell (real-only build)", () => {
  it("renders the empty real inbox without simulated examples", () => {
    const html = renderToStaticMarkup(<App />);
    expect(html).toContain("SELO");
    expect(html).toContain("Relay inbox");
    expect(html).toContain("Onboarding");
    expect(html).toContain("create identity");
    expect(html).not.toContain("INV-2026-118");
    expect(html).not.toContain("simulated");
  });
});
