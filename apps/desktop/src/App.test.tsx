import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("App scaffold", () => {
  it("renders the SELO shell with the four spaces", () => {
    const html = renderToStaticMarkup(<App />);
    expect(html).toContain("SELO");
    expect(html).toContain("Personal");
    expect(html).toContain("Documents");
    expect(html).toContain("Quarantine");
    expect(html).toContain("Onboarding");
  });
});
