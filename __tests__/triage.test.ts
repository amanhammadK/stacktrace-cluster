import { processItem } from "../src/triage.js";

describe("bug-triage-agent", () => {
  test("classifies blocker severity", async () => {
    const result = await processItem("Production database is DOWN - data loss confirmed");
    expect(result.result.severity).toBe("blocker");
    expect(result.method).toBe("deterministic");
  });

  test("classifies critical severity", async () => {
    const result = await processItem("Login page is broken - users cannot sign in");
    expect(result.result.severity).toBe("critical");
  });

  test("detects authentication component", async () => {
    const result = await processItem("JWT token expiry causes session logout");
    expect(result.result.component).toBe("authentication");
  });

  test("detects frontend component", async () => {
    const result = await processItem("Button modal dropdown not rendering on mobile");
    expect(result.result.component).toBe("frontend");
  });

  test("detects security type", async () => {
    const result = await processItem("SQL injection vulnerability in user search endpoint");
    expect(result.result.type).toBe("security");
  });

  test("detects regression type", async () => {
    const result = await processItem("Login was working before update, now broken after upgrade");
    expect(result.result.type).toBe("regression");
  });

  test("detects environment", async () => {
    const result = await processItem("Crashes on Chrome browser on Windows 11");
    expect(result.result.environment).toContain("Windows");
    expect(result.result.environment).toContain("Chrome");
  });

  test("estimates effort", async () => {
    const result = await processItem("Critical production outage - all users affected");
    expect(result.result.estimatedEffort).toBeDefined();
  });

  test("generates next steps", async () => {
    const result = await processItem("Security vulnerability - XSS in comment section");
    expect(result.result.nextSteps.length).toBeGreaterThan(0);
  });

  test("returns confidence score", async () => {
    const result = await processItem("API endpoint returning 500 errors intermittently");
    expect(result.result.confidence).toBeGreaterThan(0);
    expect(result.result.confidence).toBeLessThanOrEqual(0.95);
  });
});
