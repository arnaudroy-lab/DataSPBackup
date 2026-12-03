import { describe, expect, it } from "vitest";
import { assertSafeWebhookUrl } from "./webhookUrl.js";

describe("assertSafeWebhookUrl", () => {
  it("accepte une URL https publique", () => {
    expect(() => assertSafeWebhookUrl("https://hooks.example.com/x")).not.toThrow();
  });

  it("refuse localhost et IP privées", () => {
    expect(() => assertSafeWebhookUrl("http://localhost/hook")).toThrow(/local/);
    expect(() => assertSafeWebhookUrl("http://127.0.0.1/hook")).toThrow(/privée/);
    expect(() => assertSafeWebhookUrl("http://10.0.0.5/hook")).toThrow(/privée/);
    expect(() => assertSafeWebhookUrl("http://192.168.1.1/hook")).toThrow(/privée/);
    expect(() => assertSafeWebhookUrl("http://172.16.0.1/hook")).toThrow(/privée/);
  });

  it("refuse les métadonnées cloud et protocoles non http", () => {
    expect(() =>
      assertSafeWebhookUrl("http://metadata.google.internal/"),
    ).toThrow(/métadonnées|local/);
    expect(() => assertSafeWebhookUrl("file:///etc/passwd")).toThrow(/http/);
  });
});
