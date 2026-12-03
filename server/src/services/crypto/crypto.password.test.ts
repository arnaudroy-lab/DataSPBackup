import { randomBytes, scryptSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  hashPassword,
  needsPasswordRehash,
  verifyPassword,
} from "./crypto.js";

describe("scrypt password", () => {
  it("hash et vérifie avec le nouveau format N=65536", () => {
    const hash = hashPassword("mot-de-passe-test");
    expect(hash.startsWith("scrypt$65536$")).toBe(true);
    expect(verifyPassword("mot-de-passe-test", hash)).toBe(true);
    expect(verifyPassword("autre", hash)).toBe(false);
    expect(needsPasswordRehash(hash)).toBe(false);
  });

  it("accepte encore l'ancien format scrypt$salt$hash", () => {
    const salt = randomBytes(16);
    const derived = scryptSync("ancien", salt, 64);
    const legacy = `scrypt$${salt.toString("hex")}$${derived.toString("hex")}`;
    expect(verifyPassword("ancien", legacy)).toBe(true);
    expect(needsPasswordRehash(legacy)).toBe(true);
  });
});
