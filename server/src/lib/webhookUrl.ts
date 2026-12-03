import { isIP } from "node:net";

/**
 * Refuse les URL webhook qui ciblent le réseau local / métadonnées cloud
 * (SSRF depuis un canal configuré par un utilisateur authentifié).
 */
export function assertSafeWebhookUrl(raw: string): void {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("URL webhook invalide");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("URL webhook : seul http(s) est autorisé");
  }
  const host = url.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    host === "localhost" ||
    host === "metadata.google.internal" ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new Error("URL webhook : hôte local ou métadonnées interdit");
  }
  const ipVersion = isIP(host);
  if (ipVersion && isPrivateOrReservedIp(host)) {
    throw new Error("URL webhook : adresse IP privée ou réservée interdite");
  }
}

function isPrivateOrReservedIp(host: string): boolean {
  if (host === "0.0.0.0" || host === "::" || host === "::1") return true;
  if (host.startsWith("127.") || host.startsWith("10.")) return true;
  if (host.startsWith("192.168.") || host.startsWith("169.254.")) return true;
  // 172.16.0.0/12
  const m = /^172\.(\d+)\./.exec(host);
  if (m) {
    const second = Number(m[1]);
    if (second >= 16 && second <= 31) return true;
  }
  // IPv6 unique-local / link-local
  if (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80")) {
    return true;
  }
  return false;
}
