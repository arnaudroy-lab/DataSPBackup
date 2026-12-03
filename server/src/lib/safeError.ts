/** Retire un secret éventuel et borne la longueur renvoyée au client / stockée. */
export function safeError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return raw
    .replace(/(password|pwd|token|secret)\s*[=:]\s*\S+/gi, "$1=***")
    .slice(0, 400);
}
