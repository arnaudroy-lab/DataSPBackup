import { readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { config } from "../config.js";
import { logger } from "./logger.js";

/**
 * Purge data/tmp au démarrage : un SIGKILL peut laisser des dumps déchiffrés
 * orphelins (le finally de restore/verify n'a pas tourné).
 */
export async function purgeTmpDir(): Promise<void> {
  const dir = join(config.dataDir, "tmp");
  let entries: string[];
  try {
    entries = await readdir(dir);
  } catch {
    return;
  }
  let removed = 0;
  for (const name of entries) {
    try {
      await rm(join(dir, name), { force: true, recursive: true });
      removed++;
    } catch (err) {
      logger.warn({ name, err: String(err) }, "Purge tmp incomplète");
    }
  }
  if (removed > 0) {
    logger.info({ removed }, "Fichiers temporaires purgés");
  }
}
