import type { FastifyInstance } from "fastify";
import { getDocker } from "../services/docker/docker.js";
import { requireAuth } from "../lib/auth.js";

export async function healthRoutes(app: FastifyInstance): Promise<void> {
  // Public : liveness minimale, sans révéler l'état Docker.
  app.get("/api/health", async () => ({
    ok: true,
    time: new Date().toISOString(),
  }));

  // Détail Docker réservé aux sessions authentifiées.
  app.get("/api/health/detail", { preHandler: requireAuth }, async () => {
    let docker = false;
    try {
      await getDocker().ping();
      docker = true;
    } catch {
      docker = false;
    }
    return { ok: true, docker, time: new Date().toISOString() };
  });
}
