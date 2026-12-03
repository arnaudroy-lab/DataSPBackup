import jwt from "jsonwebtoken";
import type { FastifyReply, FastifyRequest } from "fastify";
import { config } from "../config.js";

const COOKIE = "dsb_session";
const TTL = "7d";

export interface SessionUser {
  id: number;
  email: string;
  role: string;
}

export type AuthRequest = FastifyRequest & { user?: SessionUser };

export function issueToken(user: SessionUser): string {
  return jwt.sign(user, config.jwtSecret, { expiresIn: TTL });
}

function cookieSecure(): boolean {
  // COOKIE_SECURE prioritaire ; sinon production. Évite un cookie non-secure
  // si NODE_ENV a été oublié derrière un reverse proxy HTTPS.
  if (process.env.COOKIE_SECURE === "1") return true;
  if (process.env.COOKIE_SECURE === "0") return false;
  return process.env.NODE_ENV === "production";
}

export function setSessionCookie(reply: FastifyReply, token: string): void {
  reply.setCookie(COOKIE, token, {
    httpOnly: true,
    // App mono-origine : strict bloque le CSRF cross-site via cookie.
    sameSite: "strict",
    path: "/",
    secure: cookieSecure(),
    maxAge: 7 * 24 * 3600,
  });
}

export function clearSessionCookie(reply: FastifyReply): void {
  reply.clearCookie(COOKIE, { path: "/" });
}

function readToken(req: FastifyRequest): string | null {
  const auth = req.headers.authorization;
  if (auth?.startsWith("Bearer ")) return auth.slice(7);
  const cookie = (req.cookies as Record<string, string> | undefined)?.[COOKIE];
  return cookie ?? null;
}

/** preHandler Fastify : exige une session valide, pose req.user. */
export async function requireAuth(
  req: FastifyRequest,
  reply: FastifyReply,
): Promise<void> {
  const token = readToken(req);
  if (!token) {
    return reply.code(401).send({ error: "Authentification requise" });
  }
  try {
    const payload = jwt.verify(token, config.jwtSecret) as SessionUser;
    (req as AuthRequest).user = {
      id: payload.id,
      email: payload.email,
      role: payload.role,
    };
  } catch {
    return reply.code(401).send({ error: "Session invalide ou expirée" });
  }
}

/**
 * À combiner après requireAuth (hook plugin). Refuse si le rôle session
 * n'est pas dans la liste (viewer ne peut pas restaurer / supprimer).
 */
export function requireRole(...allowed: string[]) {
  return async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const user = (req as AuthRequest).user;
    if (!user || !allowed.includes(user.role)) {
      return reply.code(403).send({ error: "Permissions insuffisantes" });
    }
  };
}

export const ROLE_ADMIN = ["owner", "admin"] as const;
export const ROLE_OPERATOR = ["owner", "admin", "member"] as const;
