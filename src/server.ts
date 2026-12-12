import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import fastifyHelmet from "@fastify/helmet";
import fastifyJwt from "@fastify/jwt";
import fastifyRateLimit from "@fastify/rate-limit";
import fastifyStatic from "@fastify/static";
import argon2 from "argon2";
import pg from "pg";
import { join } from "node:path";
import { z } from "zod";

const env = process.env;
const databaseUrl = env.DATABASE_URL;
const jwtSecret = env.JWT_SECRET;

if (!databaseUrl) {
  throw new Error("DATABASE_URL is required. Add the Neon connection string in Render.");
}
if (!jwtSecret || jwtSecret.length < 32) {
  throw new Error("JWT_SECRET must contain at least 32 characters.");
}

const db = new pg.Pool({
  connectionString: databaseUrl,
  max: 5,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 10_000
});

const app = Fastify({ logger: true, bodyLimit: 1_048_576 });

await app.register(fastifyHelmet);
await app.register(fastifyRateLimit, { max: 100, timeWindow: "1 minute" });
await app.register(fastifyJwt, { secret: jwtSecret });

type UserClaims = { id: string; role: string };

async function requireUser(req: FastifyRequest, reply: FastifyReply) {
  try {
    await req.jwtVerify();
  } catch {
    return reply.code(401).send({ error: "unauthorized" });
  }

  const claims = req.user as UserClaims;
  const result = await db.query(
    "SELECT banned FROM users WHERE id = $1",
    [claims.id]
  );

  if (!result.rows[0] || result.rows[0].banned) {
    return reply.code(403).send({ error: "account_disabled" });
  }
}

const credentials = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(10).max(128)
}).strict();

function readCredentials(body: unknown) {
  return credentials.safeParse(body);
}

function issueToken(id: string, role: string) {
  return app.jwt.sign({ id, role }, { expiresIn: "1h" });
}

app.get("/health", async (_req, reply) => {
  await db.query("SELECT 1");
  return reply.send({ ok: true });
});

app.post("/auth/register", {
  config: { rateLimit: { max: 8, timeWindow: "1 minute" } }
}, async (req, reply) => {
  const parsed = readCredentials(req.body);
  if (!parsed.success) {
    return reply.code(400).send({
      error: "invalid_input",
      message: "Enter a valid email and a password with at least 10 characters."
    });
  }

  const email = parsed.data.email.toLowerCase();
  const passwordHash = await argon2.hash(parsed.data.password);

  try {
    const result = await db.query(
      "INSERT INTO users(email, password_hash) VALUES($1, $2) RETURNING id, role",
      [email, passwordHash]
    );
    const user = result.rows[0] as { id: string; role: string };
    return reply.code(201).send({ token: issueToken(user.id, user.role) });
  } catch (error) {
    if ((error as { code?: string }).code === "23505") {
      return reply.code(409).send({ error: "email_in_use" });
    }
    throw error;
  }
});

app.post("/auth/login", {
  config: { rateLimit: { max: 8, timeWindow: "1 minute" } }
}, async (req, reply) => {
  const parsed = readCredentials(req.body);
  if (!parsed.success) {
    return reply.code(400).send({
      error: "invalid_input",
      message: "Enter a valid email and password."
    });
  }

  const email = parsed.data.email.toLowerCase();
  const result = await db.query(
    "SELECT id, role, password_hash, banned FROM users WHERE email = $1",
    [email]
  );
  const user = result.rows[0] as
    | { id: string; role: string; password_hash: string; banned: boolean }
    | undefined;

  if (!user || user.banned || !(await argon2.verify(user.password_hash, parsed.data.password))) {
    return reply.code(401).send({ error: "invalid_credentials" });
  }

  return reply.send({ token: issueToken(user.id, user.role) });
});

app.get("/auth/me", { preHandler: requireUser }, async (req, reply) => {
  const claims = req.user as UserClaims;
  const result = await db.query(
    "SELECT id, email, role FROM users WHERE id = $1",
    [claims.id]
  );
  if (!result.rows[0]) {
    return reply.code(404).send({ error: "not_found" });
  }
  return reply.send(result.rows[0]);
});

app.setErrorHandler((error, req, reply) => {
  req.log.error({ err: error }, "Request failed");
  if (!reply.sent) {
    reply.code(500).send({ error: "internal_error" });
  }
});

app.addHook("onClose", async () => {
  await db.end();
});

await db.query(await (await import("node:fs/promises")).readFile(
  join(process.cwd(), "schema.sql"),
  "utf8"
));

await app.register(fastifyStatic, {
  root: join(process.cwd(), "public"),
  prefix: "/"
});

await app.listen({
  port: Number(env.PORT ?? 3000),
  host: "0.0.0.0"
});
