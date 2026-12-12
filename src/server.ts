import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import fastifyHelmet from "@fastify/helmet";
import fastifyJwt from "@fastify/jwt";
import fastifyRateLimit from "@fastify/rate-limit";
import fastifyStatic from "@fastify/static";
import argon2 from "argon2";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import {
  GetObjectCommand,
  HeadObjectCommand,
  PutBucketCorsCommand,
  PutObjectCommand,
  S3Client
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { z } from "zod";

const env = process.env;
const databaseUrl = env.DATABASE_URL;
const jwtSecret = env.JWT_SECRET;
const adminEmail = env.SITE_ADMIN_EMAIL?.trim().toLowerCase() ?? "";

if (!databaseUrl) throw new Error("DATABASE_URL is required.");
if (!jwtSecret || jwtSecret.length < 32) throw new Error("JWT_SECRET must contain at least 32 characters.");

const bucket = env.NEON_STORAGE_BUCKET ?? "";
const storageReady = Boolean(
  bucket &&
  env.AWS_ENDPOINT_URL_S3 &&
  env.AWS_ACCESS_KEY_ID &&
  env.AWS_SECRET_ACCESS_KEY &&
  env.AWS_REGION
);
const storageOrigin = env.AWS_ENDPOINT_URL_S3 ? new URL(env.AWS_ENDPOINT_URL_S3).origin : "";
const publicOrigin = env.PUBLIC_ORIGIN ?? "https://mabina-nation-cmos.onrender.com";
const s3 = storageReady ? new S3Client({
  region: env.AWS_REGION,
  endpoint: env.AWS_ENDPOINT_URL_S3,
  forcePathStyle: true,
  credentials: {
    accessKeyId: env.AWS_ACCESS_KEY_ID!,
    secretAccessKey: env.AWS_SECRET_ACCESS_KEY!
  }
}) : null;

const db = new pg.Pool({
  connectionString: databaseUrl,
  max: 5,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 10_000
});
const app = Fastify({ logger: true, bodyLimit: 1_048_576 });

await app.register(fastifyHelmet, {
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      mediaSrc: ["'self'", ...(storageOrigin ? [storageOrigin] : [])],
      connectSrc: ["'self'", ...(storageOrigin ? [storageOrigin] : [])],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"]
    }
  }
});
await app.register(fastifyRateLimit, { max: 100, timeWindow: "1 minute" });
await app.register(fastifyJwt, { secret: jwtSecret });

type SessionUser = {
  id: string;
  role: string;
  age_status: string;
  creator_status: string;
};

async function requireUser(req: FastifyRequest, reply: FastifyReply) {
  try {
    await req.jwtVerify();
  } catch {
    return reply.code(401).send({ error: "unauthorized" });
  }

  const claims = req.user as SessionUser;
  const result = await db.query(
    "SELECT role, age_status, creator_status, banned FROM users WHERE id = $1",
    [claims.id]
  );
  const user = result.rows[0] as
    | { role: string; age_status: string; creator_status: string; banned: boolean }
    | undefined;

  if (!user || user.banned) {
    return reply.code(403).send({ error: "account_disabled" });
  }
  Object.assign(claims, user);
}

function requireRole(...allowed: string[]) {
  return async (req: FastifyRequest, reply: FastifyReply) => {
    const user = req.user as SessionUser;
    if (!allowed.includes(user.role)) {
      return reply.code(403).send({ error: "forbidden" });
    }
  };
}

function issueToken(id: string, role: string) {
  return app.jwt.sign({ id, role }, { expiresIn: "1h" });
}

async function audit(actorId: string | null, action: string, target: string | null, detail: object = {}) {
  await db.query(
    "INSERT INTO audit_log(actor_id, action, target, detail) VALUES($1,$2,$3,$4)",
    [actorId, action, target, detail]
  );
}

async function balance(client: pg.Pool | pg.PoolClient, userId: string) {
  const result = await client.query(
    "SELECT COALESCE(SUM(amount_ugx),0) AS balance FROM ledger WHERE user_id=$1",
    [userId]
  );
  return Number(result.rows[0].balance);
}

const credentials = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(10).max(128)
}).strict();

app.get("/health", async (_req, reply) => {
  await db.query("SELECT 1");
  return reply.send({ ok: true });
});

app.post("/auth/register", {
  config: { rateLimit: { max: 8, timeWindow: "1 minute" } }
}, async (req, reply) => {
  const parsed = credentials.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: "invalid_input" });
  }

  const email = parsed.data.email.toLowerCase();
  const passwordHash = await argon2.hash(parsed.data.password);
  const role = adminEmail && email === adminEmail ? "admin" : "viewer";

  try {
    const result = await db.query(
      "INSERT INTO users(email,password_hash,role) VALUES($1,$2,$3) RETURNING id,role",
      [email, passwordHash, role]
    );
    const user = result.rows[0] as { id: string; role: string };
    if (role === "admin") await audit(user.id, "site_admin_bootstrap", user.id);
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
  const parsed = credentials.safeParse(req.body);
  if (!parsed.success) {
    return reply.code(400).send({ error: "invalid_input" });
  }

  const email = parsed.data.email.toLowerCase();
  const result = await db.query(
    "SELECT id,role,password_hash,banned FROM users WHERE email=$1",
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
  const user = req.user as SessionUser;
  const result = await db.query(
    "SELECT id,email,role,age_status,creator_status,created_at FROM users WHERE id=$1",
    [user.id]
  );
  if (!result.rows[0]) return reply.code(404).send({ error: "not_found" });
  return reply.send(result.rows[0]);
});

app.post("/account/age-verification", { preHandler: requireUser }, async (req, reply) => {
  const parsed = z.object({
    providerReference: z.string().trim().min(6).max(250)
  }).strict().safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "invalid_input" });

  const user = req.user as SessionUser;
  if (user.age_status === "verified") return reply.send({ ok: true, status: "verified" });
  await db.query(
    "UPDATE users SET age_status='pending', age_verification_ref=$2 WHERE id=$1",
    [user.id, parsed.data.providerReference]
  );
  await audit(user.id, "age_verification_requested", user.id);
  return reply.code(202).send({ ok: true, status: "pending" });
});

app.post("/creator/apply", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  if (user.age_status !== "verified") {
    return reply.code(409).send({ error: "age_verification_required" });
  }
  if (user.creator_status === "verified") return reply.send({ ok: true, status: "verified" });
  await db.query(
    "UPDATE users SET creator_status='pending' WHERE id=$1",
    [user.id]
  );
  await audit(user.id, "creator_application_submitted", user.id);
  return reply.code(202).send({ ok: true, status: "pending" });
});

app.get("/wallet", { preHandler: requireUser }, async (req) => {
  const user = req.user as SessionUser;
  return { balance_ugx: await balance(db, user.id) };
});

app.post("/wallet/topup", { preHandler: requireUser }, async (_req, reply) => {
  return reply.code(503).send({ error: "payments_not_configured" });
});

app.get("/videos", { preHandler: requireUser }, async (req) => {
  const user = req.user as SessionUser;
  const result = await db.query(
    "SELECT v.id,v.title,v.price_ugx,v.created_at,EXISTS(SELECT 1 FROM entitlements e WHERE e.video_id=v.id AND e.user_id=$1) AS purchased FROM videos v WHERE v.status='approved' ORDER BY v.created_at DESC LIMIT 50",
    [user.id]
  );
  return result.rows;
});

const maxVideoBytes = 200 * 1024 * 1024;
const uploadSchema = z.object({
  title: z.string().trim().min(1).max(200),
  priceUgx: z.number().int().min(0).max(100_000_000),
  acceptsContentRules: z.literal(true),
  fileType: z.enum(["video/mp4", "video/webm", "video/quicktime"]),
  fileSize: z.number().int().positive().max(maxVideoBytes),
  models: z.array(z.object({
    name: z.string().trim().min(2).max(150),
    idVerificationRef: z.string().trim().min(3).max(250),
    releaseFileType: z.enum(["application/pdf", "image/jpeg", "image/png"]),
    releaseFileSize: z.number().int().positive().max(10 * 1024 * 1024)
  }).strict()).min(1).max(20)
}).strict();

app.post("/videos", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  if (user.role !== "creator" || user.age_status !== "verified" || user.creator_status !== "verified") {
    return reply.code(403).send({ error: "creator_verification_required" });
  }
  if (!storageReady || !s3) return reply.code(503).send({ error: "storage_not_configured" });

  const parsed = uploadSchema.safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "invalid_upload_details" });

  const key = "videos/" + randomUUID();
  const uploadUrl = await getSignedUrl(
    s3,
    new PutObjectCommand({
      Bucket: bucket,
      Key: key,
      ContentType: parsed.data.fileType,
      ContentLength: parsed.data.fileSize,
      Metadata: { owner_id: user.id }
    }),
    { expiresIn: 900 }
  );
  const releaseUploads = await Promise.all(parsed.data.models.map(async (model, modelIndex) => {
    const releaseKey = "releases/" + randomUUID();
    const releaseUrl = await getSignedUrl(
      s3,
      new PutObjectCommand({
        Bucket: bucket,
        Key: releaseKey,
        ContentType: model.releaseFileType,
        ContentLength: model.releaseFileSize,
        Metadata: { owner_id: user.id }
      }),
      { expiresIn: 900 }
    );
    return {
      modelIndex,
      key: releaseKey,
      uploadUrl: releaseUrl,
      uploadHeaders: {
        "Content-Type": model.releaseFileType,
        "x-amz-meta-owner_id": user.id
      }
    };
  }));

  const client = await db.connect();
  let videoId = "";
  try {
    await client.query("BEGIN");
    const current = await client.query(
      "SELECT role,age_status,creator_status FROM users WHERE id=$1 FOR UPDATE",
      [user.id]
    );
    const state = current.rows[0] as
      | { role: string; age_status: string; creator_status: string }
      | undefined;
    if (!state || state.role !== "creator" || state.age_status !== "verified" || state.creator_status !== "verified") {
      await client.query("ROLLBACK");
      return reply.code(403).send({ error: "creator_verification_required" });
    }

    const result = await client.query(
      "INSERT INTO videos(creator_id,title,price_ugx,storage_key,status) VALUES($1,$2,$3,$4,'quarantined') RETURNING id",
      [user.id, parsed.data.title, parsed.data.priceUgx, key]
    );
    videoId = String(result.rows[0].id);
    for (const [index, model] of parsed.data.models.entries()) {
      await client.query(
        "INSERT INTO model_releases(video_id,model_name,id_verification_ref,consent_doc_key) VALUES($1,$2,$3,$4)",
        [videoId, model.name, model.idVerificationRef, releaseUploads[index].key]
      );
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }

  await audit(user.id, "video_upload_started", videoId, { fileType: parsed.data.fileType });
  return reply.code(201).send({
    id: videoId,
    uploadUrl,
    uploadHeaders: {
      "Content-Type": parsed.data.fileType,
      "x-amz-meta-owner_id": user.id
    },
    releaseUploads,
    expiresInSeconds: 900
  });
});

app.post("/videos/:id/complete", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });
  if (!storageReady || !s3) return reply.code(503).send({ error: "storage_not_configured" });

  const result = await db.query(
    "SELECT storage_key FROM videos WHERE id=$1 AND creator_id=$2 AND status='quarantined'",
    [id.data, user.id]
  );
  const row = result.rows[0] as { storage_key: string } | undefined;
  if (!row) return reply.code(404).send({ error: "not_found" });

  try {
    const head = await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: row.storage_key }));
    if (!head.ContentLength || head.ContentLength > maxVideoBytes) {
      return reply.code(400).send({ error: "invalid_video_size" });
    }
    if (!["video/mp4", "video/webm", "video/quicktime"].includes(head.ContentType ?? "")) {
      return reply.code(400).send({ error: "invalid_video_type" });
    }
    if (head.Metadata?.owner_id !== user.id) {
      return reply.code(403).send({ error: "upload_owner_mismatch" });
    }
  } catch {
    return reply.code(409).send({ error: "upload_not_found" });
  }

  const releases = await db.query(
    "SELECT consent_doc_key FROM model_releases WHERE video_id=$1",
    [id.data]
  );
  if (!releases.rows.length) return reply.code(400).send({ error: "release_document_missing" });
  for (const release of releases.rows as Array<{ consent_doc_key: string }>) {
    try {
      const document = await s3.send(new HeadObjectCommand({
        Bucket: bucket,
        Key: release.consent_doc_key
      }));
      if (
        !document.ContentLength ||
        document.ContentLength > 10 * 1024 * 1024 ||
        !["application/pdf", "image/jpeg", "image/png"].includes(document.ContentType ?? "") ||
        document.Metadata?.owner_id !== user.id
      ) {
        return reply.code(400).send({ error: "invalid_release_document" });
      }
    } catch {
      return reply.code(409).send({ error: "release_document_missing" });
    }
  }

  await db.query(
    "UPDATE videos SET status='pending_review' WHERE id=$1 AND creator_id=$2 AND status='quarantined'",
    [id.data, user.id]
  );
  await audit(user.id, "video_submitted_for_review", id.data);
  return reply.code(202).send({ ok: true, status: "pending_review" });
});

app.post("/videos/:id/purchase", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });

  const client = await db.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT id FROM users WHERE id=$1 FOR UPDATE", [user.id]);

    const video = await client.query(
      "SELECT price_ugx FROM videos WHERE id=$1 AND status='approved'",
      [id.data]
    );
    if (!video.rows[0]) {
      await client.query("ROLLBACK");
      return reply.code(404).send({ error: "not_found" });
    }

    const existing = await client.query(
      "SELECT 1 FROM entitlements WHERE user_id=$1 AND video_id=$2",
      [user.id, id.data]
    );
    if (existing.rows[0]) {
      await client.query("COMMIT");
      return reply.send({ ok: true, alreadyOwned: true });
    }

    const price = Number(video.rows[0].price_ugx);
    if ((await balance(client, user.id)) < price) {
      await client.query("ROLLBACK");
      return reply.code(402).send({ error: "insufficient_funds" });
    }

    await client.query(
      "INSERT INTO ledger(user_id,amount_ugx,kind,ref,idempotency_key) VALUES($1,$2,'video_purchase',$3,$4)",
      [user.id, -price, id.data, "video-purchase:" + user.id + ":" + id.data]
    );
    await client.query(
      "INSERT INTO entitlements(user_id,video_id) VALUES($1,$2)",
      [user.id, id.data]
    );
    await client.query("COMMIT");
    await audit(user.id, "video_purchased", id.data, { amountUgx: price });
    return reply.send({ ok: true });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
});

app.get("/videos/:id/stream", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });
  if (user.age_status !== "verified") return reply.code(403).send({ error: "age_verification_required" });
  if (!storageReady || !s3) return reply.code(503).send({ error: "storage_not_configured" });

  const result = await db.query(
    "SELECT v.storage_key FROM videos v JOIN entitlements e ON e.video_id=v.id WHERE v.id=$1 AND e.user_id=$2 AND v.status='approved'",
    [id.data, user.id]
  );
  const video = result.rows[0] as { storage_key: string } | undefined;
  if (!video) return reply.code(403).send({ error: "purchase_required" });

  const url = await getSignedUrl(
    s3,
    new GetObjectCommand({ Bucket: bucket, Key: video.storage_key }),
    { expiresIn: 300 }
  );
  reply.header("Cache-Control", "no-store");
  return reply.send({ url, expiresInSeconds: 300 });
});

app.get("/wallet/topup/:id", { preHandler: requireUser }, async (_req, reply) => {
  return reply.code(503).send({ error: "payments_not_configured" });
});

app.post("/reports", { preHandler: requireUser }, async (req, reply) => {
  const parsed = z.object({
    videoId: z.string().uuid(),
    reason: z.string().trim().min(3).max(1000)
  }).strict().safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "invalid_input" });

  const user = req.user as SessionUser;
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const video = await client.query(
      "SELECT id FROM videos WHERE id=$1 AND status='approved' FOR UPDATE",
      [parsed.data.videoId]
    );
    if (!video.rows[0]) {
      await client.query("ROLLBACK");
      return reply.code(404).send({ error: "not_found" });
    }
    await client.query(
      "INSERT INTO reports(reporter_id,video_id,reason) VALUES($1,$2,$3)",
      [user.id, parsed.data.videoId, parsed.data.reason]
    );
    await client.query(
      "UPDATE videos SET status='pending_review' WHERE id=$1",
      [parsed.data.videoId]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  await audit(user.id, "video_reported", parsed.data.videoId);
  return reply.code(201).send({ ok: true });
});

app.get("/games", { preHandler: requireUser }, async () => {
  return (await db.query(
    "SELECT id,name,session_price_ugx FROM games WHERE active=true ORDER BY name"
  )).rows;
});

app.post("/games/:id/session", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });

  const client = await db.connect();
  const sessionId = randomUUID();
  try {
    await client.query("BEGIN");
    await client.query("SELECT id FROM users WHERE id=$1 FOR UPDATE", [user.id]);
    const game = await client.query(
      "SELECT session_price_ugx FROM games WHERE id=$1 AND active=true",
      [id.data]
    );
    if (!game.rows[0]) {
      await client.query("ROLLBACK");
      return reply.code(404).send({ error: "not_found" });
    }
    const price = Number(game.rows[0].session_price_ugx);
    if ((await balance(client, user.id)) < price) {
      await client.query("ROLLBACK");
      return reply.code(402).send({ error: "insufficient_funds" });
    }
    await client.query(
      "INSERT INTO ledger(user_id,amount_ugx,kind,ref,idempotency_key) VALUES($1,$2,'game_session',$3,$4)",
      [user.id, -price, id.data, "game-session:" + sessionId]
    );
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
  return reply.send({
    sessionId,
    gameToken: app.jwt.sign({ sid: sessionId, gid: id.data, uid: user.id }, { expiresIn: "2h" })
  });
});

const moderators = [requireUser, requireRole("moderator", "admin")];

app.get("/mod/age-queue", { preHandler: moderators }, async () => {
  return (await db.query(
    "SELECT id,email,age_verification_ref,created_at FROM users WHERE age_status='pending' ORDER BY created_at"
  )).rows;
});

app.get("/mod/creator-queue", { preHandler: moderators }, async () => {
  return (await db.query(
    "SELECT id,email,age_status,creator_status,created_at FROM users WHERE creator_status='pending' ORDER BY created_at"
  )).rows;
});

app.get("/mod/content-queue", { preHandler: moderators }, async () => {
  return (await db.query(
    "SELECT v.id,v.title,v.creator_id,v.status,v.created_at,COALESCE(json_agg(json_build_object('id',m.id,'model_name',m.model_name,'id_verification_ref',m.id_verification_ref,'consent_doc_key',m.consent_doc_key,'verified_adult',m.verified_adult)) FILTER (WHERE m.id IS NOT NULL),'[]'::json) AS models FROM videos v LEFT JOIN model_releases m ON m.video_id=v.id WHERE v.status='pending_review' GROUP BY v.id ORDER BY v.created_at"
  )).rows;
});

app.get("/mod/reports", { preHandler: moderators }, async () => {
  return (await db.query(
    "SELECT r.id,r.reason,r.created_at,r.video_id,v.title FROM reports r JOIN videos v ON v.id=r.video_id WHERE r.status='open' ORDER BY r.created_at"
  )).rows;
});

app.post("/mod/users/:id/age-decision", { preHandler: moderators }, async (req, reply) => {
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  const parsed = z.object({ verified: z.boolean(), note: z.string().trim().max(1000).optional() }).strict().safeParse(req.body);
  if (!id.success || !parsed.success) return reply.code(400).send({ error: "invalid_input" });

  const current = await db.query(
    "SELECT age_verification_ref FROM users WHERE id=$1 AND age_status='pending'",
    [id.data]
  );
  if (!current.rows[0]) return reply.code(404).send({ error: "not_found" });
  if (parsed.data.verified && !current.rows[0].age_verification_ref) {
    return reply.code(409).send({ error: "verification_reference_required" });
  }
  await db.query(
    "UPDATE users SET age_status=$2 WHERE id=$1",
    [id.data, parsed.data.verified ? "verified" : "rejected"]
  );
  await audit((req.user as SessionUser).id, "age_verification_decided", id.data, {
    verified: parsed.data.verified,
    note: parsed.data.note ?? ""
  });
  return reply.send({ ok: true });
});

app.post("/mod/users/:id/creator-decision", { preHandler: moderators }, async (req, reply) => {
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  const parsed = z.object({ approve: z.boolean(), note: z.string().trim().max(1000).optional() }).strict().safeParse(req.body);
  if (!id.success || !parsed.success) return reply.code(400).send({ error: "invalid_input" });

  const current = await db.query(
    "SELECT age_status FROM users WHERE id=$1 AND creator_status='pending'",
    [id.data]
  );
  if (!current.rows[0]) return reply.code(404).send({ error: "not_found" });
  if (parsed.data.approve && current.rows[0].age_status !== "verified") {
    return reply.code(409).send({ error: "age_verification_required" });
  }
  await db.query(
    "UPDATE users SET creator_status=$2,role=$3 WHERE id=$1",
    [id.data, parsed.data.approve ? "verified" : "rejected", parsed.data.approve ? "creator" : "viewer"]
  );
  await audit((req.user as SessionUser).id, "creator_application_decided", id.data, {
    approved: parsed.data.approve,
    note: parsed.data.note ?? ""
  });
  return reply.send({ ok: true });
});

app.get("/mod/models/:id/release", { preHandler: moderators }, async (req, reply) => {
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });
  if (!storageReady || !s3) return reply.code(503).send({ error: "storage_not_configured" });

  const result = await db.query(
    "SELECT consent_doc_key FROM model_releases WHERE id=$1",
    [id.data]
  );
  const row = result.rows[0] as { consent_doc_key: string } | undefined;
  if (!row) return reply.code(404).send({ error: "not_found" });
  const url = await getSignedUrl(
    s3,
    new GetObjectCommand({ Bucket: bucket, Key: row.consent_doc_key }),
    { expiresIn: 300 }
  );
  reply.header("Cache-Control", "no-store");
  return reply.send({ url, expiresInSeconds: 300 });
});

app.post("/mod/models/:id/decision", { preHandler: moderators }, async (req, reply) => {
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  const parsed = z.object({
    verifiedAdult: z.boolean(),
    note: z.string().trim().max(1000).optional()
  }).strict().safeParse(req.body);
  if (!id.success || !parsed.success) return reply.code(400).send({ error: "invalid_input" });

  const result = await db.query(
    "UPDATE model_releases SET verified_adult=$2 WHERE id=$1 AND id_verification_ref<>'' AND consent_doc_key<>'' RETURNING video_id",
    [id.data, parsed.data.verifiedAdult]
  );
  if (!result.rows[0]) return reply.code(404).send({ error: "not_found" });
  await audit((req.user as SessionUser).id, "model_adult_status_decided", id.data, {
    verifiedAdult: parsed.data.verifiedAdult,
    note: parsed.data.note ?? ""
  });
  return reply.send({ ok: true });
});

app.post("/mod/videos/:id/decision", { preHandler: moderators }, async (req, reply) => {
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  const parsed = z.object({ approve: z.boolean(), note: z.string().trim().max(1000).optional() }).strict().safeParse(req.body);
  if (!id.success || !parsed.success) return reply.code(400).send({ error: "invalid_input" });

  const video = await db.query(
    "SELECT v.storage_key,COUNT(m.id)::int AS model_count,COALESCE(bool_and(m.verified_adult),false) AS all_models_verified FROM videos v LEFT JOIN model_releases m ON m.video_id=v.id WHERE v.id=$1 AND v.status='pending_review' GROUP BY v.id",
    [id.data]
  );
  const row = video.rows[0] as
    | { storage_key: string; model_count: number; all_models_verified: boolean }
    | undefined;
  if (!row) return reply.code(404).send({ error: "not_found" });
  if (parsed.data.approve && (!row.model_count || !row.all_models_verified)) {
    return reply.code(409).send({ error: "model_verification_incomplete" });
  }
  if (parsed.data.approve) {
    if (!storageReady || !s3) return reply.code(503).send({ error: "storage_not_configured" });
    try {
      await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: row.storage_key }));
    } catch {
      return reply.code(409).send({ error: "video_file_missing" });
    }
  }

  await db.query(
    "UPDATE videos SET status=$2 WHERE id=$1 AND status='pending_review'",
    [id.data, parsed.data.approve ? "approved" : "rejected"]
  );
  await audit((req.user as SessionUser).id, parsed.data.approve ? "video_approved" : "video_rejected", id.data, {
    note: parsed.data.note ?? ""
  });
  return reply.send({ ok: true });
});

app.post("/mod/reports/:id/decision", { preHandler: moderators }, async (req, reply) => {
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  const parsed = z.object({ status: z.enum(["actioned", "dismissed"]) }).strict().safeParse(req.body);
  if (!id.success || !parsed.success) return reply.code(400).send({ error: "invalid_input" });

  const result = await db.query(
    "UPDATE reports SET status=$2 WHERE id=$1 AND status='open' RETURNING video_id",
    [id.data, parsed.data.status]
  );
  if (!result.rows[0]) return reply.code(404).send({ error: "not_found" });
  await audit((req.user as SessionUser).id, "report_decided", id.data, { status: parsed.data.status });
  return reply.send({ ok: true });
});

app.post("/mod/users/:id/ban", { preHandler: [requireUser, requireRole("admin")] }, async (req, reply) => {
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(400).send({ error: "invalid_input" });
  const result = await db.query("UPDATE users SET banned=true WHERE id=$1 RETURNING id", [id.data]);
  if (!result.rows[0]) return reply.code(404).send({ error: "not_found" });
  await audit((req.user as SessionUser).id, "user_banned", id.data);
  return reply.send({ ok: true });
});

app.setErrorHandler((error, req, reply) => {
  req.log.error({ err: error }, "Request failed");
  if (!reply.sent) {
    const statusCode = (error as { statusCode?: number }).statusCode;
    const status = statusCode && statusCode < 500 ? statusCode : 500;
    reply.code(status).send({ error: status === 500 ? "internal_error" : "bad_request" });
  }
});

app.addHook("onClose", async () => {
  await db.end();
});

await db.query(await (await import("node:fs/promises")).readFile(
  join(process.cwd(), "schema.sql"),
  "utf8"
));

if (adminEmail) {
  const result = await db.query(
    "UPDATE users SET role='admin' WHERE email=$1 AND role<>'admin' RETURNING id",
    [adminEmail]
  );
  if (result.rows[0]) {
    await audit(null, "site_admin_bootstrap", String(result.rows[0].id));
  }
}

if (storageReady && s3) {
  try {
    await s3.send(new PutBucketCorsCommand({
      Bucket: bucket,
      CORSConfiguration: {
        CORSRules: [{
          AllowedOrigins: [publicOrigin],
          AllowedMethods: ["PUT", "GET", "HEAD"],
          AllowedHeaders: ["*"],
          ExposeHeaders: ["ETag"],
          MaxAgeSeconds: 3600
        }]
      }
    }));
  } catch (error) {
    app.log.warn({ err: error }, "Could not configure storage CORS");
  }
}
app.log.info({ configured: storageReady }, "Private object storage configuration");

await app.register(fastifyStatic, {
  root: join(process.cwd(), "public"),
  prefix: "/"
});

await app.listen({
  port: Number(env.PORT ?? 3000),
  host: "0.0.0.0"
});
