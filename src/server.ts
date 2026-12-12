import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";
import fastifyHelmet from "@fastify/helmet";
import fastifyJwt from "@fastify/jwt";
import fastifyRateLimit from "@fastify/rate-limit";
import fastifyStatic from "@fastify/static";
import argon2 from "argon2";
import pg from "pg";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { createReadStream, createWriteStream } from "node:fs";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import {
  DeleteObjectsCommand,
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
const membershipPriceUgx = 10_000;
const adminVideoPriceUgx = 20_000;
const mtnMode = env.MTN_MODE === "production" ? "production" : "sandbox";
const mtnBaseUrl = env.MTN_BASE_URL ?? (mtnMode === "production"
  ? "https://momoapi.momo.africa"
  : "https://sandbox.momodeveloper.mtn.com");
const mtnTargetEnvironment = mtnMode === "production" ? "mtnuganda" : "sandbox";
const mtnApiUser = env.MTN_API_USER ?? "";
const mtnApiKey = env.MTN_API_KEY ?? "";
const mtnSubscriptionKey = env.MTN_SUBSCRIPTION_KEY ?? "";
const paymentsEnabled = Boolean(mtnApiUser && mtnApiKey && mtnSubscriptionKey);
let cachedMtnToken = "";
let cachedMtnTokenExpiresAt = 0;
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
await db.query("ALTER TABLE videos ADD COLUMN IF NOT EXISTS thumbnail_key TEXT");
await db.query("ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimized_480_key TEXT");
await db.query("ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimized_720_key TEXT");
await db.query("ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimization_status TEXT NOT NULL DEFAULT 'not_requested' CHECK (optimization_status IN ('not_requested','waiting_for_upload','pending','processing','ready','failed'))");
await db.query("ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimization_started_at TIMESTAMPTZ");
await db.query("ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimization_attempts INT NOT NULL DEFAULT 0");
await db.query("CREATE INDEX IF NOT EXISTS videos_optimization_queue_idx ON videos(optimization_status, optimization_started_at, created_at)");
await db.query("UPDATE videos SET optimization_status='pending' WHERE status IN ('approved','pending_review') AND optimization_status='not_requested'");

await app.register(fastifyHelmet, {
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", "data:", "blob:", ...(storageOrigin ? [storageOrigin] : [])],
      mediaSrc: ["'self'", "blob:", ...(storageOrigin ? [storageOrigin] : [])],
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
  membership_expires_at: string | null;
  trial_expires_at: string | null;
};

async function requireUser(req: FastifyRequest, reply: FastifyReply) {
  try {
    await req.jwtVerify();
  } catch {
    return reply.code(401).send({ error: "unauthorized" });
  }

  const claims = req.user as SessionUser;
  const result = await db.query(
    "SELECT role, age_status, creator_status, membership_expires_at, trial_expires_at, banned FROM users WHERE id = $1",
    [claims.id]
  );
  const user = result.rows[0] as
    | { role: string; age_status: string; creator_status: string; membership_expires_at: string | null; trial_expires_at: string | null; banned: boolean }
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

function trialIsActive(user: { trial_expires_at?: string | null }) {
  return Boolean(user.trial_expires_at && new Date(user.trial_expires_at).getTime() > Date.now());
}

function paidMembershipIsActive(user: { membership_expires_at?: string | null }) {
  return Boolean(user.membership_expires_at && new Date(user.membership_expires_at).getTime() > Date.now());
}

function membershipIsActive(user: { role: string; membership_expires_at?: string | null; trial_expires_at?: string | null }) {
  return user.role === "admin" || trialIsActive(user) || paidMembershipIsActive(user);
}

function normalizeUgandaPhone(input: string) {
  const compact = input.trim().replace(/[\s()-]/g, "").replace(/^\+/, "");
  const msisdn = compact.startsWith("0") ? "256" + compact.slice(1) : compact;
  if (!/^256[0-9]{9}$/.test(msisdn)) throw new Error("invalid_phone");
  return msisdn;
}

async function getMtnAccessToken() {
  if (!paymentsEnabled) throw new Error("payments_not_configured");
  if (cachedMtnToken && cachedMtnTokenExpiresAt > Date.now() + 15_000) return cachedMtnToken;

  const response = await fetch(mtnBaseUrl + "/collection/token", {
    method: "POST",
    headers: {
      Authorization: "Basic " + Buffer.from(mtnApiUser + ":" + mtnApiKey).toString("base64"),
      "Ocp-Apim-Subscription-Key": mtnSubscriptionKey,
      "X-Target-Environment": mtnTargetEnvironment
    }
  });
  if (!response.ok) throw new Error("mtn_auth_failed");
  const result = await response.json() as { access_token?: string; expires_in?: number };
  if (!result.access_token) throw new Error("mtn_auth_failed");
  cachedMtnToken = result.access_token;
  cachedMtnTokenExpiresAt = Date.now() + Math.max(30, Number(result.expires_in ?? 300) - 30) * 1000;
  return cachedMtnToken;
}

async function requestMtnPayment(reference: string, amountUgx: number, phoneInput: string, message: string) {
  const phone = normalizeUgandaPhone(phoneInput);
  const accessToken = await getMtnAccessToken();
  const response = await fetch(mtnBaseUrl + "/collection/v1_0/requesttopay", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + accessToken,
      "Ocp-Apim-Subscription-Key": mtnSubscriptionKey,
      "X-Target-Environment": mtnTargetEnvironment,
      "X-Reference-Id": reference,
      "X-Callback-Url": publicOrigin + "/payments/mtn/callback",
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      amount: String(amountUgx),
      currency: "UGX",
      externalId: reference,
      payer: { partyIdType: "MSISDN", partyId: phone },
      payerMessage: message,
      payeeNote: message
    })
  });
  if (response.status !== 202 && !response.ok) throw new Error("mtn_request_failed");
}

async function createPendingPayment(
  userId: string,
  kind: "membership" | "video_purchase",
  amountUgx: number,
  phoneNumber: string,
  videoId: string | null = null
) {
  const phone = normalizeUgandaPhone(phoneNumber);
  const existing = await db.query(
    "SELECT id FROM payments WHERE user_id=$1 AND payment_kind=$2 AND status='PENDING' AND video_id IS NOT DISTINCT FROM $3 ORDER BY created_at DESC LIMIT 1",
    [userId, kind, videoId]
  );
  if (existing.rows[0]) return { paymentId: String(existing.rows[0].id), status: "PENDING" };

  const id = randomUUID();
  await db.query(
    "INSERT INTO payments(id,user_id,amount_ugx,status,payment_kind,video_id,provider_reference) VALUES($1,$2,$3,'PENDING',$4,$5,$1)",
    [id, userId, amountUgx, kind, videoId]
  );
  try {
    await requestMtnPayment(id, amountUgx, phone, kind === "membership" ? "Mabina monthly membership" : "Mabina video purchase");
  } catch (error) {
    await db.query("UPDATE payments SET status='FAILED' WHERE id=$1 AND status='PENDING'", [id]);
    throw error;
  }
  return { paymentId: id, status: "PENDING" };
}

async function getMtnPaymentStatus(reference: string) {
  const accessToken = await getMtnAccessToken();
  const response = await fetch(
    mtnBaseUrl + "/collection/v1_0/requesttopay/" + encodeURIComponent(reference),
    {
      headers: {
        Authorization: "Bearer " + accessToken,
        "Ocp-Apim-Subscription-Key": mtnSubscriptionKey,
        "X-Target-Environment": mtnTargetEnvironment
      }
    }
  );
  if (!response.ok) throw new Error("mtn_status_unavailable");
  return await response.json() as { status?: string };
}

async function applyMtnPaymentStatus(paymentId: string, providerStatus: string) {
  const status = providerStatus.toUpperCase();
  if (status !== "SUCCESSFUL" && status !== "FAILED") return;
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const result = await client.query(
      "SELECT id,user_id,amount_ugx,status,payment_kind,video_id FROM payments WHERE id=$1 FOR UPDATE",
      [paymentId]
    );
    const payment = result.rows[0] as
      | { id: string; user_id: string; amount_ugx: string | number; status: string; payment_kind: string; video_id: string | null }
      | undefined;
    if (!payment || payment.status !== "PENDING") {
      await client.query("COMMIT");
      return;
    }
    if (status === "FAILED") {
      await client.query("UPDATE payments SET status='FAILED' WHERE id=$1", [paymentId]);
      await client.query("COMMIT");
      return;
    }

    const amount = Number(payment.amount_ugx);
    await client.query("UPDATE payments SET status='SUCCESSFUL',completed_at=now() WHERE id=$1", [paymentId]);
    await client.query(
      "INSERT INTO ledger(user_id,amount_ugx,kind,ref,idempotency_key) VALUES($1,$2,'topup',$3,$4)",
      [payment.user_id, amount, paymentId, "mtn-receipt:" + paymentId]
    );

    if (payment.payment_kind === "membership") {
      await client.query(
        "INSERT INTO ledger(user_id,amount_ugx,kind,ref,idempotency_key) VALUES($1,$2,'membership_fee',$3,$4)",
        [payment.user_id, -amount, paymentId, "membership-fee:" + paymentId]
      );
      await client.query(
        "UPDATE users SET membership_expires_at=GREATEST(COALESCE(membership_expires_at,now()),COALESCE(trial_expires_at,now()),now()) + INTERVAL '30 days' WHERE id=$1",
        [payment.user_id]
      );
    } else if (payment.payment_kind === "video_purchase" && payment.video_id) {
      const videoResult = await client.query(
        "SELECT v.creator_id,u.role AS creator_role FROM videos v JOIN users u ON u.id=v.creator_id WHERE v.id=$1 AND v.status='approved' FOR UPDATE OF v",
        [payment.video_id]
      );
      const video = videoResult.rows[0] as { creator_id: string; creator_role: string } | undefined;
      if (!video) throw new Error("video_unavailable");
      await client.query(
        "INSERT INTO ledger(user_id,amount_ugx,kind,ref,idempotency_key) VALUES($1,$2,'video_purchase',$3,$4)",
        [payment.user_id, -amount, payment.video_id, "video-charge:" + paymentId]
      );
      const entitlement = await client.query(
        "INSERT INTO entitlements(user_id,video_id) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING video_id",
        [payment.user_id, payment.video_id]
      );
      if (entitlement.rows[0] && video.creator_role !== "admin" && video.creator_id !== payment.user_id) {
        await client.query(
          "INSERT INTO ledger(user_id,amount_ugx,kind,ref,idempotency_key) VALUES($1,$2,'creator_payout',$3,$4)",
          [video.creator_id, amount, payment.video_id, "creator-earning:" + paymentId]
        );
      }
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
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
      "INSERT INTO users(email,password_hash,role,trial_expires_at) VALUES($1,$2,$3,now() + INTERVAL '20 days') RETURNING id,role",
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
    "SELECT id,email,role,age_status,creator_status,membership_expires_at,trial_expires_at,created_at FROM users WHERE id=$1",
    [user.id]
  );
  if (!result.rows[0]) return reply.code(404).send({ error: "not_found" });
  const member = result.rows[0] as { role: string; membership_expires_at: string | null; trial_expires_at: string | null };
  return reply.send({
    ...result.rows[0],
    membership_active: membershipIsActive(member),
    trial_active: trialIsActive(member)
  });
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

app.get("/pricing", async () => ({
  membership_monthly_ugx: membershipPriceUgx,
  admin_video_ugx: adminVideoPriceUgx,
  trial_days_free: 20,
  payments_enabled: paymentsEnabled
}));

app.get("/membership", { preHandler: requireUser }, async (req) => {
  const user = req.user as SessionUser;
  return {
    active: membershipIsActive(user),
    paid_active: paidMembershipIsActive(user),
    trial_active: trialIsActive(user),
    trial_expires_at: user.trial_expires_at,
    expires_at: user.membership_expires_at,
    monthly_price_ugx: membershipPriceUgx,
    payments_enabled: paymentsEnabled
  };
});

app.post("/membership/checkout", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  if (user.role === "admin") return reply.send({ active: true, exempt: true });
  if (trialIsActive(user)) return reply.code(409).send({ error: "trial_active" });
  if (!paymentsEnabled) return reply.code(503).send({ error: "payments_not_configured" });
  const parsed = z.object({ phoneNumber: z.string().trim().min(9).max(20) }).strict().safeParse(req.body);
  if (!parsed.success) return reply.code(400).send({ error: "invalid_input" });
  try {
    return reply.code(202).send(await createPendingPayment(user.id, "membership", membershipPriceUgx, parsed.data.phoneNumber));
  } catch (error) {
    if ((error as Error).message === "invalid_phone") return reply.code(400).send({ error: "invalid_phone" });
    return reply.code(502).send({ error: "payment_provider_unavailable" });
  }
});

app.get("/payments/:id/status", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });
  const result = await db.query(
    "SELECT id,user_id,status,payment_kind,video_id,provider_reference FROM payments WHERE id=$1 AND user_id=$2",
    [id.data, user.id]
  );
  const payment = result.rows[0] as
    | { id: string; user_id: string; status: string; payment_kind: string; video_id: string | null; provider_reference: string }
    | undefined;
  if (!payment) return reply.code(404).send({ error: "not_found" });
  if (payment.status === "PENDING") {
    try {
      const provider = await getMtnPaymentStatus(payment.provider_reference);
      await applyMtnPaymentStatus(payment.id, provider.status ?? "PENDING");
    } catch {
      return reply.send({ id: payment.id, status: "PENDING", payment_kind: payment.payment_kind, video_id: payment.video_id });
    }
  }
  const latest = await db.query("SELECT status FROM payments WHERE id=$1", [payment.id]);
  return reply.send({ id: payment.id, status: latest.rows[0]?.status ?? payment.status, payment_kind: payment.payment_kind, video_id: payment.video_id });
});

app.post("/payments/mtn/callback", async (req, reply) => {
  const parsed = z.object({
    externalId: z.string().uuid().optional(),
    referenceId: z.string().uuid().optional()
  }).passthrough().safeParse(req.body);
  const id = parsed.success ? parsed.data.externalId ?? parsed.data.referenceId : undefined;
  if (!id) return reply.code(202).send({ ok: true });
  const payment = await db.query("SELECT id,provider_reference FROM payments WHERE id=$1", [id]);
  if (!payment.rows[0]) return reply.code(202).send({ ok: true });
  try {
    const provider = await getMtnPaymentStatus(String(payment.rows[0].provider_reference));
    await applyMtnPaymentStatus(id, provider.status ?? "PENDING");
  } catch {
    // The signed-in user's status endpoint will retry the authoritative status check.
  }
  return reply.code(202).send({ ok: true });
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
    "SELECT v.id,v.title,v.price_ugx,v.created_at,v.thumbnail_key,(creator.role='admin') AS is_admin_video,(EXISTS(SELECT 1 FROM entitlements e WHERE e.video_id=v.id AND e.user_id=$1) OR v.creator_id=$1) AS purchased FROM videos v JOIN users creator ON creator.id=v.creator_id WHERE v.status='approved' ORDER BY v.created_at DESC LIMIT 50",
    [user.id]
  );
  const videos = result.rows as Array<{
    id: string;
    title: string;
    price_ugx: number;
    created_at: string;
    thumbnail_key: string | null;
    is_admin_video: boolean;
    purchased: boolean;
  }>;
  return Promise.all(videos.map(async (video) => {
    const thumbnail_url = video.thumbnail_key && storageReady && s3
      ? await getSignedUrl(
        s3,
        new GetObjectCommand({ Bucket: bucket, Key: video.thumbnail_key }),
        { expiresIn: 300 }
      )
      : null;
    return {
      id: video.id,
      title: video.title,
      price_ugx: video.price_ugx,
      created_at: video.created_at,
      is_admin_video: video.is_admin_video,
      purchased: video.purchased,
      thumbnail_url
    };
  }));
});

const maxVideoBytes = 200 * 1024 * 1024;
const maxThumbnailBytes = 1024 * 1024;
const uploadSchema = z.object({
  title: z.string().trim().min(1).max(200),
  priceUgx: z.number().int().min(0).max(100_000_000),
  acceptsContentRules: z.literal(true),
  fileType: z.enum(["video/mp4", "video/webm", "video/quicktime"]),
  fileSize: z.number().int().positive().max(maxVideoBytes),
  thumbnailSize: z.number().int().positive().max(maxThumbnailBytes),
  models: z.array(z.object({
    name: z.string().trim().min(2).max(150),
    idVerificationRef: z.string().trim().min(3).max(250),
    releaseFileType: z.enum(["application/pdf", "image/jpeg", "image/png"]),
    releaseFileSize: z.number().int().positive().max(10 * 1024 * 1024)
  }).strict()).min(0).max(20)
}).strict();

app.post("/videos", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  if (!membershipIsActive(user)) return reply.code(403).send({ error: "membership_required" });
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
  const thumbnailKey = "thumbnails/" + randomUUID();
  const thumbnailUploadUrl = await getSignedUrl(
    s3,
    new PutObjectCommand({
      Bucket: bucket,
      Key: thumbnailKey,
      ContentType: "image/jpeg",
      ContentLength: parsed.data.thumbnailSize,
      Metadata: { owner_id: user.id }
    }),
    { expiresIn: 900 }
  );
  const thumbnailUploadHeaders = {
    "Content-Type": "image/jpeg",
    "x-amz-meta-owner_id": user.id
  };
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
      "SELECT role,membership_expires_at,trial_expires_at,banned FROM users WHERE id=$1 FOR UPDATE",
      [user.id]
    );
    const state = current.rows[0] as
      | { role: string; membership_expires_at: string | null; trial_expires_at: string | null; banned: boolean }
      | undefined;
    if (!state || state.banned || !membershipIsActive(state)) {
      await client.query("ROLLBACK");
      return reply.code(403).send({ error: "membership_required" });
    }

    const priceUgx = state.role === "admin" ? adminVideoPriceUgx : parsed.data.priceUgx;
    const result = await client.query(
      "INSERT INTO videos(creator_id,title,price_ugx,storage_key,thumbnail_key,status,optimization_status) VALUES($1,$2,$3,$4,$5,'quarantined','waiting_for_upload') RETURNING id",
      [user.id, parsed.data.title, priceUgx, key, thumbnailKey]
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
    thumbnailUploadUrl,
    thumbnailUploadHeaders,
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
    "SELECT storage_key,thumbnail_key FROM videos WHERE id=$1 AND creator_id=$2 AND status='quarantined'",
    [id.data, user.id]
  );
  const row = result.rows[0] as { storage_key: string; thumbnail_key: string | null } | undefined;
  if (!row) return reply.code(404).send({ error: "not_found" });
  if (!row.thumbnail_key) return reply.code(409).send({ error: "thumbnail_missing" });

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

  try {
    const thumbnail = await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: row.thumbnail_key }));
    if (
      !thumbnail.ContentLength ||
      thumbnail.ContentLength > maxThumbnailBytes ||
      thumbnail.ContentType !== "image/jpeg"
    ) {
      return reply.code(400).send({ error: "invalid_video_thumbnail" });
    }
    if (thumbnail.Metadata?.owner_id !== user.id) {
      return reply.code(403).send({ error: "upload_owner_mismatch" });
    }
  } catch {
    return reply.code(409).send({ error: "thumbnail_upload_missing" });
  }

  const releases = await db.query(
    "SELECT consent_doc_key FROM model_releases WHERE video_id=$1",
    [id.data]
  );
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
    "UPDATE videos SET status='pending_review',optimization_status='pending',optimization_started_at=NULL WHERE id=$1 AND creator_id=$2 AND status='quarantined'",
    [id.data, user.id]
  );
  await audit(user.id, "video_submitted_for_review", id.data);
  return reply.code(202).send({ ok: true, status: "pending_review" });
});

app.post("/videos/:id/purchase", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  const parsed = z.object({ phoneNumber: z.string().trim().min(9).max(20).optional() }).strict().safeParse(req.body ?? {});
  if (!id.success) return reply.code(404).send({ error: "not_found" });
  if (!parsed.success) return reply.code(400).send({ error: "invalid_input" });
  if (!membershipIsActive(user)) return reply.code(403).send({ error: "membership_required" });

  const video = await db.query(
    "SELECT creator_id,price_ugx FROM videos WHERE id=$1 AND status='approved'",
    [id.data]
  );
  const row = video.rows[0] as { creator_id: string; price_ugx: number } | undefined;
  if (!row) return reply.code(404).send({ error: "not_found" });
  if (row.creator_id === user.id) return reply.code(409).send({ error: "cannot_buy_own_video" });

  const existing = await db.query(
    "SELECT 1 FROM entitlements WHERE user_id=$1 AND video_id=$2",
    [user.id, id.data]
  );
  if (existing.rows[0]) return reply.send({ ok: true, alreadyOwned: true });
  if (trialIsActive(user)) return reply.send({ ok: true, alreadyOwned: false, trialAccess: true });
  const amount = Number(row.price_ugx);
  if (amount === 0) {
    await db.query(
      "INSERT INTO entitlements(user_id,video_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
      [user.id, id.data]
    );
    return reply.send({ ok: true, alreadyOwned: false });
  }
  if (!paymentsEnabled) return reply.code(503).send({ error: "payments_not_configured" });
  if (!parsed.data.phoneNumber) return reply.code(400).send({ error: "invalid_input" });
  try {
    return reply.code(202).send(await createPendingPayment(user.id, "video_purchase", amount, parsed.data.phoneNumber, id.data));
  } catch (error) {
    if ((error as Error).message === "invalid_phone") return reply.code(400).send({ error: "invalid_phone" });
    return reply.code(502).send({ error: "payment_provider_unavailable" });
  }
});

app.get("/videos/:id/stream", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });
  if (!membershipIsActive(user)) return reply.code(403).send({ error: "membership_required" });
  if (!storageReady || !s3) return reply.code(503).send({ error: "storage_not_configured" });

  const result = await db.query(
    "SELECT v.storage_key,v.optimized_480_key,v.optimized_720_key FROM videos v WHERE v.id=$1 AND v.status='approved' AND (v.creator_id=$2 OR $3::boolean OR EXISTS(SELECT 1 FROM entitlements e WHERE e.video_id=v.id AND e.user_id=$2))",
    [id.data, user.id, trialIsActive(user)]
  );
  const video = result.rows[0] as
    | { storage_key: string; optimized_480_key: string | null; optimized_720_key: string | null }
    | undefined;
  if (!video) return reply.code(403).send({ error: "purchase_required" });

  const expiresInSeconds = 3600;
  const sign = (key: string) => getSignedUrl(
    s3,
    new GetObjectCommand({ Bucket: bucket, Key: key }),
    { expiresIn: expiresInSeconds }
  );
  const [url, fastUrl, balancedUrl] = await Promise.all([
    sign(video.storage_key),
    video.optimized_480_key ? sign(video.optimized_480_key) : Promise.resolve(null),
    video.optimized_720_key ? sign(video.optimized_720_key) : Promise.resolve(null)
  ]);
  reply.header("Cache-Control", "no-store");
  return reply.send({ url, fastUrl, balancedUrl, expiresInSeconds });
});

app.get("/videos/:id/optimization", { preHandler: requireUser }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });
  const result = await db.query(
    "SELECT optimization_status,creator_id FROM videos WHERE id=$1",
    [id.data]
  );
  const row = result.rows[0] as { optimization_status: string; creator_id: string } | undefined;
  if (!row) return reply.code(404).send({ error: "not_found" });
  if (row.creator_id !== user.id && user.role !== "admin" && user.role !== "moderator") {
    return reply.code(403).send({ error: "forbidden" });
  }
  return reply.send({ status: row.optimization_status });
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

app.get("/mod/published-videos", { preHandler: [requireUser, requireRole("admin")] }, async () => {
  return (await db.query(
    "SELECT id,title,status,created_at,optimization_status,(status='removed') AS cleanup_pending FROM videos WHERE status='approved' OR (status='removed' AND storage_key<>('removed/'||id::text)) ORDER BY created_at DESC"
  )).rows;
});

app.delete("/mod/videos/:id", { preHandler: [requireUser, requireRole("admin")] }, async (req, reply) => {
  const user = req.user as SessionUser;
  const id = z.string().uuid().safeParse((req.params as { id?: string }).id);
  if (!id.success) return reply.code(404).send({ error: "not_found" });

  const client = await db.connect();
  let video: { id: string; title: string; status: string; storage_key: string; thumbnail_key: string | null; optimized_480_key: string | null; optimized_720_key: string | null } | undefined;
  let releaseKeys: string[] = [];
  try {
    await client.query("BEGIN");
    const result = await client.query(
      "SELECT id,title,status,storage_key,thumbnail_key,optimized_480_key,optimized_720_key FROM videos WHERE id=$1 AND (status='approved' OR (status='removed' AND storage_key<>('removed/'||id::text))) FOR UPDATE",
      [id.data]
    );
    video = result.rows[0] as typeof video;
    if (!video) {
      await client.query("ROLLBACK");
      return reply.code(404).send({ error: "not_found" });
    }
    const releases = await client.query(
      "SELECT consent_doc_key FROM model_releases WHERE video_id=$1",
      [id.data]
    );
    releaseKeys = (releases.rows as Array<{ consent_doc_key: string }>).map(row => row.consent_doc_key);
    if (video.status === "approved") {
      await client.query("UPDATE videos SET status='removed' WHERE id=$1", [id.data]);
      await client.query(
        "INSERT INTO audit_log(actor_id,action,target,detail) VALUES($1,'video_removed',$2,$3)",
        [user.id, id.data, { title: video.title, media_cleanup: "pending" }]
      );
    } else {
      await client.query(
        "INSERT INTO audit_log(actor_id,action,target,detail) VALUES($1,'video_removal_cleanup_retried',$2,$3)",
        [user.id, id.data, { title: video.title }]
      );
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }

  if (!video) return reply.code(404).send({ error: "not_found" });
  if (!storageReady || !s3) return reply.code(202).send({ ok: true, removed: true, cleanupPending: true });

  const keys = [
    video.storage_key,
    video.thumbnail_key,
    video.optimized_480_key,
    video.optimized_720_key,
    ...releaseKeys
  ].filter((key): key is string => Boolean(key));
  try {
    if (keys.length) {
      const deleted = await s3.send(new DeleteObjectsCommand({
        Bucket: bucket,
        Delete: { Objects: keys.map(Key => ({ Key })), Quiet: true }
      }));
      if (deleted.Errors?.length) throw new Error("object_delete_failed");
    }
  } catch (error) {
    req.log.error({ err: error, videoId: id.data }, "Removed video media cleanup is pending");
    return reply.code(202).send({ ok: true, removed: true, cleanupPending: true });
  }

  const cleanup = await db.connect();
  try {
    await cleanup.query("BEGIN");
    await cleanup.query("DELETE FROM model_releases WHERE video_id=$1", [id.data]);
    await cleanup.query("UPDATE reports SET status='actioned' WHERE video_id=$1 AND status='open'", [id.data]);
    await cleanup.query(
      "UPDATE videos SET storage_key='removed/'||id::text,thumbnail_key=NULL,optimized_480_key=NULL,optimized_720_key=NULL,optimization_status='not_requested',optimization_started_at=NULL WHERE id=$1 AND status='removed'",
      [id.data]
    );
    await cleanup.query("COMMIT");
  } catch (error) {
    await cleanup.query("ROLLBACK");
    req.log.error({ err: error, videoId: id.data }, "Removed video database cleanup is pending");
    return reply.code(202).send({ ok: true, removed: true, cleanupPending: true });
  } finally {
    cleanup.release();
  }
  return reply.send({ ok: true, removed: true, cleanupPending: false });
});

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
  if (parsed.data.approve && row.model_count > 0 && !row.all_models_verified) {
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

const ffmpegRequire = createRequire(import.meta.url);
const ffmpegBinary = ffmpegRequire("ffmpeg-static") as string | null;

async function removeStoredObjects(keys: string[]) {
  if (!keys.length) return;
  if (!storageReady || !s3) throw new Error("storage_not_configured");
  const result = await s3.send(new DeleteObjectsCommand({
    Bucket: bucket,
    Delete: { Objects: keys.map(Key => ({ Key })), Quiet: true }
  }));
  if (result.Errors?.length) throw new Error("object_delete_failed");
}

async function runFfmpeg(args: string[]) {
  if (!ffmpegBinary) throw new Error("ffmpeg_unavailable");
  await new Promise<void>((resolve, reject) => {
    const process = spawn(ffmpegBinary, args, { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    process.stderr?.on("data", data => {
      stderr = (stderr + String(data)).slice(-3000);
    });
    process.once("error", reject);
    process.once("close", code => {
      if (code === 0) resolve();
      else reject(new Error("ffmpeg_failed: " + (stderr || String(code))));
    });
  });
}

async function optimizeVideo(job: { id: string; storage_key: string; optimization_attempts: number }) {
  if (!s3 || !ffmpegBinary) throw new Error("video_optimizer_unavailable");
  const directory = await mkdtemp(join(tmpdir(), "mabina-video-"));
  const inputPath = join(directory, "source-video");
  const uploadedKeys: string[] = [];
  let storedInDatabase = false;
  try {
    const source = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: job.storage_key }));
    if (!source.Body) throw new Error("source_video_unavailable");
    const originalBytes = Number(source.ContentLength ?? 0);
    await pipeline(source.Body as NodeJS.ReadableStream, createWriteStream(inputPath));

    const variants = [
      { name: "fast", keyField: "optimized_480_key", width: 854, height: 480, crf: "29", maxRate: "1200k", buffer: "2400k" },
      { name: "balanced", keyField: "optimized_720_key", width: 1280, height: 720, crf: "25", maxRate: "2800k", buffer: "5600k" }
    ];
    const keys: { fast: string | null; balanced: string | null } = { fast: null, balanced: null };
    for (const variant of variants) {
      const outputPath = join(directory, variant.name + ".mp4");
      const filter = "scale=w='min(" + variant.width + ",iw)':h='min(" + variant.height + ",ih)':force_original_aspect_ratio=decrease:force_divisible_by=2";
      const args = [
        "-hide_banner", "-loglevel", "error", "-nostdin", "-y", "-i", inputPath,
        "-map", "0:v:0", "-map", "0:a:0?",
        "-vf", filter, "-c:v", "libx264", "-preset", "ultrafast", "-crf", variant.crf,
        "-maxrate", variant.maxRate, "-bufsize", variant.buffer, "-pix_fmt", "yuv420p",
        "-c:a", "aac", "-b:a", "96k", "-ac", "2", "-threads", "1",
        "-movflags", "+faststart", "-f", "mp4", outputPath
      ];
      try {
        await runFfmpeg(args);
        const outputInfo = await stat(outputPath);
        if (!outputInfo.size || (originalBytes > 0 && outputInfo.size >= originalBytes)) continue;
        const key = "optimized/" + variant.name + "/" + job.id + ".mp4";
        await s3.send(new PutObjectCommand({
          Bucket: bucket,
          Key: key,
          Body: createReadStream(outputPath),
          ContentLength: outputInfo.size,
          ContentType: "video/mp4",
          Metadata: { video_id: job.id, optimized_profile: variant.name }
        }));
        keys[variant.name as "fast" | "balanced"] = key;
        uploadedKeys.push(key);
      } catch (error) {
        app.log.warn({ videoId: job.id, profile: variant.name, err: error }, "Video playback variant could not be generated");
      }
    }
    if (!keys.fast && !keys.balanced) throw new Error("video_variants_unavailable");
    const saved = await db.query(
      "UPDATE videos SET optimized_480_key=$2,optimized_720_key=$3,optimization_status='ready',optimization_started_at=NULL WHERE id=$1 AND status<>'removed' RETURNING id",
      [job.id, keys.fast, keys.balanced]
    );
    if (!saved.rows[0]) throw new Error("video_removed_during_optimization");
    storedInDatabase = true;
  } finally {
    if (!storedInDatabase && uploadedKeys.length) {
      try { await removeStoredObjects(uploadedKeys); }
      catch (error) { app.log.error({ videoId: job.id, err: error }, "Could not remove unused video variants"); }
    }
    try { await rm(directory, { recursive: true, force: true }); }
    catch (error) { app.log.warn({ videoId: job.id, err: error }, "Temporary video files could not be fully removed"); }
  }
}

let videoOptimizationWorkerRunning = false;
async function runVideoOptimizationWorker() {
  if (videoOptimizationWorkerRunning) return;
  videoOptimizationWorkerRunning = true;
  try {
    const next = await db.query(
      "WITH candidate AS (SELECT id FROM videos WHERE status<>'removed' AND optimization_attempts<3 AND (optimization_status='pending' OR (optimization_status='processing' AND optimization_started_at < now()-INTERVAL '30 minutes')) ORDER BY created_at LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE videos v SET optimization_status='processing',optimization_started_at=now(),optimization_attempts=optimization_attempts+1 FROM candidate WHERE v.id=candidate.id RETURNING v.id,v.storage_key,v.optimization_attempts"
    );
    const job = next.rows[0] as { id: string; storage_key: string; optimization_attempts: number } | undefined;
    if (job) {
      try {
        await optimizeVideo(job);
      } catch (error) {
        app.log.warn({ videoId: job.id, attempt: job.optimization_attempts, err: error }, "Video optimization failed");
        await db.query(
          "UPDATE videos SET optimization_status=$2,optimization_started_at=NULL WHERE id=$1 AND status<>'removed'",
          [job.id, job.optimization_attempts >= 3 ? "failed" : "pending"]
        );
      }
    }
  } catch (error) {
    app.log.error({ err: error }, "Video optimization worker could not check its queue");
  } finally {
    videoOptimizationWorkerRunning = false;
    const timer = setTimeout(() => { void runVideoOptimizationWorker(); }, 15_000);
    timer.unref();
  }
}

await app.listen({
  port: Number(env.PORT ?? 3000),
  host: "0.0.0.0"
});
void runVideoOptimizationWorker();
