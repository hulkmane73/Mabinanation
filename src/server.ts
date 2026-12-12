import Fastify, { FastifyReply, FastifyRequest } from "fastify";
import jwt from "@fastify/jwt";
import helmet from "@fastify/helmet";
import cors from "@fastify/cors";
import rateLimit from "@fastify/rate-limit";
import argon2 from "argon2";
import pg from "pg";
import crypto from "node:crypto";
import { z } from "zod";
import { S3Client, PutObjectCommand, GetObjectCommand } from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";

const env = process.env;
const db = new pg.Pool({ connectionString: env.DATABASE_URL });
const s3 = new S3Client({ region: env.S3_REGION, endpoint: env.S3_ENDPOINT });
const app = Fastify({ logger: true });
await app.register(helmet);
await app.register(cors, { origin: env.FRONTEND_ORIGIN ?? true, methods: ["GET","POST","PUT","OPTIONS"] });
await app.register(rateLimit, { max: 100, timeWindow: "1 minute" });
await app.register(jwt, { secret: env.JWT_SECRET! });

type U = { id: string; role: string };
const audit = (actor: string | null, action: string, target?: string, detail?: object) =>
  db.query("INSERT INTO audit_log(actor_id,action,target,detail) VALUES($1,$2,$3,$4)", [actor, action, target, detail ?? {}]);

// ---------- guards ----------
async function auth(req: FastifyRequest, rep: FastifyReply) {
  try { await req.jwtVerify(); } catch { return rep.code(401).send({ error: "unauthorized" }); }
  const { rows } = await db.query("SELECT banned FROM users WHERE id=$1", [(req.user as U).id]);
  if (!rows[0] || rows[0].banned) return rep.code(403).send({ error: "account_disabled" });
}
const role = (...r: string[]) => async (req: FastifyRequest, rep: FastifyReply) => {
  if (!r.includes((req.user as U).role)) return rep.code(403).send({ error: "forbidden" });
};
function verifySig(secret: string, raw: string, sig: string) {
  const h = crypto.createHmac("sha256", secret).update(raw).digest("hex");
  return sig.length === h.length && crypto.timingSafeEqual(Buffer.from(h), Buffer.from(sig));
}
const balance = async (c: pg.PoolClient | pg.Pool, uid: string) =>
  Number((await c.query("SELECT COALESCE(SUM(amount_ugx),0) b FROM ledger WHERE user_id=$1", [uid])).rows[0].b);

// ---------- accounts ----------
const cred = z.object({ email: z.string().email(), password: z.string().min(10) });
app.post("/auth/register", async (req, rep) => {
  const b = cred.parse(req.body);
  const { rows } = await db.query("INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,role",
    [b.email.toLowerCase(), await argon2.hash(b.password)]).catch(() => ({ rows: [] }));
  if (!rows[0]) return rep.code(409).send({ error: "email_in_use" });
  return { token: app.jwt.sign({ id: rows[0].id, role: rows[0].role }, { expiresIn: "1h" }) };
});
app.post("/auth/login", async (req, rep) => {
  const b = cred.parse(req.body);
  const { rows } = await db.query("SELECT id,role,password_hash FROM users WHERE email=$1", [b.email.toLowerCase()]);
  if (!rows[0] || !(await argon2.verify(rows[0].password_hash, b.password))) return rep.code(401).send({ error: "invalid_credentials" });
  return { token: app.jwt.sign({ id: rows[0].id, role: rows[0].role }, { expiresIn: "1h" }) };
});

// ---------- creator verification (results come from your ID-verification provider) ----------
app.post("/webhooks/verification", async (req, rep) => {
  const raw = JSON.stringify(req.body);
  if (!verifySig(env.AGE_PROVIDER_WEBHOOK_SECRET!, raw, String(req.headers["x-signature"] ?? ""))) return rep.code(401).send();
  const b = z.object({ userId: z.string().uuid(), type: z.enum(["age", "creator"]), passed: z.boolean(), minAge: z.number() }).parse(req.body);
  const ok = b.passed && b.minAge >= 18;
  const col = b.type === "age" ? "age_status" : "creator_status";
  await db.query(`UPDATE users SET ${col}=$2 WHERE id=$1`, [b.userId, ok ? "verified" : "rejected"]);
  if (ok && b.type === "creator") await db.query("UPDATE users SET role='creator' WHERE id=$1 AND role='viewer'", [b.userId]);
  await audit(null, `verification_${b.type}`, b.userId, { ok });
  return { ok: true };
});

// ---------- wallet ----------
app.get("/wallet", { preHandler: [auth] }, async (req) => ({ balance_ugx: await balance(db, (req.user as U).id) }));

// ---------- MTN MoMo (Collection API). Money lands in YOUR MoMo business account, never a personal number. ----------
const MOMO = { base: env.MOMO_BASE_URL!, key: env.MOMO_SUBSCRIPTION_KEY!, target: env.MOMO_ENV ?? "sandbox", cur: env.MOMO_CURRENCY ?? "EUR" };
async function momoToken() {
  const r = await fetch(`${MOMO.base}/collection/token/`, { method: "POST", headers: {
    Authorization: "Basic " + Buffer.from(`${env.MOMO_API_USER}:${env.MOMO_API_KEY}`).toString("base64"), "Ocp-Apim-Subscription-Key": MOMO.key } });
  return ((await r.json()) as any).access_token as string;
}
app.post("/wallet/topup", { preHandler: [auth] }, async (req, rep) => {
  const b = z.object({ amountUgx: z.number().int().min(1000), phone: z.string().regex(/^2567\d{8}$/) }).parse(req.body);
  const ref = crypto.randomUUID();
  await db.query("INSERT INTO payments(id,user_id,amount_ugx) VALUES($1,$2,$3)", [ref, (req.user as U).id, b.amountUgx]);
  const r = await fetch(`${MOMO.base}/collection/v1_0/requesttopay`, { method: "POST", headers: {
    Authorization: `Bearer ${await momoToken()}`, "X-Reference-Id": ref, "X-Target-Environment": MOMO.target,
    "X-Callback-Url": env.MOMO_CALLBACK_URL!, "Ocp-Apim-Subscription-Key": MOMO.key, "Content-Type": "application/json" },
    body: JSON.stringify({ amount: String(b.amountUgx), currency: MOMO.cur, externalId: ref, payer: { partyIdType: "MSISDN", partyId: b.phone }, payerMessage: "Mabina Nation wallet", payeeNote: "Wallet top-up" }) });
  if (r.status !== 202) return rep.code(502).send({ error: "payment_request_failed" });
  return { paymentId: ref, message: "Approve the payment prompt on your phone." };
});
// We never trust the callback body: we only use it to find the payment, then ask MoMo directly for the real status.
async function settle(ref: string) {
  const p = (await db.query("SELECT user_id,amount_ugx FROM payments WHERE id=$1", [ref])).rows[0];
  if (!p) return "UNKNOWN";
  const r = await fetch(`${MOMO.base}/collection/v1_0/requesttopay/${ref}`, { headers: {
    Authorization: `Bearer ${await momoToken()}`, "X-Target-Environment": MOMO.target, "Ocp-Apim-Subscription-Key": MOMO.key } });
  const st = String(((await r.json()) as any).status);
  await db.query("UPDATE payments SET status=$2 WHERE id=$1", [ref, st]);
  if (st === "SUCCESSFUL")
    await db.query("INSERT INTO ledger(user_id,amount_ugx,kind,ref,idempotency_key) VALUES($1,$2,'topup',$3,$4) ON CONFLICT DO NOTHING", [p.user_id, p.amount_ugx, ref, `topup:${ref}`]);
  return st;
}
app.put("/webhooks/momo", async (req) => { const id = (req.body as any)?.externalId; if (id) await settle(String(id)); return { ok: true }; });
app.get("/wallet/topup/:id", { preHandler: [auth] }, async (req, rep) => {
  const id = (req.params as any).id;
  const own = (await db.query("SELECT 1 FROM payments WHERE id=$1 AND user_id=$2", [id, (req.user as U).id])).rows[0];
  return own ? { status: await settle(id) } : rep.code(404).send({ error: "not_found" });
});

// Atomic spend: locks the user row so two requests can't overdraw the wallet.
async function spend(uid: string, ugx: number, kind: string, ref: string, key: string) {
  const c = await db.connect();
  try {
    await c.query("BEGIN");
    await c.query("SELECT id FROM users WHERE id=$1 FOR UPDATE", [uid]);
    if ((await balance(c, uid)) < ugx) { await c.query("ROLLBACK"); return false; }
    await c.query("INSERT INTO ledger(user_id,amount_ugx,kind,ref,idempotency_key) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING", [uid, -ugx, kind, ref, key]);
    await c.query("COMMIT"); return true;
  } catch (e) { await c.query("ROLLBACK"); throw e; } finally { c.release(); }
}

// ---------- creators: upload ----------
app.post("/videos", { preHandler: [auth, role("creator")] }, async (req, rep) => {
  const b = z.object({
    title: z.string().min(1).max(200), priceUgx: z.number().int().min(0),
    acceptsContentRules: z.literal(true),
    models: z.array(z.object({ name: z.string(), idVerificationRef: z.string(), consentDocKey: z.string() })).min(1),
  }).parse(req.body);
  const key = `videos/${crypto.randomUUID()}`;
  const { rows } = await db.query("INSERT INTO videos(creator_id,title,price_ugx,storage_key) VALUES($1,$2,$3,$4) RETURNING id",
    [(req.user as U).id, b.title, b.priceUgx, key]);
  for (const p of b.models)
    await db.query("INSERT INTO model_releases(video_id,model_name,id_verification_ref,consent_doc_key) VALUES($1,$2,$3,$4)",
      [rows[0].id, p.name, p.idVerificationRef, p.consentDocKey]);
  const uploadUrl = await getSignedUrl(s3, new PutObjectCommand({ Bucket: env.S3_BUCKET, Key: key }), { expiresIn: 900 });
  return rep.code(201).send({ id: rows[0].id, uploadUrl });
});
// Called by your storage event / worker AFTER the abuse scan passes. Never publishes directly.
app.post("/internal/videos/:id/scan-result", async (req, rep) => {
  if (!verifySig(env.PAYMENT_WEBHOOK_SECRET!, JSON.stringify(req.body), String(req.headers["x-signature"] ?? ""))) return rep.code(401).send();
  const { clean } = z.object({ clean: z.boolean() }).parse(req.body);
  await db.query("UPDATE videos SET status=$2 WHERE id=$1 AND status='quarantined'", [(req.params as any).id, clean ? "pending_review" : "removed"]);
  return { ok: true };
});

// ---------- viewers ----------
app.get("/videos", { preHandler: [auth] }, async () =>
  (await db.query("SELECT id,title,price_ugx FROM videos WHERE status='approved' ORDER BY created_at DESC LIMIT 50")).rows);
app.post("/videos/:id/purchase", { preHandler: [auth] }, async (req, rep) => {
  const uid = (req.user as U).id, id = (req.params as any).id;
  const v = (await db.query("SELECT price_ugx FROM videos WHERE id=$1 AND status='approved'", [id])).rows[0];
  if (!v) return rep.code(404).send({ error: "not_found" });
  if (!(await spend(uid, v.price_ugx, "video_purchase", id, `vp:${uid}:${id}`))) return rep.code(402).send({ error: "insufficient_funds" });
  await db.query("INSERT INTO entitlements VALUES($1,$2) ON CONFLICT DO NOTHING", [uid, id]);
  return { ok: true };
});
app.get("/videos/:id/stream", { preHandler: [auth] }, async (req, rep) => {
  const uid = (req.user as U).id, id = (req.params as any).id;
  const r = (await db.query(`SELECT v.storage_key FROM videos v JOIN entitlements e ON e.video_id=v.id
    WHERE v.id=$1 AND e.user_id=$2 AND v.status='approved'`, [id, uid])).rows[0];
  if (!r) return rep.code(403).send({ error: "purchase_required" });
  return { url: await getSignedUrl(s3, new GetObjectCommand({ Bucket: env.S3_BUCKET, Key: r.storage_key }), { expiresIn: 300 }) };
});

// ---------- games (pay-to-access only; no wagering or chance-based payouts) ----------
app.post("/games/:id/session", { preHandler: [auth] }, async (req, rep) => {
  const uid = (req.user as U).id, gid = (req.params as any).id;
  const g = (await db.query("SELECT session_price_ugx FROM games WHERE id=$1 AND active", [gid])).rows[0];
  if (!g) return rep.code(404).send({ error: "not_found" });
  const sid = crypto.randomUUID();
  if (!(await spend(uid, g.session_price_ugx, "game_session", gid, `gs:${sid}`))) return rep.code(402).send({ error: "insufficient_funds" });
  return { sessionId: sid, gameToken: app.jwt.sign({ sid, gid, uid }, { expiresIn: "2h" }) };
});

// ---------- reporting + moderation ----------
app.post("/reports", { preHandler: [auth] }, async (req) => {
  const b = z.object({ videoId: z.string().uuid(), reason: z.string().min(3).max(1000) }).parse(req.body);
  await db.query("INSERT INTO reports(reporter_id,video_id,reason) VALUES($1,$2,$3)", [(req.user as U).id, b.videoId, b.reason]);
  // Reported content is pulled from public view immediately, pending review.
  await db.query("UPDATE videos SET status='pending_review' WHERE id=$1 AND status='approved'", [b.videoId]);
  return { ok: true };
});
const mod = [auth, role("moderator", "admin")];
app.get("/mod/queue", { preHandler: mod }, async () =>
  (await db.query(`SELECT v.id,v.title,v.creator_id,v.status,
    (SELECT bool_and(verified_adult) FROM model_releases WHERE video_id=v.id) AS all_models_verified
    FROM videos v WHERE status='pending_review' ORDER BY created_at`)).rows);
app.post("/mod/videos/:id/decision", { preHandler: mod }, async (req, rep) => {
  const id = (req.params as any).id, uid = (req.user as U).id;
  const b = z.object({ approve: z.boolean(), note: z.string().optional() }).parse(req.body);
  if (b.approve) {
    const ok = (await db.query("SELECT COUNT(*)>0 AND bool_and(verified_adult) AS ok FROM model_releases WHERE video_id=$1", [id])).rows[0].ok;
    if (!ok) return rep.code(409).send({ error: "model_verification_incomplete" });
  }
  await db.query("UPDATE videos SET status=$2 WHERE id=$1", [id, b.approve ? "approved" : "rejected"]);
  await audit(uid, b.approve ? "video_approved" : "video_rejected", id, { note: b.note });
  return { ok: true };
});
app.post("/mod/models/:id/verify", { preHandler: mod }, async (req) => {
  await db.query("UPDATE model_releases SET verified_adult=TRUE WHERE id=$1", [(req.params as any).id]);
  await audit((req.user as U).id, "model_verified", (req.params as any).id);
  return { ok: true };
});
app.post("/mod/users/:id/ban", { preHandler: [auth, role("admin")] }, async (req) => {
  await db.query("UPDATE users SET banned=TRUE WHERE id=$1", [(req.params as any).id]);
  await audit((req.user as U).id, "user_banned", (req.params as any).id);
  return { ok: true };
});

await app.listen({ port: Number(env.PORT ?? 3000), host: "0.0.0.0" });
