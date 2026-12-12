CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer' CHECK (role IN ('viewer','creator','moderator','admin')),
  age_status TEXT NOT NULL DEFAULT 'unverified' CHECK (age_status IN ('unverified','pending','verified','rejected')),
  creator_status TEXT NOT NULL DEFAULT 'none' CHECK (creator_status IN ('none','pending','verified','rejected')),
  banned BOOLEAN NOT NULL DEFAULT FALSE,
  age_verification_ref TEXT,
  membership_expires_at TIMESTAMPTZ,
  trial_expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE users ADD COLUMN IF NOT EXISTS age_verification_ref TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS membership_expires_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS trial_expires_at TIMESTAMPTZ;
UPDATE users
SET trial_expires_at = created_at + INTERVAL '20 days'
WHERE trial_expires_at IS NULL;

CREATE TABLE IF NOT EXISTS ledger (
  id BIGSERIAL PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id),
  amount_ugx BIGINT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('topup','video_purchase','game_session','creator_payout','refund','chargeback','membership_fee')),
  ref TEXT,
  idempotency_key TEXT UNIQUE NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS videos (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  creator_id UUID NOT NULL REFERENCES users(id),
  title TEXT NOT NULL,
  price_ugx INT NOT NULL CHECK (price_ugx >= 0),
  storage_key TEXT NOT NULL,
  thumbnail_key TEXT,
  optimized_480_key TEXT,
  optimized_720_key TEXT,
  optimization_status TEXT NOT NULL DEFAULT 'not_requested' CHECK (optimization_status IN ('not_requested','waiting_for_upload','pending','processing','ready','failed')),
  optimization_started_at TIMESTAMPTZ,
  optimization_attempts INT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined','pending_review','approved','rejected','removed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE videos ADD COLUMN IF NOT EXISTS thumbnail_key TEXT;
ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimized_480_key TEXT;
ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimized_720_key TEXT;
ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimization_status TEXT NOT NULL DEFAULT 'not_requested' CHECK (optimization_status IN ('not_requested','waiting_for_upload','pending','processing','ready','failed'));
ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimization_started_at TIMESTAMPTZ;
ALTER TABLE videos ADD COLUMN IF NOT EXISTS optimization_attempts INT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS videos_optimization_queue_idx ON videos(optimization_status, optimization_started_at, created_at);
UPDATE videos SET optimization_status='pending' WHERE status IN ('approved','pending_review') AND optimization_status='not_requested';

CREATE TABLE IF NOT EXISTS model_releases (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  video_id UUID NOT NULL REFERENCES videos(id),
  model_name TEXT NOT NULL,
  id_verification_ref TEXT NOT NULL,
  consent_doc_key TEXT NOT NULL,
  verified_adult BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS entitlements (
  user_id UUID NOT NULL REFERENCES users(id),
  video_id UUID NOT NULL REFERENCES videos(id),
  PRIMARY KEY (user_id, video_id)
);

CREATE TABLE IF NOT EXISTS games (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  session_price_ugx INT NOT NULL CHECK (session_price_ugx >= 0),
  active BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_id UUID REFERENCES users(id),
  video_id UUID NOT NULL REFERENCES videos(id),
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','actioned','dismissed')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY,
  actor_id UUID,
  action TEXT NOT NULL,
  target TEXT,
  detail JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS payments (
  id UUID PRIMARY KEY,
  user_id UUID NOT NULL REFERENCES users(id),
  amount_ugx BIGINT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING',
  payment_kind TEXT NOT NULL DEFAULT 'topup' CHECK (payment_kind IN ('topup','membership','video_purchase')),
  video_id UUID REFERENCES videos(id),
  provider_reference TEXT UNIQUE,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE payments ADD COLUMN IF NOT EXISTS payment_kind TEXT NOT NULL DEFAULT 'topup';
ALTER TABLE payments ADD COLUMN IF NOT EXISTS video_id UUID REFERENCES videos(id);
ALTER TABLE payments ADD COLUMN IF NOT EXISTS provider_reference TEXT;
ALTER TABLE payments ADD COLUMN IF NOT EXISTS completed_at TIMESTAMPTZ;
ALTER TABLE payments DROP CONSTRAINT IF EXISTS payments_payment_kind_check;
ALTER TABLE payments ADD CONSTRAINT payments_payment_kind_check
  CHECK (payment_kind IN ('topup','membership','video_purchase'));
CREATE UNIQUE INDEX IF NOT EXISTS payments_provider_reference_idx ON payments(provider_reference);
CREATE UNIQUE INDEX IF NOT EXISTS payments_pending_membership_idx
  ON payments(user_id) WHERE status='PENDING' AND payment_kind='membership';
CREATE UNIQUE INDEX IF NOT EXISTS payments_pending_video_purchase_idx
  ON payments(user_id,video_id) WHERE status='PENDING' AND payment_kind='video_purchase';

ALTER TABLE ledger DROP CONSTRAINT IF EXISTS ledger_kind_check;
ALTER TABLE ledger ADD CONSTRAINT ledger_kind_check
  CHECK (kind IN ('topup','video_purchase','game_session','creator_payout','refund','chargeback','membership_fee'));

CREATE INDEX IF NOT EXISTS ledger_user_id_idx ON ledger (user_id);
CREATE INDEX IF NOT EXISTS videos_status_idx ON videos (status);
CREATE INDEX IF NOT EXISTS users_age_status_idx ON users (age_status);
CREATE INDEX IF NOT EXISTS users_creator_status_idx ON users (creator_status);
CREATE INDEX IF NOT EXISTS model_releases_video_id_idx ON model_releases (video_id);
CREATE INDEX IF NOT EXISTS reports_status_idx ON reports (status);
