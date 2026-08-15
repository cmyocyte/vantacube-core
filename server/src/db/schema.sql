-- FHE DEX Database Schema
-- PostgreSQL 14+

-- =============================================================================
-- Extensions
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- =============================================================================
-- Enums
-- =============================================================================

CREATE TYPE order_status AS ENUM (
  'pending',
  'queued',
  'matching',
  'matched',
  'decrypting',
  'settling',
  'settled',
  'failed',
  'expired',
  'cancelled'
);

-- =============================================================================
-- Tables
-- =============================================================================

-- Encrypted Orders
CREATE TABLE IF NOT EXISTS orders (
  id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),

  -- Encrypted data (stored as binary)
  ciphertext_list BYTEA NOT NULL,
  ciphertext_size INTEGER NOT NULL,

  -- Public routing fields (indexed)
  input_mint VARCHAR(64) NOT NULL,
  output_mint VARCHAR(64) NOT NULL,
  owner VARCHAR(64) NOT NULL,

  -- Verification
  commitment BYTEA NOT NULL,
  commitment_proof TEXT,

  -- Replay protection
  nonce BIGINT NOT NULL,

  -- Status and timing
  status order_status NOT NULL DEFAULT 'pending',
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),

  -- Per-user encryption (Gap Step 3)
  user_public_key BYTEA,            -- User's BFV public key (~205KB)
  encrypted_fill BYTEA,             -- Per-user encrypted fill amount (~410KB)

  -- Results (filled after matching/settlement)
  matched_at TIMESTAMP WITH TIME ZONE,
  match_id VARCHAR(100),
  settled_at TIMESTAMP WITH TIME ZONE,
  tx_signature VARCHAR(128),
  decrypted_amount NUMERIC(78, 0),  -- u256 max
  decrypted_price NUMERIC(78, 0),

  -- Constraints
  CONSTRAINT unique_owner_nonce UNIQUE (owner, nonce),
  CONSTRAINT different_mints CHECK (input_mint != output_mint)
);

-- Indexes for efficient querying
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);
CREATE INDEX IF NOT EXISTS idx_orders_owner ON orders(owner);
CREATE INDEX IF NOT EXISTS idx_orders_pair ON orders(input_mint, output_mint);
CREATE INDEX IF NOT EXISTS idx_orders_expires ON orders(expires_at) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_orders_created ON orders(created_at DESC);

-- Matches (FHE matching results)
CREATE TABLE IF NOT EXISTS matches (
  id VARCHAR(100) PRIMARY KEY,
  bid_order_id UUID NOT NULL REFERENCES orders(id),
  ask_order_id UUID NOT NULL REFERENCES orders(id),
  bid_owner VARCHAR(64) NOT NULL,
  ask_owner VARCHAR(64) NOT NULL,
  input_mint VARCHAR(64) NOT NULL,
  output_mint VARCHAR(64) NOT NULL,

  -- Encrypted match data
  encrypted_amount BYTEA,
  encrypted_price BYTEA,

  -- Decrypted values (after threshold decryption)
  bid_limit_price NUMERIC(78, 0),
  ask_limit_price NUMERIC(78, 0),
  bid_min_output NUMERIC(78, 0),
  ask_min_output NUMERIC(78, 0),

  -- Status
  status VARCHAR(32) NOT NULL DEFAULT 'pending',
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  decrypted_at TIMESTAMP WITH TIME ZONE,
  settled_at TIMESTAMP WITH TIME ZONE,
  tx_signature VARCHAR(128),

  -- Constraints
  CONSTRAINT different_orders CHECK (bid_order_id != ask_order_id)
);

CREATE INDEX IF NOT EXISTS idx_matches_status ON matches(status);
CREATE INDEX IF NOT EXISTS idx_matches_bid ON matches(bid_order_id);
CREATE INDEX IF NOT EXISTS idx_matches_ask ON matches(ask_order_id);

-- Settlements (settlement transaction records)
CREATE TABLE IF NOT EXISTS settlements (
  id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  match_id VARCHAR(100) NOT NULL REFERENCES matches(id),

  -- Transaction details
  tx_signature VARCHAR(128) UNIQUE,
  bid_owner VARCHAR(64) NOT NULL,
  ask_owner VARCHAR(64) NOT NULL,

  -- Amounts (after decryption)
  amount NUMERIC(78, 0),
  price NUMERIC(78, 0),

  -- Status
  status VARCHAR(32) NOT NULL DEFAULT 'pending',
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  executed_at TIMESTAMP WITH TIME ZONE,
  error_message TEXT,
  retry_count INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_settlements_match ON settlements(match_id);
CREATE INDEX IF NOT EXISTS idx_settlements_status ON settlements(status);

-- Nonce tracking (for replay protection)
CREATE TABLE IF NOT EXISTS used_nonces (
  wallet_address VARCHAR(64) NOT NULL,
  nonce BIGINT NOT NULL,
  used_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  PRIMARY KEY (wallet_address, nonce)
);

-- Automatically cleanup old nonces (older than 1 hour)
CREATE INDEX IF NOT EXISTS idx_nonces_used_at ON used_nonces(used_at);

-- Audit log for security events
CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY,
  event_type VARCHAR(64) NOT NULL,
  entity_type VARCHAR(32),
  entity_id VARCHAR(100),
  actor VARCHAR(64),
  details JSONB,
  ip_address INET,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_type ON audit_log(event_type);
CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_log(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at DESC);

-- Statistics aggregation (updated periodically)
CREATE TABLE IF NOT EXISTS stats_daily (
  date DATE PRIMARY KEY,
  total_orders INTEGER DEFAULT 0,
  total_matches INTEGER DEFAULT 0,
  total_settlements INTEGER DEFAULT 0,
  total_volume NUMERIC(78, 0) DEFAULT 0,
  total_fees NUMERIC(78, 0) DEFAULT 0,
  unique_users INTEGER DEFAULT 0,
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- =============================================================================
-- Functions
-- =============================================================================

-- Function to cleanup expired pending orders
CREATE OR REPLACE FUNCTION cleanup_expired_orders() RETURNS INTEGER AS $$
DECLARE
  expired_count INTEGER;
BEGIN
  UPDATE orders
  SET status = 'expired'
  WHERE status = 'pending'
    AND expires_at < NOW();

  GET DIAGNOSTICS expired_count = ROW_COUNT;
  RETURN expired_count;
END;
$$ LANGUAGE plpgsql;

-- Function to cleanup old nonces
CREATE OR REPLACE FUNCTION cleanup_old_nonces() RETURNS INTEGER AS $$
DECLARE
  deleted_count INTEGER;
BEGIN
  DELETE FROM used_nonces
  WHERE used_at < NOW() - INTERVAL '1 hour';

  GET DIAGNOSTICS deleted_count = ROW_COUNT;
  RETURN deleted_count;
END;
$$ LANGUAGE plpgsql;

-- Function to check and record nonce (atomic replay protection)
CREATE OR REPLACE FUNCTION check_and_record_nonce(
  p_wallet_address VARCHAR(64),
  p_nonce BIGINT
) RETURNS BOOLEAN AS $$
BEGIN
  -- Try to insert the nonce
  INSERT INTO used_nonces (wallet_address, nonce)
  VALUES (p_wallet_address, p_nonce)
  ON CONFLICT (wallet_address, nonce) DO NOTHING;

  -- Return true if insert succeeded (nonce was new)
  RETURN FOUND;
END;
$$ LANGUAGE plpgsql;

-- =============================================================================
-- Perpetual Futures Tables (Frontier 6)
-- =============================================================================

CREATE TYPE perp_side AS ENUM ('long', 'short');
CREATE TYPE perp_position_status AS ENUM ('active', 'closed', 'liquidated');
CREATE TYPE conditional_order_type AS ENUM ('stop_loss', 'take_profit');
CREATE TYPE conditional_order_status AS ENUM ('active', 'triggered', 'cancelled');

-- Perpetual positions
CREATE TABLE IF NOT EXISTS perp_positions (
  position_id VARCHAR(100) PRIMARY KEY,
  owner VARCHAR(64) NOT NULL,
  market VARCHAR(32) NOT NULL,
  side perp_side NOT NULL,
  size NUMERIC(78, 0) NOT NULL,
  entry_price NUMERIC(78, 0) NOT NULL,
  collateral NUMERIC(78, 0) NOT NULL,
  slot_index INTEGER NOT NULL DEFAULT 0,
  status perp_position_status NOT NULL DEFAULT 'active',
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  closed_at TIMESTAMP WITH TIME ZONE,
  close_price NUMERIC(78, 0),
  pnl_amount NUMERIC(78, 0),
  is_profit BOOLEAN,
  returned_collateral NUMERIC(78, 0),
  tx_hash VARCHAR(128),
  liquidation_tx_hash VARCHAR(128)
);

CREATE INDEX IF NOT EXISTS idx_perp_positions_owner ON perp_positions(owner);
CREATE INDEX IF NOT EXISTS idx_perp_positions_market ON perp_positions(market);
CREATE INDEX IF NOT EXISTS idx_perp_positions_status ON perp_positions(status);
CREATE INDEX IF NOT EXISTS idx_perp_positions_active ON perp_positions(market, status) WHERE status = 'active';

-- Conditional orders (stop-loss / take-profit)
CREATE TABLE IF NOT EXISTS conditional_orders (
  id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  position_id VARCHAR(100) NOT NULL REFERENCES perp_positions(position_id),
  owner VARCHAR(64) NOT NULL,
  market VARCHAR(32) NOT NULL,
  trigger_type conditional_order_type NOT NULL,
  trigger_price NUMERIC(78, 0) NOT NULL,
  status conditional_order_status NOT NULL DEFAULT 'active',
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
  triggered_at TIMESTAMP WITH TIME ZONE
);

CREATE INDEX IF NOT EXISTS idx_conditional_orders_market ON conditional_orders(market, status) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_conditional_orders_position ON conditional_orders(position_id);

-- Funding rate history
CREATE TABLE IF NOT EXISTS funding_history (
  id BIGSERIAL PRIMARY KEY,
  market VARCHAR(32) NOT NULL,
  rate_bps INTEGER NOT NULL,
  long_size NUMERIC(78, 0) NOT NULL DEFAULT 0,
  short_size NUMERIC(78, 0) NOT NULL DEFAULT 0,
  applied_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_funding_history_market ON funding_history(market, applied_at DESC);

-- =============================================================================
-- Scheduled Jobs (using pg_cron or application-level scheduling)
-- =============================================================================

-- Example: Schedule cleanup every 5 minutes (requires pg_cron extension)
-- SELECT cron.schedule('cleanup-expired', '*/5 * * * *', 'SELECT cleanup_expired_orders()');
-- SELECT cron.schedule('cleanup-nonces', '*/15 * * * *', 'SELECT cleanup_old_nonces()');
