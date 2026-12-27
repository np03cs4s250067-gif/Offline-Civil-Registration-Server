const { Pool } = require('pg');

const pool = new Pool(
  process.env.DATABASE_URL
    ? { connectionString: process.env.DATABASE_URL }
    : {
        host: 'localhost',
        port: 5432,
        user: 'postgres',
        database: 'civil_registration',
      }
);

const initDb = async () => {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS civil_records (
      id SERIAL PRIMARY KEY,
      record_id UUID UNIQUE NOT NULL,
      event_type TEXT NOT NULL,
      citizen_name TEXT NOT NULL,
      event_date DATE NOT NULL,
      hash_value TEXT NOT NULL,
      signature TEXT NOT NULL,
      public_key TEXT NOT NULL,
      sync_status TEXT NOT NULL DEFAULT 'synced',
      created_at TIMESTAMPTZ NOT NULL,
      synced_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS tamper_events (
      id SERIAL PRIMARY KEY,
      record_id TEXT,
      reason TEXT NOT NULL,
      payload JSONB,
      detected_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
};

module.exports = { pool, initDb };
