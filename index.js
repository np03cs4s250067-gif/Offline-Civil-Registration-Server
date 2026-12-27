require('dotenv/config');

const express = require('express');
const crypto = require('node:crypto');
const { pool, initDb } = require('./db.js');
const app = express();

app.use(express.json());

// Basic CORS for local dev (so PWA can POST from 5173 -> 5000)
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Content-Type');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

app.get('/', (req, res) => {
  res.send('Server is running!');
});

const verifyRecordSignature = async (record) => {
  if (!record?.public_key || !record.signature || !record.hash_value) {
    return { valid: false, reason: 'Missing public_key, signature, or hash_value' };
  }

  let publicKeyJwk;
  let publicKey;
  try {
    publicKeyJwk = JSON.parse(record.public_key);
    publicKey = await crypto.webcrypto.subtle.importKey(
      'jwk',
      publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
  } catch (error) {
    if (error instanceof SyntaxError || error instanceof TypeError || error.name === 'DataError') {
      return { valid: false, reason: 'Invalid public key' };
    }
    throw error;
  }

  const payload = {
    event_type: record.event_type,
    citizen_name: record.citizen_name,
    event_date: record.event_date,
  };
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.webcrypto.subtle.digest(
    'SHA-256',
    encoder.encode(JSON.stringify(payload))
  );
  const computedHash = Array.from(new Uint8Array(hashBuffer))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');

  if (computedHash !== record.hash_value) {
    return { valid: false, reason: 'Hash mismatch (payload was modified)' };
  }

  if (!/^[0-9a-f]{128}$/i.test(record.signature)) {
    return { valid: false, reason: 'ECDSA signature invalid (tampered record)' };
  }

  const hashBytes = Uint8Array.from(Buffer.from(record.hash_value, 'hex'));
  const signatureBytes = Uint8Array.from(Buffer.from(record.signature, 'hex'));
  const verified = await crypto.webcrypto.subtle.verify(
    { name: 'ECDSA', hash: { name: 'SHA-256' } },
    publicKey,
    signatureBytes,
    hashBytes
  );

  if (!verified) {
    return { valid: false, reason: 'ECDSA signature invalid (tampered record)' };
  }

  return { valid: true };
};

app.get('/api/records', async (_req, res) => {
  const { rows } = await pool.query('SELECT * FROM civil_records ORDER BY id');
  res.json(rows);
});

app.get('/api/tamper-events', async (_req, res) => {
  const { rows } = await pool.query('SELECT * FROM tamper_events ORDER BY id');
  res.json(rows);
});

app.post('/api/sync', async (req, res) => {
  const record = req.body;
  console.log('Received sync record:', record);
  const verification = await verifyRecordSignature(record);
  const recordId = record?.record_id || null;

  if (!verification.valid) {
    console.error(`🚨 TAMPER ALERT: ${verification.reason}`);
    try {
      await pool.query(
        'INSERT INTO tamper_events (record_id, reason, payload) VALUES ($1, $2, $3)',
        [recordId, verification.reason, record ?? null]
      );
    } catch (error) {
      console.error('Failed to save tamper event:', error);
    }

    return res.status(400).json({
      status: 'tampered',
      reason: verification.reason,
      record_id: recordId,
    });
  }

  await pool.query(
    `INSERT INTO civil_records
      (record_id, event_type, citizen_name, event_date, hash_value, signature, public_key, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
     ON CONFLICT (record_id) DO NOTHING
     RETURNING *`,
    [
      record.record_id,
      record.event_type,
      record.citizen_name,
      record.event_date,
      record.hash_value,
      record.signature,
      record.public_key,
    ]
  );

  console.log(`✅ Verified & stored in PostgreSQL: ${recordId}`);
  return res.status(200).json({
    status: 'synced',
    record_id: recordId,
    verified: true,
    stored: true,
  });
});

const port = Number(process.env.PORT || 5000);

initDb()
  .then(() => {
    console.log('PostgreSQL connected & schema ready');
    app.listen(port, () => {
      console.log(`Server running on port ${port}`);
    });
  })
  .catch((error) => {
    console.error('Failed to initialize PostgreSQL:', error);
    process.exitCode = 1;
  });
