const express = require('express');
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

// Sync endpoint (Iteration 3 - Service Worker test feature)
app.post('/api/sync', (req, res) => {
  const record = req.body;
  console.log('Received sync record:', record);
  // Later (Session 4): verify SHA-256 hash + ECDSA signature here
  // and insert into PostgreSQL.
  res.status(200).json({
    status: 'synced',
    record_id: record?.record_id || null,
  });
});

app.listen(5000, () => {
  console.log('Server running on port 5000');
});