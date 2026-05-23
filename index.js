require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');

const DATA_FILE = path.join(__dirname, 'data.json');
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';
const GEMINI_KEY = process.env.GEMINI_KEY || process.env.VITE_GEMINI_API_KEY || '';

function readData() {
  try {
    if (!fs.existsSync(DATA_FILE)) {
      const seed = { users: [], deletedUsers: [], audit: [] };
      fs.writeFileSync(DATA_FILE, JSON.stringify(seed, null, 2));
      return seed;
    }
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch (e) {
    console.error('readData', e);
    return { users: [], deletedUsers: [], audit: [] };
  }
}

function writeData(d) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(d, null, 2));
}

// ensure admin seeded
const data = readData();
if (!data.users.find((u) => u.email === 'admin@phonefinity.local')) {
  const hash = bcrypt.hashSync('admin123', 8);
  data.users.push({ email: 'admin@phonefinity.local', name: 'Admin', passwordHash: hash, isAdmin: true });
  writeData(data);
}

const app = express();
app.use(helmet());
app.use(express.json());
app.use(cookieParser());
app.use(cors({ origin: true, credentials: true }));

const authLimiter = rateLimit({ windowMs: 60_000, max: 20 });
const aiLimiter = rateLimit({ windowMs: 60_000, max: 10 });

function signToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: '15m' });
}

function authMiddleware(req, res, next) {
  const token = req.cookies?.token;
  if (!token) return res.status(401).json({ error: 'not_authenticated' });
  try {
    const obj = jwt.verify(token, JWT_SECRET);
    req.user = obj;
    next();
  } catch (e) {
    return res.status(401).json({ error: 'invalid_token' });
  }
}

app.post('/api/auth/register', authLimiter, (req, res) => {
  const { email, password, name } = req.body || {};
  if (!email || !password || !name) return res.status(400).json({ error: 'missing_fields' });
  const d = readData();
  if (d.users.find((u) => u.email === email)) return res.status(400).json({ error: 'exists' });
  const hash = bcrypt.hashSync(password, 8);
  const user = { email, name, passwordHash: hash, isAdmin: false };
  d.users.push(user);
  writeData(d);
  const token = signToken({ email: user.email, isAdmin: user.isAdmin, name: user.name });
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' });
  res.json({ ok: true, user: { email: user.email, name: user.name, isAdmin: user.isAdmin } });
});

app.post('/api/auth/login', authLimiter, (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'missing_fields' });
  const d = readData();
  const user = d.users.find((u) => u.email === email);
  if (!user) return res.status(401).json({ error: 'invalid' });
  if (!bcrypt.compareSync(password, user.passwordHash)) return res.status(401).json({ error: 'invalid' });
  const token = signToken({ email: user.email, isAdmin: user.isAdmin, name: user.name });
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' });
  res.json({ ok: true, user: { email: user.email, name: user.name, isAdmin: user.isAdmin } });
});

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ ok: true });
});

app.get('/api/auth/me', (req, res) => {
  const token = req.cookies?.token;
  if (!token) return res.json({ user: null });
  try {
    const obj = jwt.verify(token, JWT_SECRET);
    return res.json({ user: obj });
  } catch (e) {
    return res.json({ user: null });
  }
});

// admin endpoints
app.get('/api/admin/users', authMiddleware, (req, res) => {
  if (!req.user?.isAdmin) return res.status(403).json({ error: 'forbidden' });
  const d = readData();
  // do not return passwordHash
  const users = d.users.map((u) => ({ email: u.email, name: u.name, isAdmin: !!u.isAdmin }));
  res.json({ users });
});

app.post('/api/admin/promote', authMiddleware, (req, res) => {
  if (!req.user?.isAdmin) return res.status(403).json({ error: 'forbidden' });
  const { email } = req.body || {};
  if (!email) return res.status(400).json({ error: 'missing' });
  const d = readData();
  const u = d.users.find((x) => x.email === email);
  if (!u) return res.status(404).json({ error: 'not_found' });
  u.isAdmin = true;
  writeData(d);
  d.audit.unshift({ action: 'promote', email, at: new Date().toISOString() });
  writeData(d);
  res.json({ ok: true });
});

app.post('/api/admin/remove', authMiddleware, (req, res) => {
  if (!req.user?.isAdmin) return res.status(403).json({ error: 'forbidden' });
  const { email } = req.body || {};
  if (!email) return res.status(400).json({ error: 'missing' });
  const d = readData();
  const userIndex = d.users.findIndex((x) => x.email === email);
  if (userIndex === -1) return res.status(404).json({ error: 'not_found' });
  const [removed] = d.users.splice(userIndex, 1);
  d.deletedUsers = d.deletedUsers || [];
  d.deletedUsers.unshift(removed);
  d.audit.unshift({ action: 'remove', email, at: new Date().toISOString() });
  writeData(d);
  res.json({ ok: true });
});

app.post('/api/admin/undo-remove', authMiddleware, (req, res) => {
  if (!req.user?.isAdmin) return res.status(403).json({ error: 'forbidden' });
  const { email } = req.body || {};
  if (!email) return res.status(400).json({ error: 'missing' });
  const d = readData();
  d.deletedUsers = d.deletedUsers || [];
  const idx = d.deletedUsers.findIndex((x) => x.email === email);
  if (idx === -1) return res.status(404).json({ error: 'not_found' });
  const [restored] = d.deletedUsers.splice(idx, 1);
  d.users.push(restored);
  d.audit.unshift({ action: 'undo-remove', email, at: new Date().toISOString() });
  writeData(d);
  res.json({ ok: true });
});

app.get('/api/admin/audit', authMiddleware, (req, res) => {
  if (!req.user?.isAdmin) return res.status(403).json({ error: 'forbidden' });
  const d = readData();
  res.json({ audit: d.audit.slice(0, 200) });
});

app.post('/api/gemini', aiLimiter, async (req, res) => {
  if (!GEMINI_KEY) return res.status(500).json({ error: 'AI_KEY_NOT_CONFIGURED' });
  try {
    const prompt = req.body?.prompt || '';
    const r = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash-preview-09-2025:generateContent?key=${GEMINI_KEY}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }], generationConfig: { responseMimeType: 'application/json' } }),
    });
    const data = await r.json();
    res.json(data);
  } catch (e) {
    console.error('gemini proxy error', e);
    res.status(500).json({ error: 'AI_PROXY_ERROR' });
  }
});

const PORT = process.env.PORT || 3001;
const server = app.listen(PORT, () => console.log(`Phonefinity server running on http://localhost:${PORT}`));

server.on('error', (err) => {
  if (err && err.code === 'EADDRINUSE') {
    console.error(`Port ${PORT} is already in use. Start the server on a different port, or free ${PORT} and retry.`);
    console.error(`You can run: \n  npx kill-port ${PORT}  (or set PORT env var: PORT=3002 node index.js)`);
    process.exit(1);
  }
  console.error('Server error', err);
  process.exit(1);
});
