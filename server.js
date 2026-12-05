require('dotenv').config();
const express = require('express');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const {
  encryptText,
  decryptText,
  signResourceLink,
  verifyResourceLink
} = require('./crypto-utils');

const app = express();
app.set('trust proxy', 1);
app.set('trust proxy', 1);
app.set('trust proxy', 1);
const db = new Database(process.env.DB_PATH || 'secure_blog.db');
const JWT_SECRET = process.env.JWT_SECRET;

// --- Security Headers & Rate Limiting ---
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '50kb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  message: { error: 'Too many authentication attempts. Try again in 15 minutes.' }
});

// --- Database Schema ---
db.pragma('foreign_keys = ON');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT DEFAULT 'user' CHECK(role IN ('user', 'admin')),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS posts (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    title_enc TEXT NOT NULL,
    content_enc TEXT NOT NULL,
    tags TEXT DEFAULT '',
    visibility TEXT DEFAULT 'public' CHECK(visibility IN ('public', 'private')),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS comments (
    id TEXT PRIMARY KEY,
    post_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    content_enc TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT,
    action TEXT NOT NULL,
    ip_address TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

function logAudit(userId, action, ip) {
  db.prepare('INSERT INTO audit_logs (user_id, action, ip_address) VALUES (?, ?, ?)')
    .run(userId || 'ANONYMOUS', action, ip);
}

// --- Authentication & CSRF Gate ---
function requireAuth(req, res, next) {
  const token = req.cookies.session_token;
  if (!token) {
    return res.status(401).json({ error: 'LOGIN_REQUIRED', message: 'You must log in first.' });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;

    if (['POST', 'PUT', 'DELETE'].includes(req.method)) {
      const csrfHeader = req.headers['x-csrf-token'];
      if (!csrfHeader || csrfHeader !== decoded.csrf) {
        logAudit(decoded.id, 'CSRF_BLOCKED', req.ip);
        return res.status(403).json({ error: 'Invalid CSRF token.' });
      }
    }
    next();
  } catch {
    res.clearCookie('session_token');
    return res.status(401).json({ error: 'LOGIN_REQUIRED', message: 'Session expired. Log in again.' });
  }
}

// --- URL Anti-Tampering Gate ---
function verifyUrlSignature(req, res, next) {
  const resourceId = req.params.id;
  const sig = req.query.sig;

  if (!verifyResourceLink(resourceId, req.user.id, sig)) {
    logAudit(req.user.id, `URL_TAMPER_DETECTED:${resourceId}`, req.ip);
    return res.status(403).json({
      error: 'URL_TAMPERED',
      message: 'Access Denied: Altered or unauthorized URL detected. Please log in again.'
    });
  }
  next();
}

// --- Auth Routes ---
app.post('/api/auth/register', authLimiter, async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || username.trim().length < 3 || password.length < 10) {
    return res.status(400).json({ error: 'Username (min 3 chars) and password (min 10 chars) required.' });
  }

  try {
    const userCount = db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
    const role = userCount === 0 ? 'admin' : 'user';
    const id = crypto.randomUUID();
    const hash = await bcrypt.hash(password, 12);

    db.prepare('INSERT INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)')
      .run(id, username.trim(), hash, role);

    logAudit(id, 'USER_REGISTERED', req.ip);
    res.status(201).json({ message: 'Account created.' });
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'Username already exists.' });
    }
    res.status(500).json({ error: 'Registration failed.' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username?.trim());

  if (!user || !(await bcrypt.compare(password || '', user.password_hash))) {
    logAudit(null, `FAILED_LOGIN:${username}`, req.ip);
    return res.status(401).json({ error: 'Invalid credentials.' });
  }

  const csrfToken = crypto.randomBytes(24).toString('hex');
  const token = jwt.sign(
    { id: user.id, username: user.username, role: user.role, csrf: csrfToken },
    JWT_SECRET,
    { expiresIn: '1h' }
  );

  res.cookie('session_token', token, {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 60 * 60 * 1000
  });

  logAudit(user.id, 'LOGIN_SUCCESS', req.ip);
  res.json({ id: user.id, username: user.username, role: user.role, csrfToken });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  logAudit(req.user.id, 'LOGOUT', req.ip);
  res.clearCookie('session_token');
  res.json({ message: 'Logged out.' });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
  res.json({
    id: req.user.id,
    username: req.user.username,
    role: req.user.role,
    csrfToken: req.user.csrf
  });
});

// --- Encrypted Posts Routes ---
app.get('/api/posts', requireAuth, (req, res) => {
  const { tag, page = 1 } = req.query;
  const limit = 10;
  const offset = (Math.max(1, parseInt(page, 10)) - 1) * limit;

  let query = `
    SELECT posts.*, users.username AS author 
    FROM posts 
    JOIN users ON posts.user_id = users.id
    WHERE (posts.visibility = 'public' OR posts.user_id = ? OR ? = 'admin')
  `;
  const params = [req.user.id, req.user.role];

  if (tag && tag.trim()) {
    query += ` AND posts.tags LIKE ?`;
    params.push(`%${tag.trim()}%`);
  }

  query += ` ORDER BY posts.created_at DESC LIMIT ? OFFSET ?`;
  params.push(limit, offset);

  const rows = db.prepare(query).all(...params);

  const decryptedPosts = rows.map(row => ({
    id: row.id,
    sig: signResourceLink(row.id, req.user.id),
    user_id: row.user_id,
    author: row.author,
    title: decryptText(row.title_enc),
    content: decryptText(row.content_enc),
    tags: row.tags,
    visibility: row.visibility,
    created_at: row.created_at
  }));

  res.json(decryptedPosts);
});

app.get('/api/posts/:id', requireAuth, verifyUrlSignature, (req, res) => {
  const row = db.prepare(`
    SELECT posts.*, users.username AS author 
    FROM posts JOIN users ON posts.user_id = users.id 
    WHERE posts.id = ?
  `).get(req.params.id);

  if (!row) return res.status(404).json({ error: 'Post not found.' });
  if (row.visibility === 'private' && row.user_id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Private post.' });
  }

  res.json({
    id: row.id,
    sig: signResourceLink(row.id, req.user.id),
    user_id: row.user_id,
    author: row.author,
    title: decryptText(row.title_enc),
    content: decryptText(row.content_enc),
    tags: row.tags,
    visibility: row.visibility,
    created_at: row.created_at
  });
});

app.post('/api/posts', requireAuth, (req, res) => {
  const { title, content, tags = '', visibility = 'public' } = req.body;
  if (!title?.trim() || !content?.trim()) {
    return res.status(400).json({ error: 'Title and content are required.' });
  }

  const id = crypto.randomUUID();
  const titleEnc = encryptText(title.trim());
  const contentEnc = encryptText(content.trim());
  const cleanVis = visibility === 'private' ? 'private' : 'public';

  db.prepare(`
    INSERT INTO posts (id, user_id, title_enc, content_enc, tags, visibility) 
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(id, req.user.id, titleEnc, contentEnc, tags.trim(), cleanVis);

  logAudit(req.user.id, `POST_CREATED:${id}`, req.ip);
  res.status(201).json({ id, sig: signResourceLink(id, req.user.id) });
});

app.put('/api/posts/:id', requireAuth, verifyUrlSignature, (req, res) => {
  const { title, content, tags = '', visibility = 'public' } = req.body;
  if (!title?.trim() || !content?.trim()) {
    return res.status(400).json({ error: 'Title and content are required.' });
  }

  const post = db.prepare('SELECT user_id FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ error: 'Post not found.' });
  if (post.user_id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Unauthorized.' });
  }

  db.prepare(`
    UPDATE posts 
    SET title_enc = ?, content_enc = ?, tags = ?, visibility = ?, updated_at = CURRENT_TIMESTAMP 
    WHERE id = ?
  `).run(
    encryptText(title.trim()),
    encryptText(content.trim()),
    tags.trim(),
    visibility === 'private' ? 'private' : 'public',
    req.params.id
  );

  logAudit(req.user.id, `POST_UPDATED:${req.params.id}`, req.ip);
  res.json({ message: 'Post encrypted and updated.' });
});

app.delete('/api/posts/:id', requireAuth, verifyUrlSignature, (req, res) => {
  const post = db.prepare('SELECT user_id FROM posts WHERE id = ?').get(req.params.id);
  if (!post) return res.status(404).json({ error: 'Post not found.' });
  if (post.user_id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Unauthorized.' });
  }

  db.prepare('DELETE FROM posts WHERE id = ?').run(req.params.id);
  logAudit(req.user.id, `POST_DELETED:${req.params.id}`, req.ip);
  res.json({ message: 'Post deleted.' });
});

// --- Encrypted Comments Routes ---
app.get('/api/posts/:id/comments', requireAuth, verifyUrlSignature, (req, res) => {
  const rows = db.prepare(`
    SELECT comments.*, users.username AS author 
    FROM comments JOIN users ON comments.user_id = users.id 
    WHERE post_id = ? ORDER BY comments.created_at ASC
  `).all(req.params.id);

  const decrypted = rows.map(c => ({
    id: c.id,
    sig: signResourceLink(c.id, req.user.id),
    user_id: c.user_id,
    author: c.author,
    content: decryptText(c.content_enc),
    created_at: c.created_at
  }));

  res.json(decrypted);
});

app.post('/api/posts/:id/comments', requireAuth, verifyUrlSignature, (req, res) => {
  const { content } = req.body;
  if (!content?.trim()) return res.status(400).json({ error: 'Comment cannot be empty.' });

  const id = crypto.randomUUID();
  db.prepare('INSERT INTO comments (id, post_id, user_id, content_enc) VALUES (?, ?, ?, ?)')
    .run(id, req.params.id, req.user.id, encryptText(content.trim()));

  logAudit(req.user.id, `COMMENT_CREATED:${id}`, req.ip);
  res.status(201).json({ id, sig: signResourceLink(id, req.user.id) });
});

app.delete('/api/comments/:id', requireAuth, verifyUrlSignature, (req, res) => {
  const comment = db.prepare('SELECT user_id FROM comments WHERE id = ?').get(req.params.id);
  if (!comment) return res.status(404).json({ error: 'Comment not found.' });
  if (comment.user_id !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Unauthorized.' });
  }

  db.prepare('DELETE FROM comments WHERE id = ?').run(req.params.id);
  logAudit(req.user.id, `COMMENT_DELETED:${req.params.id}`, req.ip);
  res.json({ message: 'Comment deleted.' });
});

// --- Admin Security Logs ---
app.get('/api/admin/logs', requireAuth, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only.' });
  const logs = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 25').all();
  res.json(logs);
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Zero-Trust Encrypted Blog running at http://localhost:${PORT}`));



