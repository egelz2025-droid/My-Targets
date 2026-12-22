const express = require('express');
const path = require('path');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'goals.db');

app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

/* ===== SQLite ===== */
const db = new Database(DB_FILE);
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS goals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    privacy TEXT DEFAULT 'private',
    center_icon TEXT, center_title TEXT, center_desc TEXT,
    factors TEXT NOT NULL,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
  );
`);

/* ===== إنشاء admin افتراضي لو مفيش مستخدمين ===== */
const userCount = db.prepare('SELECT COUNT(*) AS c FROM users').get().c;
if (userCount === 0) {
  const hash = bcrypt.hashSync('egelz2025@2447576', 10);
  db.prepare('INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, 1)')
    .run('egelz2025@2447576', hash);
  console.log('✅ تم إنشاء المستخدم المسؤول الافتراضي');
}

/* ===== API ===== */

// تسجيل الدخول
app.post('/api/login', (req, res) => {
  const { user, password } = req.body;
  if (!user || !password) return res.status(400).json({ error: 'MISSING_FIELDS' });

  const row = db.prepare('SELECT * FROM users WHERE username = ?').get(user);
  if (!row) return res.status(401).json({ error: 'INVALID_CREDENTIALS' });

  const ok = bcrypt.compareSync(password, row.password_hash);
  if (!ok) return res.status(401).json({ error: 'INVALID_CREDENTIALS' });

  res.json({ ok: true, isAdmin: !!row.is_admin });
});

// جلب أهداف المستخدم (الخاصة + العامة)
app.get('/api/goals', (req, res) => {
  const user = (req.query.user || '').trim();
  if (!user) return res.status(400).json({ error: 'USER_REQUIRED' });

  const rows = db.prepare(`
    SELECT * FROM goals WHERE owner = ? OR privacy = 'public' ORDER BY id
  `).all(user);

  const goals = rows.map(r => ({
    id: r.id,
    owner: r.owner,
    privacy: r.privacy,
    center: { icon: r.center_icon, title: r.center_title, desc: r.center_desc },
    factors: JSON.parse(r.factors)
  }));
  res.json({ goals });
});

// حفظ أهداف المستخدم (استبدال كامل)
app.post('/api/goals', (req, res) => {
  const { user, goals } = req.body;
  if (!user || !Array.isArray(goals)) return res.status(400).json({ error: 'INVALID_DATA' });

  const tx = db.transaction(() => {
    db.prepare('DELETE FROM goals WHERE owner = ?').run(user);
    const ins = db.prepare(`
      INSERT INTO goals (owner, privacy, center_icon, center_title, center_desc, factors)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const g of goals) {
      ins.run(
        user,
        g.privacy || 'private',
        g.center?.icon || '',
        g.center?.title || '',
        g.center?.desc || '',
        JSON.stringify(g.factors || [])
      );
    }
  });
  tx();
  res.json({ ok: true });
});

// قائمة المستخدمين (admin)
app.get('/api/users', (req, res) => {
  const rows = db.prepare('SELECT username, is_admin FROM users ORDER BY id').all();
  res.json({ users: rows.map(u => ({ user: u.username, isAdmin: !!u.is_admin })) });
});

// إضافة مستخدم
app.post('/api/users', (req, res) => {
  const { user, password, isAdmin } = req.body;
  if (!user || !password) return res.status(400).json({ error: 'MISSING_FIELDS' });

  try {
    const hash = bcrypt.hashSync(password, 10);
    db.prepare('INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)')
      .run(user, hash, isAdmin ? 1 : 0);
    res.json({ ok: true });
  } catch (e) {
    if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).json({ error: 'USER_EXISTS', message: 'المستخدم موجود بالفعل' });
    }
    res.status(500).json({ error: 'DB_ERROR' });
  }
});

// حذف مستخدم
app.delete('/api/users/:user', (req, res) => {
  const target = req.params.user;
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM users WHERE username = ?').run(target);
    db.prepare('DELETE FROM goals WHERE owner = ?').run(target);
  });
  tx();
  res.json({ ok: true });
});

app.listen(PORT, () => {
  console.log(`✅ السيرفر شغال: http://localhost:${PORT}`);
  console.log(`📁 قاعدة البيانات: ${DB_FILE}`);
});