const express = require('express');
const path = require('path');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const app = express();
const PORT = process.env.PORT || 3000;

// Railway / منصات أخرى توفر DATABASE_URL تلقائياً
const connectionString = process.env.DATABASE_URL;

if (!connectionString) {
  console.error('❌ متغير DATABASE_URL غير موجود. تأكد من إعداده (محلياً أو على Railway).');
  process.exit(1);
}

const pool = new Pool({
  connectionString,
  ssl: connectionString.includes('railway') || connectionString.includes('render')
    ? { rejectUnauthorized: false }
    : false
});

app.use(express.json({ limit: '5mb' }));
app.use(express.static(path.join(__dirname, 'public')));

/* ===== إنشاء الجداول + admin افتراضي ===== */
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      is_admin BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS goals (
      id SERIAL PRIMARY KEY,
      owner TEXT NOT NULL,
      privacy TEXT DEFAULT 'private',
      center_icon TEXT,
      center_title TEXT,
      center_desc TEXT,
      factors JSONB NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  const { rows } = await pool.query('SELECT COUNT(*)::int AS c FROM users');
  if (rows[0].c === 0) {
    const hash = bcrypt.hashSync('egelz2025@2447576', 10);
    await pool.query(
      'INSERT INTO users (username, password_hash, is_admin) VALUES ($1, $2, TRUE)',
      ['egelz2025@2447576', hash]
    );
    console.log('✅ تم إنشاء المستخدم المسؤول الافتراضي');
  }
}

/* ===== API ===== */

// تسجيل الدخول
app.post('/api/login', async (req, res) => {
  try {
    const { user, password } = req.body;
    if (!user || !password) return res.status(400).json({ error: 'MISSING_FIELDS' });

    const { rows } = await pool.query('SELECT * FROM users WHERE username = $1', [user]);
    const row = rows[0];
    if (!row) return res.status(401).json({ error: 'INVALID_CREDENTIALS' });

    const ok = bcrypt.compareSync(password, row.password_hash);
    if (!ok) return res.status(401).json({ error: 'INVALID_CREDENTIALS' });

    res.json({ ok: true, isAdmin: !!row.is_admin });
  } catch (e) {
    console.error('login error:', e);
    res.status(500).json({ error: 'DB_ERROR' });
  }
});

// جلب أهداف المستخدم (الخاصة + العامة)
app.get('/api/goals', async (req, res) => {
  try {
    const user = (req.query.user || '').trim();
    if (!user) return res.status(400).json({ error: 'USER_REQUIRED' });

    const { rows } = await pool.query(
      `SELECT * FROM goals WHERE owner = $1 OR privacy = 'public' ORDER BY id`,
      [user]
    );

    const goals = rows.map(r => ({
      id: r.id,
      owner: r.owner,
      privacy: r.privacy,
      center: { icon: r.center_icon, title: r.center_title, desc: r.center_desc },
      factors: r.factors // JSONB يُرجع مصفوفة جاهزة
    }));
    res.json({ goals });
  } catch (e) {
    console.error('get goals error:', e);
    res.status(500).json({ error: 'DB_ERROR' });
  }
});

// حفظ أهداف المستخدم (استبدال كامل)
app.post('/api/goals', async (req, res) => {
  const client = await pool.connect();
  try {
    const { user, goals } = req.body;
    if (!user || !Array.isArray(goals)) return res.status(400).json({ error: 'INVALID_DATA' });

    await client.query('BEGIN');
    await client.query('DELETE FROM goals WHERE owner = $1', [user]);

    for (const g of goals) {
      await client.query(
        `INSERT INTO goals (owner, privacy, center_icon, center_title, center_desc, factors)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          user,
          g.privacy || 'private',
          g.center?.icon || '',
          g.center?.title || '',
          g.center?.desc || '',
          JSON.stringify(g.factors || [])
        ]
      );
    }

    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error('save goals error:', e);
    res.status(500).json({ error: 'DB_ERROR' });
  } finally {
    client.release();
  }
});

// قائمة المستخدمين (admin)
app.get('/api/users', async (req, res) => {
  try {
    const { rows } = await pool.query('SELECT username, is_admin FROM users ORDER BY id');
    res.json({ users: rows.map(u => ({ user: u.username, isAdmin: !!u.is_admin })) });
  } catch (e) {
    console.error('get users error:', e);
    res.status(500).json({ error: 'DB_ERROR' });
  }
});

// إضافة مستخدم
app.post('/api/users', async (req, res) => {
  try {
    const { user, password, isAdmin } = req.body;
    if (!user || !password) return res.status(400).json({ error: 'MISSING_FIELDS' });

    const hash = bcrypt.hashSync(password, 10);
    await pool.query(
      'INSERT INTO users (username, password_hash, is_admin) VALUES ($1, $2, $3)',
      [user, hash, isAdmin ? true : false]
    );
    res.json({ ok: true });
  } catch (e) {
    if (e.code === '23505') { // unique_violation
      return res.status(409).json({ error: 'USER_EXISTS', message: 'المستخدم موجود بالفعل' });
    }
    console.error('add user error:', e);
    res.status(500).json({ error: 'DB_ERROR' });
  }
});

// حذف مستخدم
app.delete('/api/users/:user', async (req, res) => {
  const client = await pool.connect();
  try {
    const target = req.params.user;
    await client.query('BEGIN');
    await client.query('DELETE FROM users WHERE username = $1', [target]);
    await client.query('DELETE FROM goals WHERE owner = $1', [target]);
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error('delete user error:', e);
    res.status(500).json({ error: 'DB_ERROR' });
  } finally {
    client.release();
  }
});

/* ===== بدء التشغيل ===== */
/* ===== بدء التشغيل ===== */
let dbInitialized = false;

const dbReady = initDB()
  .then(() => {
    dbInitialized = true;
    console.log('PostgreSQL initialized successfully');
  })
  .catch(err => {
    console.error('Database initialization failed:', err);
    throw err;
  });

app.use(async (req, res, next) => {
  try {
    await dbReady;
    next();
  } catch (error) {
    res.status(503).json({ error: 'DATABASE_UNAVAILABLE' });
  }
});

if (require.main === module) {
  dbReady.then(() => {
    app.listen(PORT, () => {
      console.log(`Server running on port ${PORT}`);
    });
  }).catch(() => process.exit(1));
}

module.exports = app;