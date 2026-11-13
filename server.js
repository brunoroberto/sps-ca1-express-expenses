/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * *** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
 * Issued for CCT PGDip Cybersecurity, Secure Programming and Scripting, CA1.
 * Do not deploy. Do not expose beyond localhost. Contains no real data.
 *
 * There are more than six distinct, independently exploitable defects across
 * this file and its views. They are not marked.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { exec } = require('child_process');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const db = new Database(path.join(__dirname, 'expenses.db'));
const JWT_SECRET = process.env.JWT_SECRET;

if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is not configured');
}

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const ROLE_ADMIN = "admin";
const ROLE_FINANCE = "finance";

const argon2 = require('argon2');

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

function requireAuth(req, res, next) {
  const user = currentUser(req);
  if (!user) {
    return res.status(401).send('Authentication required');
  }
  req.user = user;
  next();
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).send('Access denied');
    }
    next();
  };
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const rows = db.prepare(
    `SELECT * FROM claims WHERE user_id = ${u.uid} ORDER BY id DESC`).all();
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  const row = db.prepare(
      `SELECT id, name, role, password FROM users
       WHERE username = ?`
  ).get(username);

  if (!row || !(await argon2.verify(row.password, password || ''))) {
    return res.redirect('/login?e=' + encodeURIComponent(
        row ? 'Wrong password.' : 'No such user.'));
  }
  const token = jwt.sign(
      { uid: row.id, name: row.name, role: row.role },
      JWT_SECRET,
      { algorithm: 'HS256', expiresIn: '10m' }
  );
  res.cookie('token', token, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    maxAge: 15 * 60 * 1000
  });
  res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

app.get('/claim/:id', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM claims WHERE id = ? and user_id = ?').get(req.params.id, req.user.uid);
  if (!row) return res.status(404).send('Not found');
  res.render('claim', { c: row });
});

app.post('/claim/new', requireAuth, (req, res) => {
  const u = req.user;
  db.prepare(`INSERT INTO claims (user_id, merchant, amount, note, status)
              VALUES (?,?,?,?,'pending')`)
    .run(u && u.uid, req.body.merchant, req.body.amount, req.body.note);
  res.redirect('/');
});

app.get('/receipt', requireAuth, requireRole(ROLE_ADMIN, ROLE_FINANCE), async (req, res) => {
  try {
    const filename = path.basename(req.query.f || '');

    const receiptsDir = await fs.realpath(
        path.join(__dirname, 'receipts')
    );

    const filePath = await fs.realpath(
        path.join(receiptsDir, filename)
    );

    if (!filePath.startsWith(receiptsDir + path.sep)) {
      return res.status(403).send('Access denied');
    }

    res.sendFile(filePath);

  } catch (error) {
    res.status(404).send('Receipt not found');
  }

});

app.get('/export', requireAuth, requireRole(ROLE_ADMIN, ROLE_FINANCE), (req, res) => {
  const month = req.query.month || '2026-09';

  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) {
    return res.status(400).send('Invalid month format');
  }

  const out = `/tmp/expenses-${month}.csv`;
  exec(`sqlite3 ${path.join(__dirname, 'expenses.db')} '.mode csv' '.once ${out}' 'SELECT * FROM claims'`,
    () => res.download(out));
});

app.post('/profile', requireAuth, (req, res) => {
  const u = req.user;
  const { name } = req.body;

  if (typeof name !== 'string' || !name.trim()) {
    return res.status(400).send('Invalid name');
  }

  db.prepare(
      'UPDATE users SET name = ? WHERE id = ?'
  ).run(name.trim(), u.uid);
  res.redirect('/');
});

app.get('/admin/users', requireAuth, requireRole(ROLE_ADMIN), (req, res) => {
  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

app.get('/go', (req, res) => {
  const next = req.query.next || '/';
  if (typeof next !== 'string' || !next.startsWith('/') || next.startsWith('//') || next.includes('\\')) {
    return res.redirect('/');
  }
  res.redirect(next);
});

app.get('/debug/config', requireAuth, requireRole(ROLE_ADMIN), (req, res) =>
  res.json({ db: path.join(__dirname, 'expenses.db'), node: process.version }));

app.listen(3000, '127.0.0.1', () =>
  console.log('Meridian Expenses (vulnerable) on http://127.0.0.1:3000'));
