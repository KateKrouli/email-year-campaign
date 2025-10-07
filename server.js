const express = require('express');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const { engine } = require('express-handlebars');
const nodemailer = require('nodemailer');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// === HMAC-токены для безопасных ссылок ===
const SECRET = process.env.LINK_SECRET || 'change_this_to_strong_secret';

function b64u(input) {
  return Buffer.from(input).toString('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
}
function b64uDecode(input) {
  input = input.replace(/-/g, '+').replace(/_/g, '/');
  while (input.length % 4) input += '=';
  return Buffer.from(input, 'base64').toString();
}

function createToken(id, ttlSeconds = 24*3600) {
  const payload = {
    id,
    iat: Math.floor(Date.now()/1000),
    exp: Math.floor(Date.now()/1000) + ttlSeconds
  };
  const payloadB64 = b64u(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', SECRET).update(payloadB64).digest('base64');
  const sigB64u = sig.replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  return `${payloadB64}.${sigB64u}`;
}

function verifyToken(token) {
  try {
    const [payloadB64, sigB64u] = token.split('.');
    if (!payloadB64 || !sigB64u) return null;

    const expected = crypto.createHmac('sha256', SECRET).update(payloadB64)
      .digest('base64').replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');

    if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sigB64u))) return null;

    const payload = JSON.parse(b64uDecode(payloadB64));
    if (payload.exp && Math.floor(Date.now()/1000) > payload.exp) return null;

    return payload; // { id, iat, exp }
  } catch (e) { return null; }
}

// === EXPRESS & STATIC ===
app.use('/static', express.static(path.join(__dirname, 'public')));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// === HANDLEBARS с defaultLayout ===
app.engine('handlebars', engine({
  defaultLayout: 'main',
  layoutsDir: path.join(__dirname, 'views', 'layouts')
}));
app.set('view engine', 'handlebars');
app.set('views', path.join(__dirname, 'views'));

// === SQLITE DB ===
const DB_PATH = path.join(__dirname, 'db.sqlite');
const db = new sqlite3.Database(DB_PATH, (err) => {
  if (err) return console.error('DB error', err);
  console.log('✅ Connected to SQLite DB at', DB_PATH);
});

// === /user?token=... ===
app.get('/user', (req, res) => {
  const token = req.query.token;
  if (!token) return res.status(400).send('Missing token');

  const payload = verifyToken(token);
  if (!payload) return res.status(403).send('Invalid or expired link');

  const id = payload.id;

  const sql = `SELECT id, name, email, games_json FROM players WHERE id = ?`;
  db.get(sql, [id], (err, row) => {
    if (err) return res.status(500).send('DB error');
    if (!row) return res.status(404).send('Player not found');

    let games = [];
    try { games = JSON.parse(row.games_json || '[]'); } catch (e) { games = []; }

    const player = { id: row.id, name: row.name, email: row.email, games, link: req.originalUrl };
    res.render('player', { player, title: `Профиль ${player.name}` });
  });
});

// === /send ===
app.get('/send', async (req, res) => {
  try {
    // создаём тестовый аккаунт Ethereal
    const testAccount = await nodemailer.createTestAccount();
    console.log('✅ Test account created:', testAccount.user);

    const transporter = nodemailer.createTransport({
      host: "smtp.ethereal.email",
      port: 587,
      auth: {
        user: testAccount.user,
        pass: testAccount.pass
      }
    });

    const template = fs.readFileSync(path.join(__dirname, 'emailTemplate.html'), 'utf8');

    db.all('SELECT * FROM players', async (err, rows) => {
      if (err) return res.status(500).send('DB read error');
      if (!rows.length) return res.send('No users in DB');

      for (const user of rows) {
        const link = `http://localhost:${PORT}/user?token=${createToken(user.id)}`;
        const html = template
          .replace('{{name}}', user.name)
          .replace('{{link}}', link);

        const info = await transporter.sendMail({
          from: '"Game Portal" <no-reply@portal.com>',
          to: user.email,
          subject: `Твои игровые итоги года, ${user.name}!`,
          html
        });

        console.log(`📨 Sent to ${user.email}: ${nodemailer.getTestMessageUrl(info)}`);
      }

      res.send('✅ Emails sent! (Check console for Ethereal preview URLs)');
    });
  } catch (err) {
    console.error('Send error:', err);
    res.status(500).send('Send failed');
  }
});

// === START SERVER ===
app.listen(PORT, () => console.log(`🚀 Server started: http://localhost:${PORT}`));
