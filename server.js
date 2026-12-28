require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const multer = require('multer');
const helmet = require('helmet');
const compression = require('compression');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const cron = require('node-cron');
const webpush = require('web-push');

const app = express();
app.set('trust proxy', 1);

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
for (const d of ['data', 'uploads']) fs.mkdirSync(path.join(ROOT, d), { recursive: true });

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  console.error('Set JWT_SECRET to a random secret of at least 32 characters in .env');
  process.exit(1);
}

const db = new Database(path.join(ROOT, 'data', 'fresh-veges.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY, name TEXT NOT NULL, category TEXT DEFAULT 'Vegetables', price REAL NOT NULL, unit TEXT DEFAULT 'kg', image TEXT DEFAULT '', description TEXT DEFAULT '', active INTEGER DEFAULT 1, stock REAL DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS areas(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, charge REAL NOT NULL DEFAULT 0, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, customer_name TEXT NOT NULL, phone TEXT NOT NULL, address TEXT NOT NULL, area_id INTEGER, items_json TEXT NOT NULL, subtotal REAL NOT NULL, delivery_charge REAL NOT NULL, total REAL NOT NULL, status TEXT DEFAULT 'Pending', created_at TEXT DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(area_id) REFERENCES areas(id) ON DELETE SET NULL);
CREATE TABLE IF NOT EXISTS push_subscriptions(id INTEGER PRIMARY KEY, subscription_json TEXT UNIQUE NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS vegetable_requests(
  id INTEGER PRIMARY KEY,
  token_hash TEXT UNIQUE NOT NULL,
  vegetable_name TEXT NOT NULL,
  quantity TEXT NOT NULL,
  status TEXT DEFAULT 'Pending',
  total_price REAL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const ownerEmail = (process.env.OWNER_EMAIL || '').trim().toLowerCase();
const ownerPassword = process.env.OWNER_PASSWORD || '';
if (!ownerEmail || !ownerPassword) {
  console.error('Set OWNER_EMAIL and OWNER_PASSWORD in .env');
  process.exit(1);
}

const existingOwner = db.prepare('SELECT id FROM admins WHERE email=?').get(ownerEmail);
const hash = bcrypt.hashSync(ownerPassword, 12);

if (existingOwner) {
  db.prepare('UPDATE admins SET password_hash=? WHERE id=?').run(hash, existingOwner.id);
  console.log('Owner password updated');
} else {
  db.prepare('INSERT INTO admins(email,password_hash) VALUES(?,?)').run(ownerEmail, hash);
  console.log('Owner account created');
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(compression());
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());
app.use('/uploads', express.static(path.join(ROOT, 'uploads')));
app.use(express.static(path.join(ROOT, 'public')));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 8,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again later.' }
});

function tokenFor(admin) {
  return jwt.sign({ sub: admin.id, email: admin.email }, process.env.JWT_SECRET, {
    expiresIn: '12h',
    issuer: 'fresh-veges'
  });
}

function setAuthCookie(res, token) {
  res.cookie('fv_admin', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    maxAge: 12 * 60 * 60 * 1000
  });
}

function requireOwner(req, res, next) {
  try {
    const token = req.cookies.fv_admin || (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!token) return res.status(401).json({ error: 'Owner login required' });
    const p = jwt.verify(token, process.env.JWT_SECRET, { issuer: 'fresh-veges' });
    const admin = db.prepare('SELECT id,email FROM admins WHERE id=?').get(p.sub);
    if (!admin) return res.status(401).json({ error: 'Invalid session' });
    req.admin = admin;
    next();
  } catch {
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, path.join(ROOT, 'uploads')),
    filename: (req, file, cb) => cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase())
  }),
  limits: { fileSize: 4 * 1024 * 1024 },
  fileFilter: (req, file, cb) => cb(null, /^image\/(jpeg|png|webp)$/.test(file.mimetype))
});

app.post('/api/admin/login', loginLimiter, (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const admin = db.prepare('SELECT * FROM admins WHERE email=?').get(email);
  if (!admin || !bcrypt.compareSync(password, admin.password_hash)) {
    return res.status(401).json({ error: 'Email or password is incorrect' });
  }
  setAuthCookie(res, tokenFor(admin));
  res.json({ ok: true, email: admin.email });
});

app.post('/api/admin/logout', (req, res) => {
  res.clearCookie('fv_admin', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict'
  });
  res.json({ ok: true });
});

app.get('/api/admin/me', requireOwner, (req, res) => res.json({ email: req.admin.email }));

app.post('/api/admin/change-password', requireOwner, (req, res) => {
  const current = String(req.body.currentPassword || '');
  const next = String(req.body.newPassword || '');
  if (next.length < 12) return res.status(400).json({ error: 'New password must be at least 12 characters' });
  const row = db.prepare('SELECT password_hash FROM admins WHERE id=?').get(req.admin.id);
  if (!bcrypt.compareSync(current, row.password_hash)) {
    return res.status(400).json({ error: 'Current password is incorrect' });
  }
  db.prepare('UPDATE admins SET password_hash=? WHERE id=?').run(bcrypt.hashSync(next, 12), req.admin.id);
  res.clearCookie('fv_admin');
  res.json({ ok: true, message: 'Password changed. Log in again.' });
});

app.get('/api/products', (req, res) =>
  res.json(db.prepare('SELECT id,name,category,price,unit,image,description,stock FROM products WHERE active=1 ORDER BY name').all())
);

// Customer: Submit a vegetable request
app.post('/api/vegetable-requests', (req, res) => {
  try {
    const name = String(req.body.vegetableName || '').trim();
    const quantity = String(req.body.quantity || '').trim();

    if (!name || name.length > 80 || !quantity || quantity.length > 40) {
      return res.status(400).json({ error: 'Enter valid vegetable name and quantity' });
    }

    const token = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

    const result = db.prepare(
      'INSERT INTO vegetable_requests(token_hash,vegetable_name,quantity) VALUES(?,?,?)'
    ).run(tokenHash, name, quantity);

    res.status(201).json({
      ok: true,
      requestId: result.lastInsertRowid,
      token: token,
      message: 'Request sent to Fresh Veges!'
    });
  } catch (e) {
    res.status(500).json({ error: 'Could not submit request' });
  }
});

// Customer: Check vegetable request price
app.post('/api/vegetable-requests/check', (req, res) => {
  const id = Number(req.body.requestId);
  const token = String(req.body.token || '');

  if (!Number.isInteger(id) || !token) {
    return res.status(400).json({ error: 'Invalid request' });
  }

  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

  const request = db.prepare(
    'SELECT id,vegetable_name,quantity,status,total_price FROM vegetable_requests WHERE id=? AND token_hash=?'
  ).get(id, tokenHash);

  if (!request) return res.status(404).json({ error: 'Request not found' });

  res.json(request);
});

// Customer: Accept or reject the price
app.post('/api/vegetable-requests/decision', (req, res) => {
  const id = Number(req.body.requestId);
  const token = String(req.body.token || '');
  const decision = req.body.decision;

  if (!Number.isInteger(id) || !token || !['Accepted', 'Rejected'].includes(decision)) {
    return res.status(400).json({ error: 'Invalid request' });
  }

  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');

  const result = db.prepare(
    "UPDATE vegetable_requests SET status=? WHERE id=? AND token_hash=? AND status='Priced'"
  ).run(decision, id, tokenHash);

  if (!result.changes) {
    return res.status(400).json({ error: 'Price not available or request already processed' });
  }

  res.json({ ok: true, status: decision });
});

app.post('/api/orders', (req, res) => {
  try {
    const { customerName, phone, address, areaId, items } = req.body;
    if (!customerName || !/^\+?[0-9\s-]{10,15}$/.test(String(phone || '')) || !address || !Array.isArray(items) || !items.length) {
      return res.status(400).json({ error: 'Please provide valid contact, address and cart items' });
    }
    const area = db.prepare('SELECT * FROM areas WHERE id=? AND active=1').get(Number(areaId));
    if (!area) return res.status(400).json({ error: 'Please select a valid delivery area' });

    let subtotal = 0;
    const clean = [];
    for (const item of items) {
      const p = db.prepare('SELECT id,name,price,unit,stock FROM products WHERE id=? AND active=1').get(Number(item.productId));
      const qty = Number(item.quantity);
      if (!p || !Number.isFinite(qty) || qty <= 0 || qty > 100) {
        return res.status(400).json({ error: 'Invalid product or quantity' });
      }
      if (p.stock > 0 && qty > p.stock) {
        return res.status(400).json({ error: `Only ${p.stock} ${p.unit} available for ${p.name}` });
      }
      const line = p.price * qty;
      subtotal += line;
      clean.push({ productId: p.id, name: p.name, price: p.price, unit: p.unit, quantity: qty, lineTotal: line });
    }
    const total = subtotal + area.charge;
    const result = db.prepare(
      'INSERT INTO orders(customer_name,phone,address,area_id,items_json,subtotal,delivery_charge,total) VALUES(?,?,?,?,?,?,?,?)'
    ).run(
      String(customerName).slice(0, 100),
      String(phone).slice(0, 20),
      String(address).slice(0, 500),
      area.id,
      JSON.stringify(clean),
      subtotal,
      area.charge,
      total
    );
    res.status(201).json({ ok: true, orderId: result.lastInsertRowid, total });
  } catch (e) {
    res.status(500).json({ error: 'Could not place order' });
  }
});

app.post('/api/push/subscribe', (req, res) => {
  const s = req.body;
  if (!s || !s.endpoint || !s.keys) return res.status(400).json({ error: 'Invalid subscription' });
  db.prepare('INSERT OR IGNORE INTO push_subscriptions(subscription_json) VALUES(?)').run(JSON.stringify(s));
  res.json({ ok: true });
});

app.get('/api/push/public-key', (req, res) => res.json({ key: process.env.VAPID_PUBLIC_KEY || '' }));

// Protected Admin Routes
app.use('/api/admin', requireOwner);

// Admin: View customer vegetable requests
app.get('/api/admin/vegetable-requests', (req, res) => {
  const requests = db.prepare(
    'SELECT id,vegetable_name,quantity,status,total_price,created_at FROM vegetable_requests ORDER BY id DESC'
  ).all();
  res.json(requests);
});

// Admin: Set price for requested vegetable
app.put('/api/admin/vegetable-requests/:id/price', (req, res) => {
  const price = Number(req.body.totalPrice);
  if (!Number.isFinite(price) || price < 0) {
    return res.status(400).json({ error: 'Enter a valid price' });
  }
  const result = db.prepare(
    "UPDATE vegetable_requests SET total_price=?,status='Priced' WHERE id=? AND status='Pending'"
  ).run(price, Number(req.params.id));
  if (!result.changes) {
    return res.status(404).json({ error: 'Request not found or already priced' });
  }
  res.json({ ok: true, message: 'Price saved successfully' });
});

app.get('/api/admin/summary', (req, res) =>
  res.json({
    products: db.prepare('SELECT COUNT(*) n FROM products WHERE active=1').get().n,
    orders: db.prepare("SELECT COUNT(*) n FROM orders WHERE date(created_at)=date('now','localtime')").get().n,
    sales: db.prepare("SELECT COALESCE(SUM(total),0) n FROM orders WHERE date(created_at)=date('now','localtime') AND status!='Cancelled'").get().n,
    pending: db.prepare("SELECT COUNT(*) n FROM orders WHERE status='Pending'").get().n
  })
);

app.get('/api/admin/products', (req, res) => res.json(db.prepare('SELECT * FROM products ORDER BY id DESC').all()));

app.post('/api/admin/products', (req, res) => {
  const { name, category, price, unit, image, description, stock } = req.body;
  if (!name || !Number.isFinite(Number(price)) || Number(price) < 0) {
    return res.status(400).json({ error: 'Name and valid price are required' });
  }
  const r = db.prepare(
    'INSERT INTO products(name,category,price,unit,image,description,stock) VALUES(?,?,?,?,?,?,?)'
  ).run(name, category || 'Vegetables', Number(price), unit || 'kg', image || '', description || '', Number(stock) || 0);
  res.status(201).json({ id: r.lastInsertRowid });
});

app.put('/api/admin/products/:id', (req, res) => {
  const { name, category, price, unit, image, description, stock, active } = req.body;
  if (!name || !Number.isFinite(Number(price))) {
    return res.status(400).json({ error: 'Name and valid price are required' });
  }
  const r = db.prepare(
    'UPDATE products SET name=?,category=?,price=?,unit=?,image=?,description=?,stock=?,active=? WHERE id=?'
  ).run(name, category || 'Vegetables', Number(price), unit || 'kg', image || '', description || '', Number(stock) || 0, active === false ? 0 : 1, Number(req.params.id));
  res.json({ ok: r.changes > 0 });
});

app.delete('/api/admin/products/:id', (req, res) => {
  db.prepare('UPDATE products SET active=0 WHERE id=?').run(Number(req.params.id));
  res.json({ ok: true });
});

app.post('/api/admin/upload', upload.single('image'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Upload JPG, PNG or WebP image up to 4 MB' });
  res.json({ url: '/uploads/' + req.file.filename });
});

app.get('/api/admin/areas', (req, res) => res.json(db.prepare('SELECT * FROM areas ORDER BY name').all()));

app.post('/api/admin/areas', (req, res) => {
  const { name, charge } = req.body;
  if (!name || !Number.isFinite(Number(charge)) || Number(charge) < 0) {
    return res.status(400).json({ error: 'Area name and valid charge required' });
  }
  try {
    const r = db.prepare('INSERT INTO areas(name,charge) VALUES(?,?)').run(name, Number(charge));
    res.status(201).json({ id: r.lastInsertRowid });
  } catch {
    res.status(409).json({ error: 'Area already exists' });
  }
});

app.put('/api/admin/areas/:id', (req, res) => {
  const { name, charge, active } = req.body;
  if (!name || !Number.isFinite(Number(charge)) || Number(charge) < 0) {
    return res.status(400).json({ error: 'Valid name and charge required' });
  }
  db.prepare('UPDATE areas SET name=?,charge=?,active=? WHERE id=?').run(name, Number(charge), active === false ? 0 : 1, Number(req.params.id));
  res.json({ ok: true });
});

app.delete('/api/admin/areas/:id', (req, res) => {
  db.prepare('UPDATE areas SET active=0 WHERE id=?').run(Number(req.params.id));
  res.json({ ok: true });
});

app.get('/api/admin/orders', (req, res) =>
  res.json(
    db.prepare('SELECT o.*,a.name area_name FROM orders o LEFT JOIN areas a ON a.id=o.area_id ORDER BY o.id DESC LIMIT 300')
      .all()
      .map(o => ({ ...o, items: JSON.parse(o.items_json) }))
  )
);

app.put('/api/admin/orders/:id/status', (req, res) => {
  const allowed = ['Pending', 'Accepted', 'Packed', 'Out for delivery', 'Delivered', 'Cancelled'];
  if (!allowed.includes(req.body.status)) return res.status(400).json({ error: 'Invalid status' });
  db.prepare('UPDATE orders SET status=? WHERE id=?').run(req.body.status, Number(req.params.id));
  res.json({ ok: true });
});

app.get('/api/admin/settings', (req, res) => {
  const rows = db.prepare('SELECT key,value FROM settings').all();
  res.json(Object.fromEntries(rows.map(r => [r.key, r.value])));
});

app.put('/api/admin/settings', (req, res) => {
  const entries = Object.entries(req.body || {});
  const put = db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
  const tx = db.transaction(() => entries.forEach(([k, v]) => put.run(k, String(v))));
  tx();
  res.json({ ok: true });
});

app.post('/api/admin/notifications/test', (req, res) => {
  sendDailyReminders()
    .then(result => res.json(result))
    .catch(() => res.status(500).json({ error: 'Notification send failed' }));
});

async function sendDailyReminders() {
  if (!process.env.VAPID_PUBLIC_KEY || !process.env.VAPID_PRIVATE_KEY) {
    return { ok: false, error: 'VAPID keys are not configured' };
  }
  webpush.setVapidDetails(
    process.env.VAPID_SUBJECT || 'mailto:owner@example.com',
    process.env.VAPID_PUBLIC_KEY,
    process.env.VAPID_PRIVATE_KEY
  );
  const subs = db.prepare('SELECT id,subscription_json FROM push_subscriptions').all();
  let sent = 0, removed = 0;
  for (const s of subs) {
    try {
      await webpush.sendNotification(
        JSON.parse(s.subscription_json),
        JSON.stringify({
          title: 'Fresh Veges 🥬',
          body: db.prepare("SELECT value FROM settings WHERE key='reminderMessage'").get()?.value ||
            'Kal ki fresh sabzi order karna na bhoolein! Aaj hi apna order place karein.',
          url: '/'
        })
      );
      sent++;
    } catch (e) {
      if (e.statusCode === 404 || e.statusCode === 410) {
        db.prepare('DELETE FROM push_subscriptions WHERE id=?').run(s.id);
        removed++;
      }
    }
  }
  return { ok: true, sent, removed };
}

if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) {
  webpush.setVapidDetails(
    process.env.VAPID_SUBJECT || 'mailto:owner@example.com',
    process.env.VAPID_PUBLIC_KEY,
    process.env.VAPID_PRIVATE_KEY
  );
  cron.schedule(
    '0 19 * * *',
    () => sendDailyReminders().then(r => console.log('7 PM reminders:', r)),
    { timezone: process.env.TIME_ZONE || 'Asia/Kolkata' }
  );
}

app.get('/api/health', (req, res) => res.json({ ok: true, service: 'Fresh Veges' }));
app.get('/admin', (req, res) => res.sendFile(path.join(ROOT, 'public', 'admin.html')));
app.get('*', (req, res) => res.sendFile(path.join(ROOT, 'public', 'index.html')));

app.listen(PORT, () => console.log(`Fresh Veges running on http://localhost:${PORT}`));
