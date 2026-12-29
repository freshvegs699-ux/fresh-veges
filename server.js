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

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT = __dirname;

app.set('trust proxy', 1);

const DATA_DIR = path.join(ROOT, 'data');
const UPLOAD_DIR = path.join(ROOT, 'uploads');
const PUBLIC_DIR = path.join(ROOT, 'public');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  console.error('JWT_SECRET must be at least 32 characters.');
  process.exit(1);
}

const db = new Database(path.join(DATA_DIR, 'fresh-veges.db'));

db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS admins (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT DEFAULT '',
  price REAL NOT NULL DEFAULT 0,
  unit TEXT DEFAULT 'kg',
  image TEXT DEFAULT '',
  description TEXT DEFAULT '',
  active INTEGER DEFAULT 1,
  stock INTEGER DEFAULT 9999,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS areas (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  charge REAL NOT NULL DEFAULT 0,
  active INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  address TEXT NOT NULL,
  area_id INTEGER,
  items_json TEXT NOT NULL,
  subtotal REAL NOT NULL,
  delivery_charge REAL NOT NULL,
  total REAL NOT NULL,
  status TEXT DEFAULT 'Pending',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(area_id) REFERENCES areas(id)
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  subscription_json TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS vegetable_requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL,
  vegetable_name TEXT NOT NULL,
  quantity TEXT NOT NULL,
  status TEXT DEFAULT 'Pending',
  total_price REAL,
  order_id INTEGER,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);


// DATABASE MIGRATIONS

const orderColumns = db.prepare(
  'PRAGMA table_info(orders)'
).all().map(c => c.name);

if (!orderColumns.includes('payment_method')) {
  db.exec(
    "ALTER TABLE orders ADD COLUMN payment_method TEXT DEFAULT 'COD'"
  );
}

if (!orderColumns.includes('payment_status')) {
  db.exec(
    "ALTER TABLE orders ADD COLUMN payment_status TEXT DEFAULT 'Pending'"
  );
}


// CUSTOM REQUEST ORDER ID MIGRATION

const vegetableColumns = db.prepare(
  'PRAGMA table_info(vegetable_requests)'
).all().map(c => c.name);

if (!vegetableColumns.includes('order_id')) {
  db.exec(
    'ALTER TABLE vegetable_requests ADD COLUMN order_id INTEGER'
  );
}

db.exec(`
CREATE INDEX IF NOT EXISTS idx_vegetable_requests_token_hash
ON vegetable_requests(token_hash)
`);


// OWNER ACCOUNT

const ownerEmail = (process.env.OWNER_EMAIL || '')
  .trim()
  .toLowerCase();

const ownerPassword = process.env.OWNER_PASSWORD || '';

if (ownerEmail && ownerPassword) {

  const hash = bcrypt.hashSync(ownerPassword, 12);

  const existing = db.prepare(
    'SELECT id FROM admins WHERE email = ?'
  ).get(ownerEmail);

  if (existing) {

    db.prepare(
      'UPDATE admins SET password_hash = ? WHERE email = ?'
    ).run(hash, ownerEmail);

  } else {

    db.prepare(
      'INSERT INTO admins (email, password_hash) VALUES (?, ?)'
    ).run(ownerEmail, hash);

  }
}


// MIDDLEWARE

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(compression());

app.use(express.json({
  limit: '1mb'
}));

app.use(express.urlencoded({
  extended: true
}));

app.use(cookieParser());

app.use('/uploads', express.static(UPLOAD_DIR));

app.use(express.static(PUBLIC_DIR));


// LOGIN LIMITER

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false
});


// AUTHENTICATION

function tokenFor(admin) {

  return jwt.sign(
    {
      id: admin.id,
      email: admin.email
    },
    process.env.JWT_SECRET,
    {
      expiresIn: '7d'
    }
  );

}


function setAuthCookie(res, token) {

  res.cookie('freshVegesToken', token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000
  });

}


function requireOwner(req, res, next) {

  try {

    const token = req.cookies.freshVegesToken ||
      (req.headers.authorization || '')
        .replace(/^Bearer\s+/i, '');

    if (!token) {
      return res.status(401).json({
        ok: false,
        message: 'Login required'
      });
    }

    req.admin = jwt.verify(
      token,
      process.env.JWT_SECRET
    );

    next();

  } catch {

    return res.status(401).json({
      ok: false,
      message: 'Session expired'
    });

  }

}


// HASH CUSTOM REQUEST TOKEN

function hashRequestToken(token) {

  return crypto
    .createHash('sha256')
    .update(token)
    .digest('hex');

}


// IMAGE UPLOAD

const storage = multer.diskStorage({

  destination: (req, file, cb) => {
    cb(null, UPLOAD_DIR);
  },

  filename: (req, file, cb) => {

    const ext = path.extname(file.originalname).toLowerCase();

    cb(null, crypto.randomUUID() + ext);

  }

});


const upload = multer({

  storage,

  limits: {
    fileSize: 4 * 1024 * 1024
  },

  fileFilter: (req, file, cb) => {

    const allowed = [
      'image/jpeg',
      'image/png',
      'image/webp'
    ];

    cb(null, allowed.includes(file.mimetype));

  }

});


// ADMIN LOGIN

app.post('/api/admin/login', loginLimiter, (req, res) => {

  const body = req.body || {};

  const email = String(body.email || '')
    .trim()
    .toLowerCase();

  const password = String(body.password || '');

  const admin = db.prepare(
    'SELECT * FROM admins WHERE email = ?'
  ).get(email);

  if (!admin || !bcrypt.compareSync(password, admin.password_hash)) {

    return res.status(401).json({
      ok: false,
      message: 'Invalid email or password'
    });

  }

  setAuthCookie(res, tokenFor(admin));

  res.json({
    ok: true,
    message: 'Login successful'
  });

});


app.post('/api/admin/logout', (req, res) => {

  res.clearCookie('freshVegesToken', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax'
  });

  res.json({
    ok: true
  });

});


app.get('/api/admin/me', requireOwner, (req, res) => {

  res.json({
    ok: true,
    admin: req.admin
  });

});


app.post('/api/admin/change-password', requireOwner, (req, res) => {

  const body = req.body || {};

  const oldPassword = String(body.oldPassword || '');
  const newPassword = String(body.newPassword || '');

  if (newPassword.length < 8) {

    return res.status(400).json({
      ok: false,
      message: 'Password must be at least 8 characters'
    });

  }

  const admin = db.prepare(
    'SELECT * FROM admins WHERE id = ?'
  ).get(req.admin.id);

  if (!admin || !bcrypt.compareSync(oldPassword, admin.password_hash)) {

    return res.status(400).json({
      ok: false,
      message: 'Old password incorrect'
    });

  }

  const hash = bcrypt.hashSync(newPassword, 12);

  db.prepare(
    'UPDATE admins SET password_hash = ? WHERE id = ?'
  ).run(hash, req.admin.id);

  res.clearCookie('freshVegesToken', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax'
  });

  res.json({
    ok: true,
    message: 'Password changed. Please login again.'
  });

});


// PUBLIC PRODUCTS AND AREAS

app.get('/api/products', (req, res) => {

  const products = db.prepare(
    'SELECT * FROM products WHERE active = 1 ORDER BY id DESC'
  ).all();

  res.json(products);

});


app.get('/api/areas', (req, res) => {

  const areas = db.prepare(
    'SELECT id, name, charge FROM areas WHERE active = 1 ORDER BY name'
  ).all();

  res.json(areas);

});


// ==========================================
// CUSTOMER VEGETABLE REQUEST SYSTEM
// ==========================================


// CUSTOMER CREATES A VEGETABLE REQUEST

app.post('/api/vegetable-requests', (req, res) => {

  const body = req.body || {};

  const name = String(
    body.vegetableName || ''
  ).trim();

  const quantity = String(
    body.quantity || ''
  ).trim();

  if (
    !name ||
    !quantity ||
    name.length > 100 ||
    quantity.length > 50
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid request details'
    });

  }

  const token = crypto.randomBytes(32).toString('hex');

  const tokenHash = hashRequestToken(token);

  const result = db.prepare(`
    INSERT INTO vegetable_requests
    (token_hash, vegetable_name, quantity)
    VALUES (?, ?, ?)
  `).run(
    tokenHash,
    name,
    quantity
  );

  res.json({
    ok: true,
    requestId: result.lastInsertRowid,
    token
  });

});


// CUSTOMER CHECKS REQUEST STATUS AND PRICE

app.post('/api/vegetable-requests/check', (req, res) => {

  const token = String(
    (req.body || {}).token || ''
  ).trim();

  if (!token || token.length > 200) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid request token'
    });

  }

  const request = db.prepare(`
    SELECT
      id,
      vegetable_name,
      quantity,
      status,
      total_price,
      order_id
    FROM vegetable_requests
    WHERE token_hash = ?
  `).get(hashRequestToken(token));

  if (!request) {

    return res.status(404).json({
      ok: false,
      message: 'Request not found'
    });

  }

  res.json({
    ok: true,
    request
  });

});


// CUSTOMER ACCEPTS OR REJECTS ADMIN PRICE

app.post('/api/vegetable-requests/decision', (req, res) => {

  const body = req.body || {};

  const token = String(body.token || '').trim();

  const decision = String(body.decision || '');

  if (
    !token ||
    token.length > 200 ||
    !['Accepted', 'Rejected'].includes(decision)
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid request or decision'
    });

  }

  const tokenHash = hashRequestToken(token);

  const result = db.prepare(`
    UPDATE vegetable_requests
    SET status = ?
    WHERE token_hash = ?
      AND LOWER(TRIM(status)) = 'priced'
      AND total_price IS NOT NULL
  `).run(
    decision,
    tokenHash
  );

  if (!result.changes) {

    const current = db.prepare(
      'SELECT status FROM vegetable_requests WHERE token_hash = ?'
    ).get(tokenHash);

    return res.status(409).json({
      ok: false,
      status: current ? current.status : null,
      message: current
        ? `Request cannot be updated. Current status: ${current.status}`
        : 'Request not found'
    });

  }

  res.json({
    ok: true,
    status: decision
  });

});


// CUSTOMER DELETES VEGETABLE REQUEST
// Ordered requests cannot be deleted by customer.

app.post('/api/vegetable-requests/delete', (req, res) => {

  const token = String(
    (req.body || {}).token || ''
  ).trim();

  if (!token || token.length > 200) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid request token'
    });

  }

  const tokenHash = hashRequestToken(token);

  const result = db.prepare(`
    DELETE FROM vegetable_requests
    WHERE token_hash = ?
      AND LOWER(TRIM(status))
      IN ('pending', 'priced', 'accepted', 'rejected')
  `).run(tokenHash);

  if (!result.changes) {

    const current = db.prepare(`
      SELECT status
      FROM vegetable_requests
      WHERE token_hash = ?
    `).get(tokenHash);

    if (!current) {

      return res.status(404).json({
        ok: false,
        message: 'Request not found'
      });

    }

    return res.status(409).json({
      ok: false,
      status: current.status,
      message: String(current.status).toLowerCase() === 'ordered'
        ? 'This vegetable is already included in an order and cannot be deleted here.'
        : `Request cannot be deleted. Current status: ${current.status}`
    });

  }

  res.json({
    ok: true,
    message: 'Vegetable request deleted successfully'
  });

});


// ==========================================
// PLACE COD ORDER
// ==========================================

app.post('/api/orders', (req, res) => {

  try {

    const body = req.body || {};

    const customerName = String(
      body.customerName || ''
    ).trim();

    const phone = String(
      body.phone || ''
    ).replace(/[\s-]/g, '');

    const address = String(
      body.address || ''
    ).trim();

    const areaId = Number(body.areaId);

    const items = body.items;

    const customRequests = Array.isArray(body.customRequests)
      ? body.customRequests
      : [];


    // VALIDATE CUSTOMER DETAILS

    if (
      !customerName ||
      customerName.length > 100 ||
      !/^[6-9][0-9]{9}$/.test(phone) ||
      !address ||
      address.length > 500 ||
      !Number.isInteger(areaId) ||
      !Array.isArray(items) ||
      (items.length === 0 && customRequests.length === 0)
    ) {

      return res.status(400).json({
        ok: false,
        message: 'Please enter valid order details'
      });

    }


    if (
      items.length > 50 ||
      customRequests.length > 20
    ) {

      return res.status(400).json({
        ok: false,
        message: 'Too many items'
      });

    }


    // PAYMENT METHOD

    const paymentMethod = String(
      body.paymentMethod || 'COD'
    ).toUpperCase();

    if (paymentMethod !== 'COD') {

      return res.status(400).json({
        ok: false,
        message: 'Only Cash on Delivery is available right now'
      });

    }


    // CHECK DELIVERY AREA

    const area = db.prepare(
      'SELECT * FROM areas WHERE id = ? AND active = 1'
    ).get(areaId);

    if (!area) {

      return res.status(400).json({
        ok: false,
        message: 'Please select a valid delivery area'
      });

    }


    let subtotal = 0;

    const finalItems = [];


    // NORMAL CART PRODUCTS

    for (const item of items) {

      const productId = Number(
        item && item.productId
      );

      const quantity = Number(
        item && item.quantity
      );

      if (
        !Number.isInteger(productId) ||
        !Number.isInteger(quantity) ||
        quantity < 1 ||
        quantity > 1000
      ) {

        return res.status(400).json({
          ok: false,
          message: 'Invalid product quantity'
        });

      }

      const product = db.prepare(
        'SELECT * FROM products WHERE id = ? AND active = 1'
      ).get(productId);

      if (
        !product ||
        Number(product.stock) < quantity
      ) {

        return res.status(400).json({
          ok: false,
          message: 'Product unavailable or insufficient stock'
        });

      }

      const lineTotal =
        Number(product.price) * quantity;

      subtotal += lineTotal;

      finalItems.push({
        productId: product.id,
        name: product.name,
        price: Number(product.price),
        unit: product.unit,
        quantity,
        total: lineTotal
      });

    }


    // CUSTOM VEGETABLE REQUESTS

    const acceptedRequests = [];

    const usedRequestTokens = new Set();

    for (const requestData of customRequests) {

      if (
        !requestData ||
        typeof requestData !== 'object'
      ) {

        return res.status(400).json({
          ok: false,
          message: 'Invalid custom vegetable request'
        });

      }

      const token = String(
        requestData.token || ''
      ).trim();

      if (!token || token.length > 200) {

        return res.status(400).json({
          ok: false,
          message: 'Invalid custom vegetable request token'
        });

      }

      const tokenHash = hashRequestToken(token);


      // PREVENT DUPLICATE REQUESTS

      if (usedRequestTokens.has(tokenHash)) {

        return res.status(400).json({
          ok: false,
          message: 'Duplicate custom vegetable request'
        });

      }

      usedRequestTokens.add(tokenHash);


      // VERIFY REQUEST IN DATABASE

      const request = db.prepare(`
        SELECT
          id,
          vegetable_name,
          quantity,
          status,
          total_price,
          order_id
        FROM vegetable_requests
        WHERE token_hash = ?
      `).get(tokenHash);

      if (!request) {

        return res.status(404).json({
          ok: false,
          message: 'Custom vegetable request not found. Please send the request again.'
        });

      }


      // VERIFY REQUEST ID WHEN PROVIDED

      if (
        requestData.requestId !== undefined &&
        requestData.requestId !== null &&
        Number(requestData.requestId) !== request.id
      ) {

        return res.status(400).json({
          ok: false,
          message: 'Custom vegetable request ID does not match its token'
        });

      }


      const currentStatus = String(
        request.status || ''
      ).trim().toLowerCase();


      // PREVENT DUPLICATE ORDER

      if (currentStatus === 'ordered') {

        return res.status(409).json({
          ok: false,
          orderId: request.order_id || null,
          message: request.order_id
            ? `This vegetable request is already included in order #${request.order_id}. Check My Orders.`
            : 'This vegetable request has already been used in an order.'
        });

      }


      // ACCEPTED STATUS VERIFICATION

      if (currentStatus !== 'accepted') {

        return res.status(409).json({
          ok: false,
          currentStatus: request.status,
          message: `Custom vegetable request is not accepted. Current status: ${request.status}`
        });

      }


      // VERIFY PRICE

      if (
        request.total_price === null ||
        request.total_price === undefined ||
        !Number.isFinite(Number(request.total_price)) ||
        Number(request.total_price) < 0
      ) {

        return res.status(400).json({
          ok: false,
          message: 'Custom vegetable price is missing or invalid'
        });

      }


      subtotal += Number(request.total_price);

      finalItems.push({
        customRequestId: request.id,
        name: request.vegetable_name,
        quantity: request.quantity,
        total: Number(request.total_price)
      });

      acceptedRequests.push(request.id);

    }


    // DELIVERY CHARGE AND TOTAL

    const deliveryCharge = Number(area.charge);

    const total = subtotal + deliveryCharge;


    // CREATE ORDER TRANSACTION

    // Order saving and custom request status update
    // happen together in one database transaction.

    const createOrder = db.transaction(() => {

      const result = db.prepare(`
        INSERT INTO orders (
          customer_name,
          phone,
          address,
          area_id,
          items_json,
          subtotal,
          delivery_charge,
          total,
          status,
          payment_method,
          payment_status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Accepted', 'COD', 'Pending')
      `).run(
        customerName,
        phone,
        address,
        areaId,
        JSON.stringify(finalItems),
        subtotal,
        deliveryCharge,
        total
      );

      const orderId = Number(result.lastInsertRowid);


      // MARK CUSTOM REQUESTS AS ORDERED

      for (const requestId of acceptedRequests) {

        const updated = db.prepare(`
          UPDATE vegetable_requests
          SET status = 'Ordered',
              order_id = ?
          WHERE id = ?
            AND LOWER(TRIM(status)) = 'accepted'
            AND order_id IS NULL
        `).run(
          orderId,
          requestId
        );

        if (!updated.changes) {

          throw new Error(
            `Custom vegetable request ${requestId} was already used or changed`
          );

        }

      }

      return orderId;

    });


    const orderId = createOrder();

    res.json({
      ok: true,
      orderId,
      subtotal,
      deliveryCharge,
      total,
      status: 'Accepted',
      paymentMethod: 'COD',
      paymentStatus: 'Pending',
      message: 'Order confirmed. Pay cash on delivery.'
    });


  } catch (error) {

    console.error('Order error:', error);

    res.status(500).json({
      ok: false,
      message: 'Unable to place order. Please try again.'
    });

  }

});


// ==========================================
// CUSTOMER ORDER HISTORY LOOKUP
// ==========================================

const orderLookupLimiter = rateLimit({

  windowMs: 15 * 60 * 1000,

  limit: 20,

  standardHeaders: 'draft-7',

  legacyHeaders: false,

  message: {
    ok: false,
    message: 'Too many attempts. Please try again later.'
  }

});


app.post('/api/orders/lookup', orderLookupLimiter, (req, res) => {

  const body = req.body || {};

  const orderId = Number(body.orderId);

  const phone = String(
    body.phone || ''
  ).replace(/[\s-]/g, '');

  if (
    !Number.isInteger(orderId) ||
    orderId < 1 ||
    !/^[6-9][0-9]{9}$/.test(phone)
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Please enter a valid Order ID and 10 digit mobile number.'
    });

  }

  const order = db.prepare(`
    SELECT
      orders.*,
      areas.name AS area_name
    FROM orders
    LEFT JOIN areas ON areas.id = orders.area_id
    WHERE orders.id = ?
      AND orders.phone = ?
  `).get(orderId, phone);

  if (!order) {

    return res.status(404).json({
      ok: false,
      message: 'Order not found. Please check Order ID and mobile number.'
    });

  }

  let items = [];

  try {
    items = JSON.parse(order.items_json || '[]');
  } catch {
    items = [];
  }

  res.json({

    ok: true,

    order: {
      id: order.id,
      customer_name: order.customer_name,
      items,
      subtotal: order.subtotal,
      delivery_charge: order.delivery_charge,
      total: order.total,
      status: order.status,
      payment_method: order.payment_method,
      payment_status: order.payment_status,
      area_name: order.area_name,
      created_at: order.created_at
    }

  });

});


// PUSH NOTIFICATIONS

app.get('/api/push/public-key', (req, res) => {

  res.json({
    publicKey: process.env.VAPID_PUBLIC_KEY || ''
  });

});


app.post('/api/push/subscribe', (req, res) => {

  const subscription = req.body;

  if (
    !subscription ||
    !subscription.endpoint ||
    !subscription.keys
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid subscription'
    });

  }

  db.prepare(
    'INSERT INTO push_subscriptions (subscription_json) VALUES (?)'
  ).run(JSON.stringify(subscription));

  res.json({
    ok: true
  });

});


// ==========================================
// PROTECTED ADMIN ROUTES
// ==========================================

app.use('/api/admin', requireOwner);


// ADMIN VEGETABLE REQUESTS

app.get('/api/admin/vegetable-requests', (req, res) => {

  const rows = db.prepare(
    'SELECT * FROM vegetable_requests ORDER BY id DESC'
  ).all();

  res.json(rows);

});


// ADMIN SETS VEGETABLE PRICE

app.post('/api/admin/vegetable-requests/:id/price', (req, res) => {

  const id = Number(req.params.id);

  const price = Number(
    (req.body || {}).totalPrice
  );

  if (
    !Number.isInteger(id) ||
    id < 1 ||
    !Number.isFinite(price) ||
    price < 0
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid price'
    });

  }

  const result = db.prepare(`
    UPDATE vegetable_requests
    SET total_price = ?,
        status = 'Priced'
    WHERE id = ?
      AND LOWER(TRIM(status)) = 'pending'
  `).run(
    price,
    id
  );

  if (!result.changes) {

    return res.status(404).json({
      ok: false,
      message: 'Request not found or already processed'
    });

  }

  res.json({
    ok: true,
    status: 'Priced'
  });

});


// ADMIN SUMMARY

app.get('/api/admin/summary', (req, res) => {

  const products = db.prepare(
    'SELECT COUNT(*) AS count FROM products'
  ).get();

  const orders = db.prepare(
    'SELECT COUNT(*) AS count FROM orders'
  ).get();

  const pending = db.prepare(`
    SELECT COUNT(*) AS count
    FROM orders
    WHERE status IN ('Pending', 'Accepted')
  `).get();

  res.json({
    products: products.count,
    orders: orders.count,
    pendingOrders: pending.count
  });

});


// ADMIN PRODUCTS

app.get('/api/admin/products', (req, res) => {

  res.json(
    db.prepare(
      'SELECT * FROM products ORDER BY id DESC'
    ).all()
  );

});


app.post('/api/admin/products', (req, res) => {

  const body = req.body || {};

  const {
    name,
    category,
    price,
    unit,
    image,
    description,
    stock
  } = body;

  if (
    !String(name || '').trim() ||
    !Number.isFinite(Number(price)) ||
    Number(price) < 0
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid product details'
    });

  }

  const result = db.prepare(`
    INSERT INTO products (
      name,
      category,
      price,
      unit,
      image,
      description,
      stock
    )
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(
    String(name).trim(),
    category || '',
    Number(price),
    unit || 'kg',
    image || '',
    description || '',
    Math.max(0, Number(stock) || 0)
  );

  res.json({
    ok: true,
    id: result.lastInsertRowid
  });

});


app.put('/api/admin/products/:id', (req, res) => {

  const id = Number(req.params.id);

  const body = req.body || {};

  const {
    name,
    category,
    price,
    unit,
    image,
    description,
    active,
    stock
  } = body;

  if (
    !Number.isInteger(id) ||
    id < 1 ||
    !String(name || '').trim() ||
    !Number.isFinite(Number(price)) ||
    Number(price) < 0
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid product details'
    });

  }

  const result = db.prepare(`
    UPDATE products SET
      name = ?,
      category = ?,
      price = ?,
      unit = ?,
      image = ?,
      description = ?,
      active = ?,
      stock = ?
    WHERE id = ?
  `).run(
    String(name).trim(),
    category || '',
    Number(price),
    unit || 'kg',
    image || '',
    description || '',
    active === false || active === 0 ? 0 : 1,
    Math.max(0, Number(stock) || 0),
    id
  );

  res.json({
    ok: result.changes > 0
  });

});


app.delete('/api/admin/products/:id', (req, res) => {

  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid product ID'
    });

  }

  const result = db.prepare(
    'DELETE FROM products WHERE id = ?'
  ).run(id);

  res.json({
    ok: result.changes > 0
  });

});


// ADMIN IMAGE UPLOAD

app.post('/api/admin/upload', upload.single('image'), (req, res) => {

  if (!req.file) {

    return res.status(400).json({
      ok: false,
      message: 'Please upload a valid image'
    });

  }

  res.json({
    ok: true,
    url: '/uploads/' + req.file.filename
  });

});


// ==========================================
// DELIVERY AREAS
// ==========================================

app.get('/api/admin/areas', (req, res) => {

  res.json(
    db.prepare(
      'SELECT * FROM areas ORDER BY id DESC'
    ).all()
  );

});


app.post('/api/admin/areas', (req, res) => {

  const body = req.body || {};

  const name = String(body.name || '').trim();

  const charge = Number(body.charge);

  if (
    !name ||
    !Number.isFinite(charge) ||
    charge < 0
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid area details'
    });

  }

  const result = db.prepare(`
    INSERT INTO areas (name, charge)
    VALUES (?, ?)
  `).run(
    name,
    charge
  );

  res.json({
    ok: true,
    id: result.lastInsertRowid
  });

});


app.put('/api/admin/areas/:id', (req, res) => {

  const body = req.body || {};

  const name = String(body.name || '').trim();

  const charge = Number(body.charge);

  const active =
    body.active === false || body.active === 0
      ? 0
      : 1;

  if (
    !name ||
    !Number.isFinite(charge) ||
    charge < 0
  ) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid area details'
    });

  }

  const result = db.prepare(`
    UPDATE areas
    SET name = ?,
        charge = ?,
        active = ?
    WHERE id = ?
  `).run(
    name,
    charge,
    active,
    Number(req.params.id)
  );

  res.json({
    ok: result.changes > 0
  });

});


app.delete('/api/admin/areas/:id', (req, res) => {

  try {

    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {

      return res.status(400).json({
        ok: false,
        message: 'Invalid area ID'
      });

    }

    const result = db.prepare(
      'DELETE FROM areas WHERE id = ?'
    ).run(id);

    res.json({
      ok: result.changes > 0
    });

  } catch {

    res.status(400).json({
      ok: false,
      message: 'Area is used by existing orders and cannot be deleted'
    });

  }

});


// ==========================================
// ADMIN ORDERS
// ==========================================

app.get('/api/admin/orders', (req, res) => {

  const orders = db.prepare(`
    SELECT
      orders.*,
      areas.name AS area_name,

      CASE
        WHEN datetime(orders.created_at) <= datetime('now', '-48 hours')
        THEN 1
        ELSE 0
      END AS can_delete

    FROM orders

    LEFT JOIN areas
      ON areas.id = orders.area_id

    ORDER BY orders.id DESC
  `).all();


  res.json(orders.map(order => {

    let items = [];

    try {
      items = JSON.parse(order.items_json || '[]');
    } catch {
      items = [];
    }

    return {
      ...order,
      items,
      can_delete: Boolean(order.can_delete)
    };

  }));

});


// UPDATE ORDER STATUS

app.put('/api/admin/orders/:id/status', (req, res) => {

  const allowed = [
    'Pending',
    'Accepted',
    'Preparing',
    'Out for Delivery',
    'Delivered',
    'Cancelled'
  ];

  const status = String(
    (req.body || {}).status || ''
  );

  if (!allowed.includes(status)) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid order status'
    });

  }

  const result = db.prepare(
    'UPDATE orders SET status = ? WHERE id = ?'
  ).run(
    status,
    Number(req.params.id)
  );

  res.json({
    ok: result.changes > 0
  });

});


// UPDATE PAYMENT STATUS

app.put('/api/admin/orders/:id/payment', (req, res) => {

  const paymentStatus = String(
    (req.body || {}).paymentStatus || ''
  );

  if (!['Pending', 'Paid'].includes(paymentStatus)) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid payment status'
    });

  }

  const result = db.prepare(
    'UPDATE orders SET payment_status = ? WHERE id = ?'
  ).run(
    paymentStatus,
    Number(req.params.id)
  );

  res.json({
    ok: result.changes > 0
  });

});


// MANUAL ORDER DELETE
// Orders become eligible after 48 hours.
// They are NEVER deleted automatically.

app.delete('/api/admin/orders/:id', (req, res) => {

  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {

    return res.status(400).json({
      ok: false,
      message: 'Invalid order ID'
    });

  }

  const order = db.prepare(`
    SELECT
      id,

      CASE
        WHEN datetime(created_at) <= datetime('now', '-48 hours')
        THEN 1
        ELSE 0
      END AS can_delete

    FROM orders

    WHERE id = ?
  `).get(id);

  if (!order) {

    return res.status(404).json({
      ok: false,
      message: 'Order not found'
    });

  }

  if (!order.can_delete) {

    return res.status(403).json({
      ok: false,
      message: 'Order can only be deleted after 48 hours'
    });

  }

  db.prepare(
    'DELETE FROM orders WHERE id = ?'
  ).run(id);

  res.json({
    ok: true,
    message: 'Order deleted successfully'
  });

});


// ==========================================
// ADMIN SETTINGS
// ==========================================

app.get('/api/admin/settings', (req, res) => {

  const rows = db.prepare(
    'SELECT * FROM settings'
  ).all();

  const settings = {};

  for (const row of rows) {
    settings[row.key] = row.value;
  }

  res.json(settings);

});


app.put('/api/admin/settings', (req, res) => {

  const entries = Object.entries(req.body || {});

  const save = db.transaction(() => {

    for (const [key, value] of entries) {

      if (
        typeof key !== 'string' ||
        key.length > 100
      ) {
        continue;
      }

      db.prepare(`
        INSERT INTO settings (key, value)
        VALUES (?, ?)
        ON CONFLICT(key)
        DO UPDATE SET value = excluded.value
      `).run(
        key,
        String(value)
      );

    }

  });

  save();

  res.json({
    ok: true
  });

});


// HEALTH CHECK

app.get('/api/health', (req, res) => {

  res.json({
    ok: true,
    message: 'Fresh Veges server is running'
  });

});


// ADMIN PAGE

app.get('/admin', (req, res) => {

  res.sendFile(
    path.join(PUBLIC_DIR, 'admin.html')
  );

});


// MAIN WEBSITE
// Compatible with Express 4 and Express 5.
// Unknown API routes will not return index.html.

app.get(/^\/(?!api(?:\/|$)).*/, (req, res) => {

  res.sendFile(
    path.join(PUBLIC_DIR, 'index.html')
  );

});


// ERROR HANDLER

app.use((err, req, res, next) => {

  console.error('Server error:', err);

  res.status(500).json({
    ok: false,
    message: 'Something went wrong. Please try again.'
  });

});


// START SERVER

app.listen(PORT, () => {

  console.log(
    `Fresh Veges server running on port ${PORT}`
  );

});
