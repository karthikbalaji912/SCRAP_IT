/* ============================================================
   SCRAPIT — Express Backend (Upgraded & Hardened)
   ------------------------------------------------------------
   Improvements over baseline prototype:
     - Per-user data isolation on all business collections
     - Salted scrypt password hashing (auto-migrates legacy plaintext)
     - Expiring session tokens (backward-compatible with legacy tokens)
     - Atomic JSON file persistence (temp write + rename)
     - Decimal-safe BigInt arithmetic (no IEEE-754 drift)
     - Atomic purchase/sale/adjustment transactions + FIFO stock control
     - Idempotency key support to prevent duplicate submissions
     - Buyer & Supplier CRUD with transaction-derived aggregates
     - Material pricing configuration + genuine price history
     - Smart dashboard analytics & reconcilable report summaries
     - Deduplicated low-stock alerts & magic-byte upload validation
     - Mass-assignment protection & strict input validation
   Note: For multi-node/high-concurrency production deployment, migrate
   JSON persistence to Postgres/MongoDB behind HTTPS & rate limiting.
   ============================================================ */

'use strict';

const express = require('express');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const {
  CATEGORY_LIST,
  MATERIAL_DEFAULTS,
  normalizeUnit,
  isFinitePositive,
  isFiniteNonNegative,
  roundHalfUp,
  toPaise,
  fromPaise,
  normalizeQuantity,
  calculateLine,
  calculateBulk,
  resolveCategory,
  categoryMatches,
  formatDateDisplay,
  dateGroupLabel,
  validatePhone,
  isValidImageMagic,
} = require('./lib/domain');

/* ---------- Password hashing (Node built-in scrypt) ---------- */
function hashPassword(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(plain), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function isHashedPassword(value) {
  return typeof value === 'string' && value.startsWith('scrypt$') && value.split('$').length === 3;
}

function verifyPassword(plain, user) {
  if (!user) return false;
  const candidate = String(plain || '');
  if (user.passwordHash && isHashedPassword(user.passwordHash)) {
    const [, salt, storedHex] = user.passwordHash.split('$');
    const derived = crypto.scryptSync(candidate, salt, 64);
    const stored = Buffer.from(storedHex, 'hex');
    if (derived.length !== stored.length) return false;
    return crypto.timingSafeEqual(derived, stored);
  }
  if (typeof user.password === 'string') {
    const a = Buffer.from(candidate);
    const b = Buffer.from(user.password);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }
  return false;
}

/* ---------- Default seed ---------- */
function buildDefaultDB() {
  const now = Date.now();
  const nowIso = new Date(now).toISOString();
  return {
    users: [
      {
        id: 1,
        name: 'Aditya Kumar',
        role: 'Scrap Manager',
        accountType: 'individual',
        organizationName: '',
        email: 'admin@scrapit.com',
        passwordHash: hashPassword('scrapit123'),
        phone: '+91 98765 43210',
        business: 'Kumar Scrap Traders',
        gst: '33ABCDE1234F1Z5',
        address: '123, Green Street, Chennai, Tamil Nadu – 600001',
      },
    ],
    tokens: {},
    inventory: [
      { id: 'inv1', userId: 1, material: 'Aluminium', category: 'Non-Ferrous Metal', unit: 'kg', baseUnit: 'kg', quantity: 2, normalizedQty: 2, purchaseRate: null, purchaseCost: null, pricePerKg: 180, estimatedValue: 360, supplierId: null, supplierName: '', purchaseDate: '2026-05-12', notes: '', date: '12 May 2026', image: null, confidence: 94, source: 'seed', createdAt: nowIso, updatedAt: nowIso },
      { id: 'inv2', userId: 1, material: 'Copper', category: 'Non-Ferrous Metal', unit: 'kg', baseUnit: 'kg', quantity: 1.5, normalizedQty: 1.5, purchaseRate: null, purchaseCost: null, pricePerKg: 720, estimatedValue: 1080, supplierId: null, supplierName: '', purchaseDate: '2026-05-10', notes: '', date: '10 May 2026', image: null, confidence: 92, source: 'seed', createdAt: nowIso, updatedAt: nowIso },
      { id: 'inv3', userId: 1, material: 'Iron', category: 'Ferrous Metal', unit: 'kg', baseUnit: 'kg', quantity: 5, normalizedQty: 5, purchaseRate: null, purchaseCost: null, pricePerKg: 40, estimatedValue: 200, supplierId: null, supplierName: '', purchaseDate: '2026-05-08', notes: '', date: '08 May 2026', image: null, confidence: 90, source: 'seed', createdAt: nowIso, updatedAt: nowIso },
      { id: 'inv4', userId: 1, material: 'Plastic', category: 'Plastic', unit: 'kg', baseUnit: 'kg', quantity: 3, normalizedQty: 3, purchaseRate: null, purchaseCost: null, pricePerKg: 30, estimatedValue: 90, supplierId: null, supplierName: '', purchaseDate: '2026-05-07', notes: '', date: '07 May 2026', image: null, confidence: 91, source: 'seed', createdAt: nowIso, updatedAt: nowIso },
      { id: 'inv5', userId: 1, material: 'Paper', category: 'Paper', unit: 'kg', baseUnit: 'kg', quantity: 8, normalizedQty: 8, purchaseRate: null, purchaseCost: null, pricePerKg: 15, estimatedValue: 120, supplierId: null, supplierName: '', purchaseDate: '2026-05-05', notes: '', date: '05 May 2026', image: null, confidence: 89, source: 'seed', createdAt: nowIso, updatedAt: nowIso },
    ],
    transactions: [],
    calculations: [],
    suppliers: [],
    buyers: [
      { id: 'b1', userId: null, isDirectory: true, name: 'Green Scrap Traders', businessName: 'Green Scrap Traders', distance: '2.1 km away', address: 'Chennai', materials: ['Aluminium', 'Copper', 'Iron', 'Plastic'], rating: 4.5, reviews: 120, initials: 'GS', phone: '+919876543210', notes: 'Directory listing' },
      { id: 'b2', userId: null, isDirectory: true, name: 'Shree Ram Recyclers', businessName: 'Shree Ram Recyclers', distance: '3.4 km away', address: 'Chennai', materials: ['Iron', 'Plastic', 'Paper', 'E-Waste'], rating: 4.2, reviews: 98, initials: 'SR', phone: '+919876543211', notes: 'Directory listing' },
      { id: 'b3', userId: null, isDirectory: true, name: 'Eco Metal Buyers', businessName: 'Eco Metal Buyers', distance: '4.6 km away', address: 'Chennai', materials: ['Copper', 'Aluminium', 'Brass'], rating: 4.7, reviews: 150, initials: 'EM', phone: '+919876543212', notes: 'Directory listing' },
      { id: 'b4', userId: null, isDirectory: true, name: 'Bright Scrap Centre', businessName: 'Bright Scrap Centre', distance: '5.2 km away', address: 'Chennai', materials: ['All Metal', 'Plastic'], rating: 4.1, reviews: 75, initials: 'BS', phone: '+919876543213', notes: 'Directory listing' },
      { id: 'b5', userId: null, isDirectory: true, name: 'Metro Recyclers', businessName: 'Metro Recyclers', distance: '6.0 km away', address: 'Chennai', materials: ['Paper', 'Plastic', 'E-Waste'], rating: 4.4, reviews: 64, initials: 'MR', phone: '+919876543214', notes: 'Directory listing' },
      { id: 'b6', userId: null, isDirectory: true, name: 'Greenline Materials', businessName: 'Greenline Materials', distance: '7.2 km away', address: 'Chennai', materials: ['Metal', 'Industrial Scrap'], rating: 4.6, reviews: 88, initials: 'GL', phone: '+919876543215', notes: 'Directory listing' },
    ],
    pricing: [
      { material: 'Aluminium', category: 'Non-Ferrous Metal', pricePerKg: 180, unit: 'kg', source: 'configured', changePercent: null, trend: 'flat', updatedAt: nowIso },
      { material: 'Copper', category: 'Non-Ferrous Metal', pricePerKg: 720, unit: 'kg', source: 'configured', changePercent: null, trend: 'flat', updatedAt: nowIso },
      { material: 'Iron', category: 'Ferrous Metal', pricePerKg: 40, unit: 'kg', source: 'configured', changePercent: null, trend: 'flat', updatedAt: nowIso },
      { material: 'Brass', category: 'Non-Ferrous Metal', pricePerKg: 480, unit: 'kg', source: 'configured', changePercent: null, trend: 'flat', updatedAt: nowIso },
      { material: 'Plastic', category: 'Plastic', pricePerKg: 30, unit: 'kg', source: 'configured', changePercent: null, trend: 'flat', updatedAt: nowIso },
      { material: 'Paper', category: 'Paper', pricePerKg: 15, unit: 'kg', source: 'configured', changePercent: null, trend: 'flat', updatedAt: nowIso },
      { material: 'E-Waste', category: 'E-Waste', pricePerKg: 120, unit: 'kg', source: 'configured', changePercent: null, trend: 'flat', updatedAt: nowIso },
    ],
    userPricing: {},
    priceHistory: [],
    history: [
      { id: 'h1', userId: 1, type: 'scan', name: 'Aluminium', qty: 2, unit: 'kg', value: 360, group: 'Today', time: '09:45 AM', ts: now - 3600000 },
      { id: 'h2', userId: 1, type: 'inventory', name: 'Copper', qty: 1.5, unit: 'kg', value: 1080, group: 'Today', time: '08:30 AM', ts: now - 7200000 },
      { id: 'h3', userId: 1, type: 'scan', name: 'Plastic', qty: 1.5, unit: 'kg', value: 45, group: 'Yesterday', time: '06:20 PM', ts: now - 86400000 },
      { id: 'h4', userId: 1, type: 'transaction', name: 'Aluminium', qty: 2, unit: 'kg', value: 360, group: 'Today', time: '09:50 AM', ts: now - 3000000 },
    ],
    notifications: [
      { id: 'n1', userId: 1, title: 'Welcome to SCRAPIT', body: 'Your scrap workspace is ready. Configure low-stock thresholds in Settings.', icon: 'box', read: false, ts: now - 120000 },
    ],
    settings: [
      {
        userId: 1,
        notifications: { pushScan: true, priceAlerts: true, invReminder: true, lowStockAlerts: true, transactionAlerts: true },
        preferences: { language: 'English', currency: 'INR (₹)', unit: 'kg', theme: 'light' },
        lowStockThresholds: {},
        receipt: { prefix: 'SCR', footer: 'Thank you for trading with us.', taxLabel: '', taxPercent: 0 },
      },
    ],
    messages: [],
    uploads: [],
    organizations: {},
    idempotency: {},
    receiptSeq: {},
  };
}

function createApp(options = {}) {
  const baseDir = options.baseDir || __dirname;
  const DATA_DIR = options.dataDir || path.join(baseDir, 'data');
  const UPLOADS_DIR = options.uploadsDir || path.join(baseDir, 'uploads');
  const DB_FILE = options.dbFile || process.env.SCRAPIT_DB_FILE || path.join(DATA_DIR, 'database.json');

  if (!fs.existsSync(path.dirname(DB_FILE))) fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
  if (!fs.existsSync(UPLOADS_DIR)) fs.mkdirSync(UPLOADS_DIR, { recursive: true });

  function saveDB(db) {
    const tmp = `${DB_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, DB_FILE);
  }

  function migrateDB(parsed) {
    let changed = false;
    const defaults = buildDefaultDB();

    for (const key of Object.keys(defaults)) {
      if (!(key in parsed) || parsed[key] === null || parsed[key] === undefined) {
        parsed[key] = defaults[key];
        changed = true;
      }
    }

    // 1. Migrate legacy plaintext passwords -> scrypt hash (preserving exact credentials)
    for (const u of parsed.users) {
      if (!u.passwordHash && typeof u.password === 'string' && u.password.length > 0) {
        u.passwordHash = hashPassword(u.password);
        delete u.password;
        changed = true;
      }
      if (!u.accountType) {
        u.accountType = 'individual';
        changed = true;
      }
    }

    // 2. Scope legacy inventory records to userId 1 & enrich fields safely
    for (const item of parsed.inventory) {
      if (item.userId === undefined || item.userId === null) {
        item.userId = 1;
        changed = true;
      }
      if (!item.unit) {
        item.unit = 'kg';
        changed = true;
      }
      if (!item.baseUnit) {
        item.baseUnit = normalizeUnit(item.unit) === 'pcs' ? 'pcs' : 'kg';
        changed = true;
      }
      const norm = normalizeQuantity(item.quantity || 0, item.unit || 'kg');
      if (item.normalizedQty === undefined) {
        item.normalizedQty = norm.normalizedQuantity;
        changed = true;
      }
      const updatedCat = resolveCategory(item.material, item.category);
      if (item.category === 'Metal' || !item.category) {
        item.category = updatedCat;
        changed = true;
      }
      if (item.purchaseRate === undefined) {
        item.purchaseRate = null;
        item.purchaseCost = null;
        changed = true;
      }
      if (item.supplierId === undefined) {
        item.supplierId = null;
        item.supplierName = '';
        changed = true;
      }
      if (item.purchaseDate === undefined) {
        item.purchaseDate = '';
        changed = true;
      }
      if (item.notes === undefined) {
        item.notes = '';
        changed = true;
      }
      if (!item.createdAt) {
        item.createdAt = new Date().toISOString();
        changed = true;
      }
      if (!item.updatedAt) {
        item.updatedAt = item.createdAt;
        changed = true;
      }
      // Reconcile estimatedValue strictly with normalizedQty * pricePerKg
      if (isFiniteNonNegative(item.normalizedQty) && isFiniteNonNegative(item.pricePerKg)) {
        const expected = fromPaise(toPaise(item.normalizedQty * item.pricePerKg));
        if (Math.abs(Number(item.estimatedValue || 0) - expected) > 0.009) {
          item.estimatedValue = expected;
          changed = true;
        }
      }
    }

    // 3. Scope legacy history & notifications to userId 1
    for (const h of parsed.history) {
      if (h.userId === undefined || h.userId === null) {
        h.userId = 1;
        changed = true;
      }
      if (!h.unit) {
        h.unit = 'kg';
        changed = true;
      }
    }
    for (const n of parsed.notifications) {
      if (n.userId === undefined || n.userId === null) {
        n.userId = 1;
        changed = true;
      }
    }

    // 4. Mark legacy buyers as shared directory records
    for (const b of parsed.buyers) {
      if (b.isDirectory === undefined) {
        b.isDirectory = b.userId === undefined || b.userId === null;
        if (b.isDirectory) b.userId = null;
        changed = true;
      }
      if (b.businessName === undefined) {
        b.businessName = b.name || '';
        changed = true;
      }
      if (b.address === undefined) {
        b.address = b.distance ? 'Chennai' : '';
        changed = true;
      }
      if (b.notes === undefined) {
        b.notes = b.isDirectory ? 'Directory listing' : '';
        changed = true;
      }
    }

    // 5. Ensure pricing includes E-Waste and doesn't fabricate market change %
    const existingMaterials = new Set(parsed.pricing.map((p) => String(p.material).toLowerCase()));
    for (const def of defaults.pricing) {
      if (!existingMaterials.has(def.material.toLowerCase())) {
        parsed.pricing.push(def);
        changed = true;
      }
    }
    for (const p of parsed.pricing) {
      if (!p.category) {
        p.category = resolveCategory(p.material);
        changed = true;
      }
      if (!p.unit) {
        p.unit = 'kg';
        changed = true;
      }
      if (!p.source) {
        p.source = 'configured';
        // Remove fabricated baseline percentages when no history records exist
        const hasHistory = parsed.priceHistory.filter(
          (ph) => ph.material.toLowerCase() === p.material.toLowerCase()
        ).length >= 2;
        if (!hasHistory) {
          p.changePercent = null;
          p.trend = 'flat';
        }
        changed = true;
      }
    }

    // 6. Normalize settings
    for (const s of parsed.settings) {
      if (!s.notifications) s.notifications = {};
      if (s.notifications.lowStockAlerts === undefined) {
        s.notifications.lowStockAlerts = true;
        changed = true;
      }
      if (s.notifications.transactionAlerts === undefined) {
        s.notifications.transactionAlerts = true;
        changed = true;
      }
      if (!s.preferences) s.preferences = {};
      const unitNorm = normalizeUnit(s.preferences.unit || 'kg') || 'kg';
      if (s.preferences.unit !== unitNorm) {
        s.preferences.unit = unitNorm;
        changed = true;
      }
      if (!s.preferences.theme) {
        s.preferences.theme = 'light';
        changed = true;
      }
      if (!s.lowStockThresholds || typeof s.lowStockThresholds !== 'object') {
        s.lowStockThresholds = {};
        changed = true;
      }
      if (!s.receipt || typeof s.receipt !== 'object') {
        s.receipt = { prefix: 'SCR', footer: 'Thank you for trading with us.', taxLabel: '', taxPercent: 0 };
        changed = true;
      }
    }

    // 7. Upgrade legacy numeric tokens lazily to objects with 30-day expiry
    const now = Date.now();
    for (const [tok, val] of Object.entries(parsed.tokens)) {
      if (typeof val === 'number') {
        parsed.tokens[tok] = {
          userId: val,
          createdAt: now,
          expiresAt: now + 30 * 86400000,
        };
        changed = true;
      }
    }

    // 8. Prune old idempotency entries (> 7 days)
    const cutoff = now - 7 * 86400000;
    for (const [k, v] of Object.entries(parsed.idempotency || {})) {
      if (!v || (v.ts && v.ts < cutoff)) {
        delete parsed.idempotency[k];
        changed = true;
      }
    }

    if (changed) saveDB(parsed);
    return parsed;
  }

  function loadDB() {
    try {
      if (!fs.existsSync(DB_FILE)) {
        const fresh = buildDefaultDB();
        saveDB(fresh);
        return fresh;
      }
      const raw = fs.readFileSync(DB_FILE, 'utf-8');
      const parsed = JSON.parse(raw);
      return migrateDB(parsed);
    } catch (err) {
      console.error('[DB] Failed to load database file:', err.message);
      throw err;
    }
  }

  let DB = loadDB();

  /* ---------- Express app ---------- */
  const app = express();
  app.disable('x-powered-by');
  app.use(cors());
  app.use(express.json({ limit: '5mb' }));
  app.use(express.urlencoded({ extended: true, limit: '5mb' }));
  app.use('/uploads', express.static(UPLOADS_DIR, { dotfiles: 'ignore' }));
  if (fs.existsSync(path.join(baseDir, 'index.html'))) {
    app.use(express.static(baseDir, { index: 'index.html', dotfiles: 'ignore' }));
  }

  /* ---------- Login rate limiting (in-memory) ---------- */
  const loginAttempts = new Map();
  function checkRateLimit(key) {
    const now = Date.now();
    const rec = loginAttempts.get(key);
    if (!rec || rec.resetAt < now) {
      loginAttempts.set(key, { count: 1, resetAt: now + 60000 });
      return true;
    }
    rec.count += 1;
    return rec.count <= 25;
  }

  /* ---------- Multer uploads ---------- */
  const ALLOWED_EXT = new Set(['.jpg', '.jpeg', '.png', '.webp']);
  const ALLOWED_MIME = new Set(['image/jpeg', 'image/jpg', 'image/png', 'image/webp']);
  const storage = multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, UPLOADS_DIR),
    filename: (_req, file, cb) => {
      const rawExt = path.extname(file.originalname || '').toLowerCase();
      const ext = ALLOWED_EXT.has(rawExt) ? rawExt : '.jpg';
      const name = crypto.randomBytes(12).toString('hex') + ext;
      cb(null, name);
    },
  });

  const upload = multer({
    storage,
    limits: { fileSize: 10 * 1024 * 1024 },
    fileFilter: (_req, file, cb) => {
      if (!ALLOWED_MIME.has(String(file.mimetype || '').toLowerCase())) {
        return cb(new Error('Only JPG, PNG, or WEBP images are allowed.'));
      }
      cb(null, true);
    },
  });

  /* ---------- Helpers ---------- */
  function safeUser(u) {
    return {
      id: u.id,
      name: u.name,
      role: u.role || 'Scrap Manager',
      accountType: u.accountType || 'individual',
      organizationName: u.organizationName || '',
      email: u.email,
      phone: u.phone || '',
      business: u.business || '',
      gst: u.gst || '',
      address: u.address || '',
    };
  }

  function generateToken() {
    return crypto.randomBytes(24).toString('hex');
  }

  function getTokenString(req) {
    const auth = req.headers.authorization || '';
    const match = auth.match(/^Bearer\s+(.+)$/i);
    return match ? match[1].trim() : '';
  }

  function getSessionFromReq(req) {
    const token = getTokenString(req);
    if (!token) return null;
    const entry = DB.tokens[token];
    if (!entry) return null;
    const userId = typeof entry === 'number' ? entry : entry.userId;
    const expiresAt = typeof entry === 'object' ? Number(entry.expiresAt || 0) : 0;
    if (expiresAt && Date.now() > expiresAt) {
      delete DB.tokens[token];
      saveDB(DB);
      return null;
    }
    const user = DB.users.find((u) => u.id === userId);
    if (!user) return null;
    return { token, user, expiresAt: expiresAt || null };
  }

  function requireAuth(req, res, next) {
    const session = getSessionFromReq(req);
    if (!session) return res.status(401).json({ success: false, error: 'Session expired. Please sign in again.' });
    req.user = session.user;
    req.token = session.token;
    req.sessionExpiresAt = session.expiresAt;
    next();
  }

  function getUserSettings(userId) {
    let s = DB.settings.find((x) => Number(x.userId) === Number(userId));
    if (!s) {
      s = {
        userId: Number(userId),
        notifications: { pushScan: true, priceAlerts: true, invReminder: true, lowStockAlerts: true, transactionAlerts: true },
        preferences: { language: 'English', currency: 'INR (₹)', unit: 'kg', theme: 'light' },
        lowStockThresholds: {},
        receipt: { prefix: 'SCR', footer: 'Thank you for trading with us.', taxLabel: '', taxPercent: 0 },
      };
      DB.settings.push(s);
    }
    return s;
  }

  function addHistory(userId, entry) {
    const ts = Date.now();
    const time = new Date(ts).toLocaleTimeString('en-IN', { hour: '2-digit', minute: '2-digit' });
    DB.history.unshift({
      id: 'h' + ts + Math.random().toString(36).slice(2, 6),
      userId: Number(userId),
      group: dateGroupLabel(ts),
      time,
      ts,
      ...entry,
    });
    if (DB.history.length > 500) DB.history.length = 500;
  }

  function addNotification(userId, title, body, icon = 'scan', alertKey = null) {
    if (alertKey) {
      const existingUnread = DB.notifications.find(
        (n) => Number(n.userId) === Number(userId) && !n.read && n.alertKey === alertKey
      );
      if (existingUnread) return existingUnread;
    }
    const rec = {
      id: 'n' + Date.now() + Math.random().toString(36).slice(2, 6),
      userId: Number(userId),
      title,
      body,
      icon,
      read: false,
      ts: Date.now(),
      ...(alertKey ? { alertKey } : {}),
    };
    DB.notifications.unshift(rec);
    // Cap per user safely (keep latest 100 per user)
    const userNotifs = DB.notifications.filter((n) => Number(n.userId) === Number(userId));
    if (userNotifs.length > 100) {
      const removeIds = new Set(userNotifs.slice(100).map((n) => n.id));
      DB.notifications = DB.notifications.filter((n) => !removeIds.has(n.id));
    }
    return rec;
  }

  function getUserPricingMap(userId) {
    const map = new Map();
    for (const p of DB.pricing) {
      map.set(p.material.toLowerCase(), { ...p, source: p.source || 'configured' });
    }
    const overrides = (DB.userPricing && DB.userPricing[String(userId)]) || {};
    for (const [matKey, rec] of Object.entries(overrides)) {
      map.set(matKey.toLowerCase(), { ...rec });
    }
    return map;
  }

  function getUserPricingList(userId) {
    const map = getUserPricingMap(userId);
    const list = [];
    for (const item of map.values()) {
      const hist = DB.priceHistory
        .filter((h) => Number(h.userId) === Number(userId) && h.material.toLowerCase() === item.material.toLowerCase())
        .sort((a, b) => a.ts - b.ts);
      let changePercent = null;
      let trend = 'flat';
      let previousPricePerKg = null;
      if (hist.length >= 2) {
        const last = hist[hist.length - 1];
        const prev = hist[hist.length - 2];
        previousPricePerKg = prev.pricePerKg;
        if (prev.pricePerKg > 0) {
          changePercent = roundHalfUp(((last.pricePerKg - prev.pricePerKg) / prev.pricePerKg) * 100, 1);
          trend = changePercent > 0 ? 'up' : changePercent < 0 ? 'down' : 'flat';
        }
      }
      list.push({
        material: item.material,
        category: item.category || resolveCategory(item.material),
        pricePerKg: item.pricePerKg,
        unit: item.unit || 'kg',
        source: item.source || 'configured',
        previousPricePerKg,
        changePercent,
        trend,
        historyCount: hist.length,
        updatedAt: item.updatedAt,
      });
    }
    return list;
  }

  function getMaterialStockKg(userId, material, family = 'weight') {
    const targetMat = String(material || '').trim().toLowerCase();
    let total = 0;
    for (const it of DB.inventory) {
      if (Number(it.userId) !== Number(userId)) continue;
      if (String(it.material || '').trim().toLowerCase() !== targetMat) continue;
      const itemFamily = it.baseUnit === 'pcs' ? 'count' : 'weight';
      if (itemFamily !== family) continue;
      total += Number(it.normalizedQty || 0);
    }
    return roundHalfUp(total, 6);
  }

  function checkLowStockAlert(userId, material) {
    const settings = getUserSettings(userId);
    if (settings.notifications && settings.notifications.lowStockAlerts === false) return;
    const thresholds = settings.lowStockThresholds || {};
    const keyMatch = Object.keys(thresholds).find((k) => k.toLowerCase() === String(material).toLowerCase());
    if (!keyMatch) return;
    const threshold = Number(thresholds[keyMatch]);
    if (!isFinitePositive(threshold)) return;

    const currentKg = getMaterialStockKg(userId, material, 'weight');
    const alertKey = `low_stock:${String(material).toLowerCase()}`;
    if (currentKg < threshold) {
      addNotification(
        userId,
        `Low stock: ${material}`,
        `Current stock is ${roundHalfUp(currentKg, 2)} kg (below threshold of ${threshold} kg).`,
        'alert',
        alertKey
      );
    } else {
      // Auto-resolve unread low-stock alert once replenished
      DB.notifications = DB.notifications.map((n) =>
        Number(n.userId) === Number(userId) && n.alertKey === alertKey && !n.read
          ? { ...n, read: true, resolved: true }
          : n
      );
    }
  }

  function checkIdempotency(req, userId, scope) {
    const rawKey = req.headers['idempotency-key'] || (req.body && req.body.clientRequestId) || '';
    const key = String(rawKey).trim();
    if (!key) return null;
    const compound = `${userId}:${scope}:${key}`;
    return { compound, existing: DB.idempotency[compound] || null };
  }

  function saveIdempotency(compound, responsePayload) {
    if (!compound) return;
    DB.idempotency[compound] = { ts: Date.now(), response: responsePayload };
  }

  function nextReceiptNumber(userId) {
    const settings = getUserSettings(userId);
    const prefix = String((settings.receipt && settings.receipt.prefix) || 'SCR').replace(/[^A-Za-z0-9]/g, '').toUpperCase() || 'SCR';
    const d = new Date();
    const ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
    const seqKey = `${userId}:${ymd}`;
    const next = (Number(DB.receiptSeq[seqKey]) || 0) + 1;
    DB.receiptSeq[seqKey] = next;
    return `${prefix}-${ymd}-${String(next).padStart(4, '0')}`;
  }

  function enrichInventoryItem(item, pricingMap) {
    const normQty = Number(item.normalizedQty ?? item.quantity ?? 0);
    const rate = Number(item.pricePerKg || 0);
    const estimatedValue = fromPaise(toPaise(normQty * rate));
    const purchaseRate = item.purchaseRate !== null && item.purchaseRate !== undefined ? Number(item.purchaseRate) : null;
    const purchaseCost = purchaseRate !== null && Number.isFinite(purchaseRate)
      ? fromPaise(toPaise(normQty * purchaseRate))
      : null;
    const unrealizedGainLoss = purchaseCost !== null
      ? fromPaise(toPaise(estimatedValue) - toPaise(purchaseCost))
      : null;
    const priceEntry = pricingMap.get(String(item.material || '').toLowerCase());
    return {
      ...item,
      normalizedQty: roundHalfUp(normQty, 4),
      baseUnit: item.baseUnit || (normalizeUnit(item.unit) === 'pcs' ? 'pcs' : 'kg'),
      unit: item.unit || 'kg',
      pricePerKg: roundHalfUp(rate, 2),
      valuationRate: roundHalfUp(rate, 2),
      currentConfiguredRate: priceEntry ? priceEntry.pricePerKg : null,
      estimatedValue,
      purchaseRate: purchaseRate !== null ? roundHalfUp(purchaseRate, 2) : null,
      purchaseCost,
      unrealizedGainLoss,
    };
  }

  function parseDateBoundary(reqQuery) {
    const range = String(reqQuery.range || '').toLowerCase();
    const now = new Date();
    const startOfDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate(), 0, 0, 0, 0).getTime();
    const endOfDay = (d) => new Date(d.getFullYear(), d.getMonth(), d.getDate(), 23, 59, 59, 999).getTime();

    if (range === 'today') {
      return { fromTs: startOfDay(now), toTs: endOfDay(now), label: 'Today' };
    }
    if (range === '7d') {
      const from = new Date(now);
      from.setDate(now.getDate() - 6);
      return { fromTs: startOfDay(from), toTs: endOfDay(now), label: 'Last 7 days' };
    }
    if (range === '30d') {
      const from = new Date(now);
      from.setDate(now.getDate() - 29);
      return { fromTs: startOfDay(from), toTs: endOfDay(now), label: 'Last 30 days' };
    }
    if (range === 'this_month') {
      const from = new Date(now.getFullYear(), now.getMonth(), 1);
      return { fromTs: startOfDay(from), toTs: endOfDay(now), label: 'This month' };
    }
    if (range === 'prev_month') {
      const from = new Date(now.getFullYear(), now.getMonth() - 1, 1);
      const to = new Date(now.getFullYear(), now.getMonth(), 0);
      return { fromTs: startOfDay(from), toTs: endOfDay(to), label: 'Previous month' };
    }
    if (range === 'all') {
      return { fromTs: null, toTs: null, label: 'All time' };
    }

    const fromStr = reqQuery.from ? String(reqQuery.from) : '';
    const toStr = reqQuery.to ? String(reqQuery.to) : '';
    let fromTs = null;
    let toTs = null;
    if (fromStr) {
      const d = new Date(fromStr);
      if (!Number.isNaN(d.getTime())) fromTs = fromStr.length <= 10 ? startOfDay(d) : d.getTime();
    }
    if (toStr) {
      const d = new Date(toStr);
      if (!Number.isNaN(d.getTime())) toTs = toStr.length <= 10 ? endOfDay(d) : d.getTime();
    }
    const label = fromStr || toStr ? `${fromStr || 'Start'} to ${toStr || 'Now'}` : 'All time';
    return { fromTs, toTs, label };
  }

  function makeInitials(name) {
    const parts = String(name || '').trim().split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return 'ST';
  }

  /* ============================================================
     ROUTES
     ============================================================ */

  app.get('/api/health', (_req, res) => {
    res.json({
      success: true,
      status: 'ok',
      version: '2.0.0',
      time: new Date().toISOString(),
      capabilities: {
        demoScan: true,
        analysisType: 'deterministic_demo',
        externalMarketData: false,
      },
    });
  });

  /* ---------- AUTH ---------- */
  app.post('/api/auth/register', (req, res) => {
    const { name, email, phone, password, accountType, organizationName, rememberMe } = req.body || {};
    const cleanName = String(name || '').trim();
    const cleanEmail = String(email || '').trim().toLowerCase();
    const cleanPhone = String(phone || '').trim();
    const cleanAccountType = accountType === 'organization' ? 'organization' : 'individual';
    const cleanOrganizationName = String(organizationName || '').trim();

    if (cleanName.length < 2) {
      return res.status(400).json({ success: false, error: 'Full name must be at least 2 characters.' });
    }
    if (!/^\S+@\S+\.\S+$/.test(cleanEmail)) {
      return res.status(400).json({ success: false, error: 'Enter a valid email address.' });
    }
    if (!validatePhone(cleanPhone)) {
      return res.status(400).json({ success: false, error: 'Enter a valid phone number.' });
    }
    if (String(password || '').length < 6) {
      return res.status(400).json({ success: false, error: 'Password must be at least 6 characters.' });
    }
    if (cleanAccountType === 'organization' && cleanOrganizationName.length < 2) {
      return res.status(400).json({ success: false, error: 'Organization name is required.' });
    }
    if (DB.users.some((u) => String(u.email || '').toLowerCase() === cleanEmail)) {
      return res.status(409).json({ success: false, error: 'An account with this email already exists.' });
    }

    const id = DB.users.reduce((max, u) => Math.max(max, Number(u.id) || 0), 0) + 1;
    const user = {
      id,
      name: cleanName,
      role: cleanAccountType === 'organization' ? 'Organization Admin' : 'Scrap Manager',
      accountType: cleanAccountType,
      organizationName: cleanAccountType === 'organization' ? cleanOrganizationName : '',
      email: cleanEmail,
      passwordHash: hashPassword(String(password)),
      phone: cleanPhone,
      business: cleanAccountType === 'organization' ? cleanOrganizationName : '',
      gst: '',
      address: '',
    };

    DB.users.push(user);
    getUserSettings(id);

    const token = generateToken();
    const ttl = rememberMe === false ? 86400000 : 30 * 86400000;
    const now = Date.now();
    DB.tokens[token] = { userId: id, createdAt: now, expiresAt: now + ttl };
    saveDB(DB);

    res.status(201).json({
      success: true,
      token,
      expiresAt: now + ttl,
      user: safeUser(user),
    });
  });

  app.post('/api/auth/login', (req, res) => {
    const { email, password, rememberMe } = req.body || {};
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail || !password) {
      return res.status(400).json({ success: false, error: 'Email and password are required.' });
    }
    if (!checkRateLimit(`${req.ip}:${cleanEmail}`)) {
      return res.status(429).json({ success: false, error: 'Too many login attempts. Please wait a minute.' });
    }
    const user = DB.users.find((u) => String(u.email || '').toLowerCase() === cleanEmail);
    if (!user || !verifyPassword(password, user)) {
      return res.status(401).json({ success: false, error: 'Invalid email or password.' });
    }

    // Upgrade legacy plaintext if somehow present
    if (!user.passwordHash) {
      user.passwordHash = hashPassword(password);
      delete user.password;
    }

    const token = generateToken();
    const ttl = rememberMe === false ? 86400000 : 30 * 86400000;
    const now = Date.now();
    DB.tokens[token] = { userId: user.id, createdAt: now, expiresAt: now + ttl };
    user.lastLoginAt = new Date(now).toISOString();
    saveDB(DB);

    res.json({
      success: true,
      token,
      expiresAt: now + ttl,
      user: safeUser(user),
    });
  });

  app.get('/api/auth/me', requireAuth, (req, res) => {
    res.json({
      success: true,
      user: {
        ...safeUser(req.user),
        lastLoginAt: req.user.lastLoginAt || null,
      },
      session: {
        expiresAt: req.sessionExpiresAt,
      },
    });
  });

  app.put('/api/auth/profile', requireAuth, (req, res) => {
    const { name, phone, business, gst, address, role } = req.body || {};
    if (name !== undefined) {
      const cleanName = String(name).trim();
      if (cleanName.length < 2) return res.status(400).json({ success: false, error: 'Name must be at least 2 characters.' });
      req.user.name = cleanName.slice(0, 120);
    }
    if (phone !== undefined) {
      const cleanPhone = String(phone).trim();
      if (!validatePhone(cleanPhone)) return res.status(400).json({ success: false, error: 'Enter a valid phone number.' });
      req.user.phone = cleanPhone.slice(0, 30);
    }
    if (business !== undefined) req.user.business = String(business).trim().slice(0, 150);
    if (gst !== undefined) req.user.gst = String(gst).trim().toUpperCase().slice(0, 32);
    if (address !== undefined) req.user.address = String(address).trim().slice(0, 300);
    if (role !== undefined && String(role).trim()) req.user.role = String(role).trim().slice(0, 60);
    saveDB(DB);
    res.json({ success: true, user: safeUser(req.user) });
  });

  app.post('/api/auth/change-password', requireAuth, (req, res) => {
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !verifyPassword(currentPassword, req.user)) {
      return res.status(400).json({ success: false, error: 'Current password is incorrect.' });
    }
    if (String(newPassword || '').length < 6) {
      return res.status(400).json({ success: false, error: 'New password must be at least 6 characters.' });
    }
    req.user.passwordHash = hashPassword(String(newPassword));
    delete req.user.password;
    // Revoke other active tokens for this user
    for (const [tok, entry] of Object.entries(DB.tokens)) {
      const uid = typeof entry === 'number' ? entry : entry.userId;
      if (uid === req.user.id && tok !== req.token) {
        delete DB.tokens[tok];
      }
    }
    saveDB(DB);
    res.json({ success: true });
  });

  app.post('/api/auth/logout', (req, res) => {
    const token = getTokenString(req);
    if (token && DB.tokens[token]) {
      delete DB.tokens[token];
      saveDB(DB);
    }
    res.json({ success: true });
  });

  /* ---------- UPLOADS ---------- */
  app.post('/api/uploads', requireAuth, upload.single('image'), (req, res) => {
    if (!req.file) return res.status(400).json({ success: false, error: 'No image file uploaded.' });
    const ext = path.extname(req.file.filename).toLowerCase();
    if (!isValidImageMagic(req.file.path, ext)) {
      try { fs.unlinkSync(req.file.path); } catch { /* ignore */ }
      return res.status(400).json({ success: false, error: 'Uploaded file is not a valid JPG, PNG, or WEBP image.' });
    }
    const rec = {
      id: 'u' + Date.now(),
      userId: req.user.id,
      filename: req.file.filename,
      originalName: String(req.file.originalname || '').slice(0, 120),
      mimetype: req.file.mimetype,
      size: req.file.size,
      url: '/uploads/' + req.file.filename,
      ts: Date.now(),
    };
    DB.uploads.unshift(rec);
    if (DB.uploads.length > 200) DB.uploads.length = 200;
    saveDB(DB);
    res.json({ success: true, file: rec });
  });

  /* ---------- DEMO SCAN ANALYZE ---------- */
  app.post('/api/scan/analyze', requireAuth, (req, res) => {
    const { imageUrl, filename } = req.body || {};
    const pricingMap = getUserPricingMap(req.user.id);
    const keys = Object.keys(MATERIAL_DEFAULTS);
    const seed = String(filename || imageUrl || Date.now());
    let h = 0;
    for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) % 9973;
    const material = keys[h % keys.length];
    const meta = MATERIAL_DEFAULTS[material];
    const priceEntry = pricingMap.get(material.toLowerCase());
    const pricePerKg = priceEntry ? Number(priceEntry.pricePerKg) : meta.price;
    const quantity = roundHalfUp(0.8 + ((h % 42) / 10), 1);
    const calc = calculateLine({ quantity, unit: 'kg', ratePerBaseUnit: pricePerKg });

    addHistory(req.user.id, {
      type: 'scan',
      name: material,
      qty: quantity,
      unit: 'kg',
      value: calc.netAmount,
      note: 'Rule-based demo scan',
    });

    const settings = getUserSettings(req.user.id);
    if (!settings.notifications || settings.notifications.pushScan !== false) {
      addNotification(
        req.user.id,
        'Demo scan completed',
        `Suggested ${material} (${quantity} kg). Please review before saving.`,
        'scan'
      );
    }
    saveDB(DB);

    res.json({
      success: true,
      demo: true,
      analysisType: 'deterministic_demo',
      result: {
        material,
        category: meta.category,
        confidence: null, // Do not fabricate AI confidence scores
        demo: true,
        analysisType: 'deterministic_demo',
        note: 'Deterministic demo classification based on filename hash. Live AI vision model is not configured on this server.',
        quantity,
        unit: 'kg',
        pricePerKg,
        estimatedValue: calc.netAmount,
        imageUrl: imageUrl ? String(imageUrl) : null,
        date: formatDateDisplay(new Date()),
      },
    });
  });

  /* ---------- INVENTORY ---------- */
  app.get('/api/inventory', requireAuth, (req, res) => {
    const pricingMap = getUserPricingMap(req.user.id);
    const { category, q, sort, minQty, maxQty, minValue, maxValue } = req.query;

    let list = DB.inventory
      .filter((i) => Number(i.userId) === req.user.id)
      .map((i) => enrichInventoryItem(i, pricingMap));

    if (category && category !== 'All') {
      list = list.filter((it) => categoryMatches(it.category, String(category)));
    }
    if (q) {
      const needle = String(q).trim().toLowerCase();
      list = list.filter(
        (it) =>
          String(it.material || '').toLowerCase().includes(needle) ||
          String(it.category || '').toLowerCase().includes(needle) ||
          String(it.id || '').toLowerCase().includes(needle) ||
          String(it.supplierName || '').toLowerCase().includes(needle) ||
          String(it.notes || '').toLowerCase().includes(needle)
      );
    }
    if (minQty !== undefined && minQty !== '' && Number.isFinite(Number(minQty))) {
      list = list.filter((it) => it.normalizedQty >= Number(minQty));
    }
    if (maxQty !== undefined && maxQty !== '' && Number.isFinite(Number(maxQty))) {
      list = list.filter((it) => it.normalizedQty <= Number(maxQty));
    }
    if (minValue !== undefined && minValue !== '' && Number.isFinite(Number(minValue))) {
      list = list.filter((it) => it.estimatedValue >= Number(minValue));
    }
    if (maxValue !== undefined && maxValue !== '' && Number.isFinite(Number(maxValue))) {
      list = list.filter((it) => it.estimatedValue <= Number(maxValue));
    }

    switch (String(sort || 'newest')) {
      case 'oldest':
        list.sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime());
        break;
      case 'value_desc':
        list.sort((a, b) => b.estimatedValue - a.estimatedValue);
        break;
      case 'value_asc':
        list.sort((a, b) => a.estimatedValue - b.estimatedValue);
        break;
      case 'name_asc':
        list.sort((a, b) => String(a.material).localeCompare(String(b.material)));
        break;
      case 'name_desc':
        list.sort((a, b) => String(b.material).localeCompare(String(a.material)));
        break;
      case 'qty_desc':
        list.sort((a, b) => b.normalizedQty - a.normalizedQty);
        break;
      default:
        list.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    }

    let totalValuePaise = 0;
    let totalPurchasePaise = 0;
    let purchaseCount = 0;
    let totalWeightKg = 0;
    let totalPieces = 0;
    for (const it of list) {
      totalValuePaise += toPaise(it.estimatedValue);
      if (it.purchaseCost !== null) {
        totalPurchasePaise += toPaise(it.purchaseCost);
        purchaseCount += 1;
      }
      if (it.baseUnit === 'pcs') totalPieces += it.normalizedQty;
      else totalWeightKg += it.normalizedQty;
    }

    res.json({
      success: true,
      inventory: list,
      summary: {
        count: list.length,
        totalWeightKg: roundHalfUp(totalWeightKg, 4),
        totalPieces: roundHalfUp(totalPieces, 2),
        totalEstimatedValue: fromPaise(totalValuePaise),
        totalPurchaseCost: purchaseCount > 0 ? fromPaise(totalPurchasePaise) : null,
      },
    });
  });

  app.post('/api/inventory', requireAuth, (req, res) => {
    const idem = checkIdempotency(req, req.user.id, 'inventory_create');
    if (idem && idem.existing) return res.json({ ...idem.existing.response, duplicate: true });

    const {
      material, category, quantity, unit = 'kg',
      pricePerKg, valuationRate, purchaseRate,
      supplierId, supplierName, purchaseDate, notes,
      image, confidence, source,
    } = req.body || {};

    const cleanMaterial = String(material || '').trim();
    const rate = valuationRate !== undefined ? Number(valuationRate) : Number(pricePerKg);
    const normUnit = normalizeUnit(unit);

    if (!cleanMaterial || cleanMaterial.length > 80) {
      return res.status(400).json({ success: false, error: 'Material name is required.' });
    }
    if (!normUnit) {
      return res.status(400).json({ success: false, error: 'Unsupported unit. Use g, kg, t, or pcs.' });
    }
    if (!isFinitePositive(quantity)) {
      return res.status(400).json({ success: false, error: 'Quantity must be a positive number.' });
    }
    if (!isFinitePositive(rate)) {
      return res.status(400).json({ success: false, error: 'Valuation rate must be a positive number.' });
    }
    let cleanPurchaseRate = null;
    if (purchaseRate !== undefined && purchaseRate !== null && purchaseRate !== '') {
      if (!isFiniteNonNegative(purchaseRate)) {
        return res.status(400).json({ success: false, error: 'Purchase rate must be zero or greater.' });
      }
      cleanPurchaseRate = roundHalfUp(Number(purchaseRate), 2);
    }

    const line = calculateLine({ quantity: Number(quantity), unit: normUnit, ratePerBaseUnit: rate });
    const nowIso = new Date().toISOString();
    let resolvedSupplierName = String(supplierName || '').trim().slice(0, 120);
    let resolvedSupplierId = supplierId ? String(supplierId) : null;
    if (resolvedSupplierId) {
      const sup = DB.suppliers.find((s) => s.id === resolvedSupplierId && Number(s.userId) === req.user.id);
      if (!sup) return res.status(404).json({ success: false, error: 'Supplier not found.' });
      if (!resolvedSupplierName) resolvedSupplierName = sup.name;
    }

    const item = {
      id: 'inv' + Date.now() + Math.random().toString(36).slice(2, 6),
      userId: req.user.id,
      material: cleanMaterial,
      category: resolveCategory(cleanMaterial, category),
      unit: line.unit,
      baseUnit: line.baseUnit,
      quantity: line.originalQuantity,
      normalizedQty: line.normalizedQuantity,
      pricePerKg: line.ratePerBaseUnit,
      estimatedValue: line.grossAmount,
      purchaseRate: cleanPurchaseRate,
      purchaseCost: cleanPurchaseRate !== null ? fromPaise(toPaise(line.normalizedQuantity * cleanPurchaseRate)) : null,
      supplierId: resolvedSupplierId,
      supplierName: resolvedSupplierName,
      purchaseDate: purchaseDate ? String(purchaseDate).slice(0, 30) : nowIso.slice(0, 10),
      notes: String(notes || '').trim().slice(0, 400),
      date: formatDateDisplay(nowIso),
      image: image ? String(image) : null,
      confidence: Number.isFinite(Number(confidence)) && confidence !== null ? Number(confidence) : null,
      source: source === 'scan' ? 'scan' : 'manual',
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    DB.inventory.unshift(item);
    addHistory(req.user.id, {
      type: 'inventory',
      name: item.material,
      qty: item.normalizedQty,
      unit: item.baseUnit,
      value: item.estimatedValue,
      note: 'Added to inventory',
    });
    addNotification(
      req.user.id,
      'Inventory updated',
      `${item.material} added (${item.quantity} ${item.unit}).`,
      'box'
    );
    checkLowStockAlert(req.user.id, item.material);

    const payload = { success: true, item: enrichInventoryItem(item, getUserPricingMap(req.user.id)) };
    saveIdempotency(idem && idem.compound, payload);
    saveDB(DB);
    res.status(201).json(payload);
  });

  app.put('/api/inventory/:id', requireAuth, (req, res) => {
    const idx = DB.inventory.findIndex((i) => i.id === req.params.id && Number(i.userId) === req.user.id);
    if (idx === -1) return res.status(404).json({ success: false, error: 'Inventory item not found.' });

    const item = DB.inventory[idx];
    const {
      material, category, quantity, unit,
      pricePerKg, valuationRate, purchaseRate,
      supplierId, supplierName, purchaseDate, notes,
    } = req.body || {};

    const nextMaterial = material !== undefined ? String(material).trim() : item.material;
    if (!nextMaterial || nextMaterial.length > 80) {
      return res.status(400).json({ success: false, error: 'Material name is required.' });
    }
    const nextUnit = unit !== undefined ? normalizeUnit(unit) : (item.unit || 'kg');
    if (!nextUnit) return res.status(400).json({ success: false, error: 'Unsupported unit.' });

    const nextQty = quantity !== undefined ? Number(quantity) : Number(item.quantity);
    if (!isFinitePositive(nextQty)) {
      return res.status(400).json({ success: false, error: 'Quantity must be a positive number.' });
    }
    const rawRate = valuationRate !== undefined ? valuationRate : (pricePerKg !== undefined ? pricePerKg : item.pricePerKg);
    const nextRate = Number(rawRate);
    if (!isFinitePositive(nextRate)) {
      return res.status(400).json({ success: false, error: 'Rate must be a positive number.' });
    }

    let nextPurchaseRate = item.purchaseRate;
    if (purchaseRate !== undefined) {
      if (purchaseRate === null || purchaseRate === '') {
        nextPurchaseRate = null;
      } else if (!isFiniteNonNegative(purchaseRate)) {
        return res.status(400).json({ success: false, error: 'Purchase rate must be zero or greater.' });
      } else {
        nextPurchaseRate = roundHalfUp(Number(purchaseRate), 2);
      }
    }

    const line = calculateLine({ quantity: nextQty, unit: nextUnit, ratePerBaseUnit: nextRate });
    const oldMaterial = item.material;
    const nowIso = new Date().toISOString();

    item.material = nextMaterial;
    item.category = resolveCategory(nextMaterial, category !== undefined ? category : item.category);
    item.unit = line.unit;
    item.baseUnit = line.baseUnit;
    item.quantity = line.originalQuantity;
    item.normalizedQty = line.normalizedQuantity;
    item.pricePerKg = line.ratePerBaseUnit;
    item.estimatedValue = line.grossAmount;
    item.purchaseRate = nextPurchaseRate;
    item.purchaseCost = nextPurchaseRate !== null ? fromPaise(toPaise(line.normalizedQuantity * nextPurchaseRate)) : null;
    if (supplierId !== undefined) {
      if (supplierId === null || supplierId === '') {
        item.supplierId = null;
      } else {
        const sup = DB.suppliers.find((s) => s.id === String(supplierId) && Number(s.userId) === req.user.id);
        if (!sup) return res.status(404).json({ success: false, error: 'Supplier not found.' });
        item.supplierId = sup.id;
        if (supplierName === undefined) item.supplierName = sup.name;
      }
    }
    if (supplierName !== undefined) item.supplierName = String(supplierName || '').trim().slice(0, 120);
    if (purchaseDate !== undefined) item.purchaseDate = String(purchaseDate || '').slice(0, 30);
    if (notes !== undefined) item.notes = String(notes || '').trim().slice(0, 400);
    item.updatedAt = nowIso;

    addHistory(req.user.id, {
      type: 'inventory',
      name: item.material,
      qty: item.normalizedQty,
      unit: item.baseUnit,
      value: item.estimatedValue,
      note: 'Updated inventory item',
    });
    checkLowStockAlert(req.user.id, oldMaterial);
    if (oldMaterial.toLowerCase() !== item.material.toLowerCase()) {
      checkLowStockAlert(req.user.id, item.material);
    }
    saveDB(DB);
    res.json({ success: true, item: enrichInventoryItem(item, getUserPricingMap(req.user.id)) });
  });

  app.delete('/api/inventory/:id', requireAuth, (req, res) => {
    const idx = DB.inventory.findIndex((i) => i.id === req.params.id && Number(i.userId) === req.user.id);
    if (idx === -1) return res.status(404).json({ success: false, error: 'Inventory item not found.' });
    const [removed] = DB.inventory.splice(idx, 1);
    addHistory(req.user.id, {
      type: 'inventory',
      name: removed.material,
      qty: -Number(removed.normalizedQty ?? removed.quantity),
      unit: removed.baseUnit || 'kg',
      value: -Number(removed.estimatedValue || 0),
      note: 'Removed from inventory',
    });
    checkLowStockAlert(req.user.id, removed.material);
    saveDB(DB);
    res.json({ success: true, removed });
  });

  /* ---------- PRICING & PRICE HISTORY ---------- */
  app.get('/api/pricing', requireAuth, (req, res) => {
    res.json({
      success: true,
      source: 'configured',
      externalMarketData: false,
      pricing: getUserPricingList(req.user.id),
      updatedAt: new Date().toISOString(),
    });
  });

  app.put('/api/pricing/:material', requireAuth, (req, res) => {
    const material = decodeURIComponent(req.params.material || '').trim();
    const { pricePerKg, note } = req.body || {};
    if (!material) return res.status(400).json({ success: false, error: 'Material name is required.' });
    if (!isFinitePositive(pricePerKg)) {
      return res.status(400).json({ success: false, error: 'Price must be a positive number.' });
    }

    const userKey = String(req.user.id);
    if (!DB.userPricing[userKey]) DB.userPricing[userKey] = {};
    const currentMap = getUserPricingMap(req.user.id);
    const existing = currentMap.get(material.toLowerCase());
    const canonicalName = existing ? existing.material : material;
    const prevPrice = existing ? Number(existing.pricePerKg) : null;
    const newPrice = roundHalfUp(Number(pricePerKg), 2);
    const now = Date.now();
    const nowIso = new Date(now).toISOString();

    // Seed initial history baseline point if none exists yet so real comparison works cleanly
    const existingHist = DB.priceHistory.filter(
      (h) => Number(h.userId) === req.user.id && h.material.toLowerCase() === canonicalName.toLowerCase()
    );
    if (existingHist.length === 0 && prevPrice !== null && prevPrice !== newPrice) {
      DB.priceHistory.push({
        id: 'ph' + (now - 1000) + Math.random().toString(36).slice(2, 5),
        userId: req.user.id,
        material: canonicalName,
        pricePerKg: prevPrice,
        source: 'configured_baseline',
        note: 'Previous configured rate',
        ts: existing && existing.updatedAt ? new Date(existing.updatedAt).getTime() : now - 1000,
        date: existing && existing.updatedAt ? existing.updatedAt : new Date(now - 1000).toISOString(),
      });
    }

    DB.userPricing[userKey][canonicalName.toLowerCase()] = {
      material: canonicalName,
      category: existing ? existing.category : resolveCategory(canonicalName),
      pricePerKg: newPrice,
      unit: 'kg',
      source: 'user_configured',
      updatedAt: nowIso,
    };

    const phEntry = {
      id: 'ph' + now + Math.random().toString(36).slice(2, 5),
      userId: req.user.id,
      material: canonicalName,
      pricePerKg: newPrice,
      previousPricePerKg: prevPrice,
      source: 'user_configured',
      note: String(note || '').trim().slice(0, 200),
      ts: now,
      date: nowIso,
    };
    DB.priceHistory.push(phEntry);
    if (DB.priceHistory.length > 2000) DB.priceHistory = DB.priceHistory.slice(-2000);

    const settings = getUserSettings(req.user.id);
    if ((!settings.notifications || settings.notifications.priceAlerts !== false) && prevPrice !== newPrice) {
      const diffText = prevPrice !== null ? ` (from ₹${prevPrice.toFixed(2)})` : '';
      addNotification(
        req.user.id,
        `${canonicalName} rate updated`,
        `Configured rate set to ₹${newPrice.toFixed(2)} / kg${diffText}.`,
        'tag'
      );
    }

    saveDB(DB);
    const updated = getUserPricingList(req.user.id).find((p) => p.material.toLowerCase() === canonicalName.toLowerCase());
    res.json({ success: true, price: updated, historyEntry: phEntry });
  });

  app.get('/api/pricing/:material/history', requireAuth, (req, res) => {
    const material = decodeURIComponent(req.params.material || '').trim();
    const list = DB.priceHistory
      .filter((h) => Number(h.userId) === req.user.id && h.material.toLowerCase() === material.toLowerCase())
      .sort((a, b) => a.ts - b.ts);
    res.json({ success: true, material, history: list });
  });

  /* ---------- TRANSACTIONS (Atomic Purchase / Sale / Adjustment) ---------- */
  app.get('/api/transactions', requireAuth, (req, res) => {
    const { type, partyId, material, q, sort } = req.query;
    const { fromTs, toTs } = parseDateBoundary(req.query);

    let list = DB.transactions.filter((t) => Number(t.userId) === req.user.id);
    if (type && type !== 'all') list = list.filter((t) => t.type === String(type));
    if (partyId) list = list.filter((t) => t.partyId === String(partyId));
    if (material) list = list.filter((t) => String(t.material || '').toLowerCase() === String(material).toLowerCase());
    if (fromTs !== null) list = list.filter((t) => Number(t.ts || 0) >= fromTs);
    if (toTs !== null) list = list.filter((t) => Number(t.ts || 0) <= toTs);
    if (q) {
      const needle = String(q).trim().toLowerCase();
      list = list.filter(
        (t) =>
          String(t.receiptNo || '').toLowerCase().includes(needle) ||
          String(t.material || '').toLowerCase().includes(needle) ||
          String(t.partyName || '').toLowerCase().includes(needle) ||
          String(t.notes || '').toLowerCase().includes(needle)
      );
    }

    if (sort === 'oldest') list.sort((a, b) => a.ts - b.ts);
    else if (sort === 'amount_desc') list.sort((a, b) => b.netAmount - a.netAmount);
    else list.sort((a, b) => b.ts - a.ts);

    res.json({ success: true, transactions: list });
  });

  app.get('/api/transactions/:id', requireAuth, (req, res) => {
    const tx = DB.transactions.find((t) => t.id === req.params.id && Number(t.userId) === req.user.id);
    if (!tx) return res.status(404).json({ success: false, error: 'Transaction not found.' });
    res.json({ success: true, transaction: tx });
  });

  app.post('/api/transactions', requireAuth, (req, res) => {
    const idem = checkIdempotency(req, req.user.id, 'tx_create');
    if (idem && idem.existing) return res.json({ ...idem.existing.response, duplicate: true });

    const {
      type,
      material,
      category,
      quantity,
      unit = 'kg',
      ratePerBaseUnit,
      deduction = 0,
      additionalCharges = 0,
      taxPercent = 0,
      adjustmentDirection = 'add',
      partyId,
      partyName,
      notes,
      allowNegativeOverride = false,
      date,
    } = req.body || {};

    const cleanType = String(type || '').trim().toLowerCase();
    if (!['purchase', 'sale', 'adjustment'].includes(cleanType)) {
      return res.status(400).json({ success: false, error: 'Transaction type must be purchase, sale, or adjustment.' });
    }
    const cleanMaterial = String(material || '').trim();
    if (!cleanMaterial || cleanMaterial.length > 80) {
      return res.status(400).json({ success: false, error: 'Material name is required.' });
    }

    let calc;
    try {
      calc = calculateLine({
        quantity: Number(quantity),
        unit,
        ratePerBaseUnit: ratePerBaseUnit !== undefined ? Number(ratePerBaseUnit) : 0,
        deduction: Number(deduction || 0),
        additionalCharges: Number(additionalCharges || 0),
        taxPercent: Number(taxPercent || 0),
      });
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }

    // Validate party reference (buyer for sale, supplier for purchase)
    let resolvedPartyId = null;
    let resolvedPartyName = String(partyName || '').trim().slice(0, 120);
    let partyType = null;
    if (partyId) {
      const pid = String(partyId);
      if (cleanType === 'sale') {
        const b = DB.buyers.find((x) => x.id === pid && (x.isDirectory || Number(x.userId) === req.user.id));
        if (!b) return res.status(404).json({ success: false, error: 'Selected buyer not found.' });
        resolvedPartyId = b.id;
        resolvedPartyName = b.name;
        partyType = 'buyer';
      } else if (cleanType === 'purchase') {
        const s = DB.suppliers.find((x) => x.id === pid && Number(x.userId) === req.user.id);
        if (!s) return res.status(404).json({ success: false, error: 'Selected supplier not found.' });
        resolvedPartyId = s.id;
        resolvedPartyName = s.name;
        partyType = 'supplier';
      }
    }

    const dir = cleanType === 'adjustment' && adjustmentDirection === 'remove' ? 'remove' : (cleanType === 'sale' ? 'remove' : 'add');
    const available = getMaterialStockKg(req.user.id, cleanMaterial, calc.family);
    const resolvedCat = resolveCategory(cleanMaterial, category);

    // Validate stock BEFORE mutating anything (atomic!)
    if (dir === 'remove' && available + 1e-9 < calc.normalizedQuantity && !allowNegativeOverride) {
      return res.status(400).json({
        success: false,
        code: 'INSUFFICIENT_STOCK',
        error: `Insufficient ${cleanMaterial} stock. Available: ${roundHalfUp(available, 3)} ${calc.baseUnit}, requested: ${roundHalfUp(calc.normalizedQuantity, 3)} ${calc.baseUnit}.`,
        availableStock: available,
      });
    }

    const ts = date && !Number.isNaN(new Date(date).getTime()) ? new Date(date).getTime() : Date.now();
    const iso = new Date(ts).toISOString();
    const receiptNo = nextReceiptNumber(req.user.id);
    const txId = 'tx' + Date.now() + Math.random().toString(36).slice(2, 6);

    // Apply stock movement safely
    if (dir === 'add') {
      const targetLot = DB.inventory.find(
        (it) =>
          Number(it.userId) === req.user.id &&
          String(it.material || '').trim().toLowerCase() === cleanMaterial.toLowerCase() &&
          (it.baseUnit === 'pcs' ? 'count' : 'weight') === calc.family
      );
      const pricingMap = getUserPricingMap(req.user.id);
      const defaultRate = pricingMap.get(cleanMaterial.toLowerCase())?.pricePerKg || calc.ratePerBaseUnit;

      if (targetLot) {
        const prevQty = Number(targetLot.normalizedQty || 0);
        const newQty = roundHalfUp(prevQty + calc.normalizedQuantity, 6);
        if (cleanType === 'purchase' && calc.ratePerBaseUnit > 0) {
          const prevCost = targetLot.purchaseRate !== null && targetLot.purchaseRate !== undefined
            ? prevQty * Number(targetLot.purchaseRate)
            : prevQty * Number(targetLot.pricePerKg || 0);
          const addedCost = calc.normalizedQuantity * calc.ratePerBaseUnit;
          targetLot.purchaseRate = newQty > 0 ? roundHalfUp((prevCost + addedCost) / newQty, 2) : calc.ratePerBaseUnit;
          targetLot.purchaseCost = fromPaise(toPaise(newQty * targetLot.purchaseRate));
        }
        targetLot.normalizedQty = newQty;
        targetLot.unit = targetLot.baseUnit;
        targetLot.quantity = newQty;
        if (cleanType === 'purchase' && (!targetLot.pricePerKg || targetLot.pricePerKg <= 0)) {
          targetLot.pricePerKg = defaultRate > 0 ? defaultRate : calc.ratePerBaseUnit;
        }
        targetLot.estimatedValue = fromPaise(toPaise(newQty * Number(targetLot.pricePerKg || 0)));
        if (resolvedPartyId && cleanType === 'purchase') {
          targetLot.supplierId = resolvedPartyId;
          targetLot.supplierName = resolvedPartyName;
        }
        targetLot.updatedAt = iso;
      } else {
        const valRate = cleanType === 'purchase' ? (defaultRate > 0 ? defaultRate : calc.ratePerBaseUnit) : calc.ratePerBaseUnit;
        const lot = {
          id: 'inv' + Date.now() + Math.random().toString(36).slice(2, 6),
          userId: req.user.id,
          material: cleanMaterial,
          category: resolvedCat,
          unit: calc.baseUnit,
          baseUnit: calc.baseUnit,
          quantity: calc.normalizedQuantity,
          normalizedQty: calc.normalizedQuantity,
          pricePerKg: valRate > 0 ? valRate : calc.ratePerBaseUnit,
          estimatedValue: fromPaise(toPaise(calc.normalizedQuantity * (valRate > 0 ? valRate : calc.ratePerBaseUnit))),
          purchaseRate: cleanType === 'purchase' ? calc.ratePerBaseUnit : null,
          purchaseCost: cleanType === 'purchase' ? fromPaise(toPaise(calc.normalizedQuantity * calc.ratePerBaseUnit)) : null,
          supplierId: cleanType === 'purchase' ? resolvedPartyId : null,
          supplierName: cleanType === 'purchase' ? resolvedPartyName : '',
          purchaseDate: iso.slice(0, 10),
          notes: String(notes || '').trim().slice(0, 400),
          date: formatDateDisplay(iso),
          image: null,
          confidence: null,
          source: cleanType,
          createdAt: iso,
          updatedAt: iso,
        };
        DB.inventory.unshift(lot);
      }
    } else {
      // FIFO deduction across matching lots
      let remaining = calc.normalizedQuantity;
      const matchingLots = DB.inventory
        .filter(
          (it) =>
            Number(it.userId) === req.user.id &&
            String(it.material || '').trim().toLowerCase() === cleanMaterial.toLowerCase() &&
            (it.baseUnit === 'pcs' ? 'count' : 'weight') === calc.family
        )
        .sort((a, b) => new Date(a.createdAt || 0).getTime() - new Date(b.createdAt || 0).getTime());

      const toRemoveIds = new Set();
      for (const lot of matchingLots) {
        if (remaining <= 1e-9) break;
        const lotQty = Number(lot.normalizedQty || 0);
        if (lotQty <= remaining + 1e-9) {
          remaining = roundHalfUp(remaining - lotQty, 6);
          toRemoveIds.add(lot.id);
        } else {
          const newQty = roundHalfUp(lotQty - remaining, 6);
          lot.normalizedQty = newQty;
          lot.unit = lot.baseUnit;
          lot.quantity = newQty;
          lot.estimatedValue = fromPaise(toPaise(newQty * Number(lot.pricePerKg || 0)));
          if (lot.purchaseRate !== null && lot.purchaseRate !== undefined) {
            lot.purchaseCost = fromPaise(toPaise(newQty * Number(lot.purchaseRate)));
          }
          lot.updatedAt = iso;
          remaining = 0;
        }
      }
      if (toRemoveIds.size > 0) {
        DB.inventory = DB.inventory.filter((it) => !toRemoveIds.has(it.id));
      }
    }

    const tx = {
      id: txId,
      receiptNo,
      userId: req.user.id,
      type: cleanType,
      adjustmentDirection: cleanType === 'adjustment' ? dir : null,
      material: cleanMaterial,
      category: resolvedCat,
      originalQuantity: calc.originalQuantity,
      unit: calc.unit,
      normalizedQuantity: calc.normalizedQuantity,
      baseUnit: calc.baseUnit,
      family: calc.family,
      ratePerBaseUnit: calc.ratePerBaseUnit,
      grossAmount: calc.grossAmount,
      deduction: calc.deduction,
      additionalCharges: calc.additionalCharges,
      taxPercent: calc.taxPercent,
      taxAmount: calc.taxAmount,
      netAmount: calc.netAmount,
      partyType,
      partyId: resolvedPartyId,
      partyName: resolvedPartyName,
      notes: String(notes || '').trim().slice(0, 400),
      stockOverridden: dir === 'remove' && available + 1e-9 < calc.normalizedQuantity && allowNegativeOverride === true,
      date: formatDateDisplay(iso),
      isoDate: iso,
      ts,
    };

    DB.transactions.unshift(tx);
    addHistory(req.user.id, {
      type: 'transaction',
      subType: cleanType,
      name: cleanMaterial,
      qty: dir === 'remove' ? -calc.normalizedQuantity : calc.normalizedQuantity,
      unit: calc.baseUnit,
      value: calc.netAmount,
      receiptNo,
      partyName: resolvedPartyName,
    });

    const settings = getUserSettings(req.user.id);
    if (!settings.notifications || settings.notifications.transactionAlerts !== false) {
      const label = cleanType === 'purchase' ? 'Purchase recorded' : cleanType === 'sale' ? 'Sale recorded' : 'Stock adjusted';
      addNotification(
        req.user.id,
        label,
        `${cleanMaterial}: ${calc.originalQuantity} ${calc.unit} · ₹${calc.netAmount.toFixed(2)} (${receiptNo})`,
        'transaction'
      );
    }
    checkLowStockAlert(req.user.id, cleanMaterial);

    const payload = {
      success: true,
      transaction: tx,
      remainingStock: getMaterialStockKg(req.user.id, cleanMaterial, calc.family),
    };
    saveIdempotency(idem && idem.compound, payload);
    saveDB(DB);
    res.status(201).json(payload);
  });

  /* ---------- CALCULATIONS HISTORY ---------- */
  app.get('/api/calculations', requireAuth, (req, res) => {
    const list = DB.calculations
      .filter((c) => Number(c.userId) === req.user.id)
      .sort((a, b) => b.ts - a.ts);
    res.json({ success: true, calculations: list });
  });

  app.post('/api/calculations', requireAuth, (req, res) => {
    const idem = checkIdempotency(req, req.user.id, 'calc_save');
    if (idem && idem.existing) return res.json({ ...idem.existing.response, duplicate: true });

    const { title, items, taxPercent = 0, notes } = req.body || {};
    let result;
    try {
      result = calculateBulk(items, Number(taxPercent || 0));
    } catch (err) {
      return res.status(400).json({ success: false, error: err.message });
    }
    const ts = Date.now();
    const rec = {
      id: 'calc' + ts + Math.random().toString(36).slice(2, 6),
      userId: req.user.id,
      title: String(title || '').trim().slice(0, 120) || (result.items.length === 1 ? `${result.items[0].material} calculation` : `Bulk calculation (${result.items.length} items)`),
      notes: String(notes || '').trim().slice(0, 300),
      ...result,
      date: formatDateDisplay(ts),
      isoDate: new Date(ts).toISOString(),
      ts,
    };
    DB.calculations.unshift(rec);
    if (DB.calculations.length > 500) DB.calculations.length = 500;
    const payload = { success: true, calculation: rec };
    saveIdempotency(idem && idem.compound, payload);
    saveDB(DB);
    res.status(201).json(payload);
  });

  app.delete('/api/calculations/:id', requireAuth, (req, res) => {
    const idx = DB.calculations.findIndex((c) => c.id === req.params.id && Number(c.userId) === req.user.id);
    if (idx === -1) return res.status(404).json({ success: false, error: 'Calculation not found.' });
    DB.calculations.splice(idx, 1);
    saveDB(DB);
    res.json({ success: true });
  });

  /* ---------- BUYERS (Directory + User-owned CRUD + Real Totals) ---------- */
  function enrichBuyer(b, userId) {
    const txs = DB.transactions.filter(
      (t) => Number(t.userId) === userId && t.type === 'sale' && t.partyId === b.id
    );
    const totalPaise = txs.reduce((sum, t) => sum + toPaise(t.netAmount), 0);
    const latestTs = txs.length > 0 ? Math.max(...txs.map((t) => t.ts)) : null;
    return {
      ...b,
      isDirectory: Boolean(b.isDirectory),
      transactionCount: txs.length,
      totalTransactionAmount: fromPaise(totalPaise),
      lastTransactionDate: latestTs ? formatDateDisplay(latestTs) : null,
      lastTransactionTs: latestTs,
    };
  }

  app.get('/api/buyers', requireAuth, (req, res) => {
    const { q, material } = req.query;
    let list = DB.buyers
      .filter((b) => b.isDirectory || Number(b.userId) === req.user.id)
      .map((b) => enrichBuyer(b, req.user.id));

    if (q) {
      const needle = String(q).trim().toLowerCase();
      list = list.filter(
        (b) =>
          String(b.name || '').toLowerCase().includes(needle) ||
          String(b.businessName || '').toLowerCase().includes(needle) ||
          String(b.phone || '').toLowerCase().includes(needle) ||
          String(b.address || '').toLowerCase().includes(needle) ||
          (b.materials || []).some((m) => String(m).toLowerCase().includes(needle))
      );
    }
    if (material && material !== 'All') {
      const mat = String(material).toLowerCase();
      list = list.filter((b) =>
        (b.materials || []).some((m) => String(m).toLowerCase().includes(mat) || String(m).toLowerCase().includes('all metal'))
      );
    }
    res.json({ success: true, buyers: list });
  });

  app.post('/api/buyers', requireAuth, (req, res) => {
    const { name, businessName, phone, address, materials, notes } = req.body || {};
    const cleanName = String(name || '').trim();
    const cleanPhone = String(phone || '').trim();
    if (cleanName.length < 2) return res.status(400).json({ success: false, error: 'Buyer name is required.' });
    if (!cleanPhone || !validatePhone(cleanPhone)) {
      return res.status(400).json({ success: false, error: 'Valid phone number is required.' });
    }
    const mats = Array.isArray(materials)
      ? materials.map((m) => String(m).trim()).filter(Boolean)
      : String(materials || '').split(',').map((m) => m.trim()).filter(Boolean);
    const buyer = {
      id: 'b' + Date.now() + Math.random().toString(36).slice(2, 5),
      userId: req.user.id,
      isDirectory: false,
      name: cleanName.slice(0, 120),
      businessName: String(businessName || cleanName).trim().slice(0, 150),
      distance: '',
      address: String(address || '').trim().slice(0, 250),
      materials: mats,
      rating: null,
      reviews: 0,
      initials: makeInitials(cleanName),
      phone: cleanPhone.slice(0, 30),
      notes: String(notes || '').trim().slice(0, 400),
      createdAt: new Date().toISOString(),
    };
    DB.buyers.unshift(buyer);
    saveDB(DB);
    res.status(201).json({ success: true, buyer: enrichBuyer(buyer, req.user.id) });
  });

  app.put('/api/buyers/:id', requireAuth, (req, res) => {
    const b = DB.buyers.find((x) => x.id === req.params.id);
    if (!b) return res.status(404).json({ success: false, error: 'Buyer not found.' });
    if (b.isDirectory || Number(b.userId) !== req.user.id) {
      return res.status(403).json({ success: false, error: 'Directory buyers cannot be edited. Add a custom buyer record instead.' });
    }
    const { name, businessName, phone, address, materials, notes } = req.body || {};
    if (name !== undefined) {
      const cleanName = String(name).trim();
      if (cleanName.length < 2) return res.status(400).json({ success: false, error: 'Buyer name is required.' });
      b.name = cleanName.slice(0, 120);
      b.initials = makeInitials(cleanName);
    }
    if (businessName !== undefined) b.businessName = String(businessName).trim().slice(0, 150);
    if (phone !== undefined) {
      const cleanPhone = String(phone).trim();
      if (!cleanPhone || !validatePhone(cleanPhone)) return res.status(400).json({ success: false, error: 'Valid phone number is required.' });
      b.phone = cleanPhone.slice(0, 30);
    }
    if (address !== undefined) b.address = String(address).trim().slice(0, 250);
    if (materials !== undefined) {
      b.materials = Array.isArray(materials)
        ? materials.map((m) => String(m).trim()).filter(Boolean)
        : String(materials).split(',').map((m) => m.trim()).filter(Boolean);
    }
    if (notes !== undefined) b.notes = String(notes).trim().slice(0, 400);
    saveDB(DB);
    res.json({ success: true, buyer: enrichBuyer(b, req.user.id) });
  });

  app.delete('/api/buyers/:id', requireAuth, (req, res) => {
    const idx = DB.buyers.findIndex((x) => x.id === req.params.id);
    if (idx === -1) return res.status(404).json({ success: false, error: 'Buyer not found.' });
    const b = DB.buyers[idx];
    if (b.isDirectory || Number(b.userId) !== req.user.id) {
      return res.status(403).json({ success: false, error: 'Directory buyers cannot be deleted.' });
    }
    DB.buyers.splice(idx, 1);
    saveDB(DB);
    res.json({ success: true });
  });

  app.get('/api/buyers/:id/transactions', requireAuth, (req, res) => {
    const b = DB.buyers.find((x) => x.id === req.params.id && (x.isDirectory || Number(x.userId) === req.user.id));
    if (!b) return res.status(404).json({ success: false, error: 'Buyer not found.' });
    const txs = DB.transactions
      .filter((t) => Number(t.userId) === req.user.id && t.partyId === b.id && t.type === 'sale')
      .sort((a, b2) => b2.ts - a.ts);
    res.json({ success: true, buyer: enrichBuyer(b, req.user.id), transactions: txs });
  });

  /* ---------- SUPPLIERS (User-owned CRUD + Real Totals) ---------- */
  function enrichSupplier(s, userId) {
    const txs = DB.transactions.filter(
      (t) => Number(t.userId) === userId && t.type === 'purchase' && t.partyId === s.id
    );
    const totalPaise = txs.reduce((sum, t) => sum + toPaise(t.netAmount), 0);
    const latestTs = txs.length > 0 ? Math.max(...txs.map((t) => t.ts)) : null;
    return {
      ...s,
      transactionCount: txs.length,
      totalPurchaseAmount: fromPaise(totalPaise),
      lastTransactionDate: latestTs ? formatDateDisplay(latestTs) : null,
      lastTransactionTs: latestTs,
    };
  }

  app.get('/api/suppliers', requireAuth, (req, res) => {
    const { q } = req.query;
    let list = DB.suppliers
      .filter((s) => Number(s.userId) === req.user.id)
      .map((s) => enrichSupplier(s, req.user.id));
    if (q) {
      const needle = String(q).trim().toLowerCase();
      list = list.filter(
        (s) =>
          String(s.name || '').toLowerCase().includes(needle) ||
          String(s.phone || '').toLowerCase().includes(needle) ||
          String(s.address || '').toLowerCase().includes(needle) ||
          (s.materials || []).some((m) => String(m).toLowerCase().includes(needle))
      );
    }
    res.json({ success: true, suppliers: list });
  });

  app.post('/api/suppliers', requireAuth, (req, res) => {
    const { name, phone, address, materials, notes } = req.body || {};
    const cleanName = String(name || '').trim();
    const cleanPhone = String(phone || '').trim();
    if (cleanName.length < 2) return res.status(400).json({ success: false, error: 'Supplier name is required.' });
    if (cleanPhone && !validatePhone(cleanPhone)) {
      return res.status(400).json({ success: false, error: 'Enter a valid phone number.' });
    }
    const mats = Array.isArray(materials)
      ? materials.map((m) => String(m).trim()).filter(Boolean)
      : String(materials || '').split(',').map((m) => m.trim()).filter(Boolean);
    const sup = {
      id: 'sup' + Date.now() + Math.random().toString(36).slice(2, 5),
      userId: req.user.id,
      name: cleanName.slice(0, 120),
      phone: cleanPhone.slice(0, 30),
      address: String(address || '').trim().slice(0, 250),
      materials: mats,
      notes: String(notes || '').trim().slice(0, 400),
      initials: makeInitials(cleanName),
      createdAt: new Date().toISOString(),
    };
    DB.suppliers.unshift(sup);
    saveDB(DB);
    res.status(201).json({ success: true, supplier: enrichSupplier(sup, req.user.id) });
  });

  app.put('/api/suppliers/:id', requireAuth, (req, res) => {
    const s = DB.suppliers.find((x) => x.id === req.params.id && Number(x.userId) === req.user.id);
    if (!s) return res.status(404).json({ success: false, error: 'Supplier not found.' });
    const { name, phone, address, materials, notes } = req.body || {};
    if (name !== undefined) {
      const cleanName = String(name).trim();
      if (cleanName.length < 2) return res.status(400).json({ success: false, error: 'Supplier name is required.' });
      s.name = cleanName.slice(0, 120);
      s.initials = makeInitials(cleanName);
    }
    if (phone !== undefined) {
      const cleanPhone = String(phone).trim();
      if (cleanPhone && !validatePhone(cleanPhone)) return res.status(400).json({ success: false, error: 'Enter a valid phone number.' });
      s.phone = cleanPhone.slice(0, 30);
    }
    if (address !== undefined) s.address = String(address).trim().slice(0, 250);
    if (materials !== undefined) {
      s.materials = Array.isArray(materials)
        ? materials.map((m) => String(m).trim()).filter(Boolean)
        : String(materials).split(',').map((m) => m.trim()).filter(Boolean);
    }
    if (notes !== undefined) s.notes = String(notes).trim().slice(0, 400);
    saveDB(DB);
    res.json({ success: true, supplier: enrichSupplier(s, req.user.id) });
  });

  app.delete('/api/suppliers/:id', requireAuth, (req, res) => {
    const idx = DB.suppliers.findIndex((x) => x.id === req.params.id && Number(x.userId) === req.user.id);
    if (idx === -1) return res.status(404).json({ success: false, error: 'Supplier not found.' });
    DB.suppliers.splice(idx, 1);
    saveDB(DB);
    res.json({ success: true });
  });

  app.get('/api/suppliers/:id/transactions', requireAuth, (req, res) => {
    const s = DB.suppliers.find((x) => x.id === req.params.id && Number(x.userId) === req.user.id);
    if (!s) return res.status(404).json({ success: false, error: 'Supplier not found.' });
    const txs = DB.transactions
      .filter((t) => Number(t.userId) === req.user.id && t.partyId === s.id && t.type === 'purchase')
      .sort((a, b) => b.ts - a.ts);
    res.json({ success: true, supplier: enrichSupplier(s, req.user.id), transactions: txs });
  });

  /* ---------- DASHBOARD ANALYTICS ---------- */
  app.get('/api/analytics/dashboard', requireAuth, (req, res) => {
    const pricingMap = getUserPricingMap(req.user.id);
    const settings = getUserSettings(req.user.id);
    const thresholds = settings.lowStockThresholds || {};
    const { fromTs, toTs, label } = parseDateBoundary(req.query);

    const invList = DB.inventory
      .filter((i) => Number(i.userId) === req.user.id)
      .map((i) => enrichInventoryItem(i, pricingMap));

    let totalValuePaise = 0;
    let totalPurchaseCostPaise = 0;
    let purchaseCostCount = 0;
    let totalWeightKg = 0;
    let totalPieces = 0;
    const byMaterialMap = new Map();
    const byCategoryMap = new Map();

    for (const it of invList) {
      totalValuePaise += toPaise(it.estimatedValue);
      if (it.purchaseCost !== null) {
        totalPurchaseCostPaise += toPaise(it.purchaseCost);
        purchaseCostCount += 1;
      }
      if (it.baseUnit === 'pcs') totalPieces += it.normalizedQty;
      else totalWeightKg += it.normalizedQty;

      const mRec = byMaterialMap.get(it.material) || { material: it.material, weightKg: 0, pieces: 0, valuePaise: 0 };
      if (it.baseUnit === 'pcs') mRec.pieces += it.normalizedQty;
      else mRec.weightKg += it.normalizedQty;
      mRec.valuePaise += toPaise(it.estimatedValue);
      byMaterialMap.set(it.material, mRec);

      const cRec = byCategoryMap.get(it.category) || { category: it.category, weightKg: 0, pieces: 0, valuePaise: 0 };
      if (it.baseUnit === 'pcs') cRec.pieces += it.normalizedQty;
      else cRec.weightKg += it.normalizedQty;
      cRec.valuePaise += toPaise(it.estimatedValue);
      byCategoryMap.set(it.category, cRec);
    }

    const lowStockMaterials = [];
    for (const [mat, thr] of Object.entries(thresholds)) {
      if (isFinitePositive(thr)) {
        const currentKg = getMaterialStockKg(req.user.id, mat, 'weight');
        if (currentKg < Number(thr)) {
          lowStockMaterials.push({ material: mat, currentKg, thresholdKg: Number(thr) });
        }
      }
    }

    const allTxs = DB.transactions.filter((t) => Number(t.userId) === req.user.id);
    const periodTxs = allTxs.filter((t) => (fromTs === null || t.ts >= fromTs) && (toTs === null || t.ts <= toTs));

    let purchaseTotalPaise = 0;
    let saleTotalPaise = 0;
    let purchaseCount = 0;
    let saleCount = 0;
    let adjustmentCount = 0;
    const dailyMap = new Map();
    const monthlyMap = new Map();

    for (const t of periodTxs) {
      if (t.type === 'purchase') {
        purchaseTotalPaise += toPaise(t.netAmount);
        purchaseCount += 1;
      } else if (t.type === 'sale') {
        saleTotalPaise += toPaise(t.netAmount);
        saleCount += 1;
      } else {
        adjustmentCount += 1;
      }
      const d = new Date(t.ts);
      const dayKey = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
      const dRec = dailyMap.get(dayKey) || { date: dayKey, purchasesPaise: 0, salesPaise: 0, count: 0 };
      if (t.type === 'purchase') dRec.purchasesPaise += toPaise(t.netAmount);
      if (t.type === 'sale') dRec.salesPaise += toPaise(t.netAmount);
      dRec.count += 1;
      dailyMap.set(dayKey, dRec);

      const monthKey = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
      const mRec = monthlyMap.get(monthKey) || { month: monthKey, purchasesPaise: 0, salesPaise: 0, count: 0 };
      if (t.type === 'purchase') mRec.purchasesPaise += toPaise(t.netAmount);
      if (t.type === 'sale') mRec.salesPaise += toPaise(t.netAmount);
      mRec.count += 1;
      monthlyMap.set(monthKey, mRec);
    }

    const totalValuation = fromPaise(totalValuePaise);
    const totalPurchaseCost = purchaseCostCount > 0 ? fromPaise(totalPurchaseCostPaise) : null;
    const unrealizedGainLoss = purchaseCostCount === invList.length && invList.length > 0
      ? fromPaise(totalValuePaise - totalPurchaseCostPaise)
      : (purchaseCostCount > 0 ? null : null);

    // Partial cost basis note: compute unrealized gain/loss specifically on items that have purchaseCost
    let trackedValuePaise = 0;
    let trackedCostPaise = 0;
    for (const it of invList) {
      if (it.purchaseCost !== null) {
        trackedValuePaise += toPaise(it.estimatedValue);
        trackedCostPaise += toPaise(it.purchaseCost);
      }
    }
    const trackedUnrealizedGainLoss = purchaseCostCount > 0
      ? fromPaise(trackedValuePaise - trackedCostPaise)
      : null;

    const userHistory = DB.history
      .filter((h) => Number(h.userId) === req.user.id)
      .sort((a, b) => b.ts - a.ts);
    const unreadNotifications = DB.notifications.filter((n) => Number(n.userId) === req.user.id && !n.read).length;

    res.json({
      success: true,
      rangeLabel: label,
      inventory: {
        totalItems: invList.length,
        uniqueMaterials: byMaterialMap.size,
        totalWeightKg: roundHalfUp(totalWeightKg, 4),
        totalPieces: roundHalfUp(totalPieces, 2),
        totalValuation,
        totalPurchaseCost,
        unrealizedGainLoss: unrealizedGainLoss !== null ? unrealizedGainLoss : trackedUnrealizedGainLoss,
        costTrackedItemCount: purchaseCostCount,
        lowStockCount: lowStockMaterials.length,
        lowStockMaterials,
        byMaterial: Array.from(byMaterialMap.values())
          .map((x) => ({ material: x.material, weightKg: roundHalfUp(x.weightKg, 4), pieces: roundHalfUp(x.pieces, 2), value: fromPaise(x.valuePaise) }))
          .sort((a, b) => b.value - a.value),
        byCategory: Array.from(byCategoryMap.values())
          .map((x) => ({ category: x.category, weightKg: roundHalfUp(x.weightKg, 4), pieces: roundHalfUp(x.pieces, 2), value: fromPaise(x.valuePaise) }))
          .sort((a, b) => b.value - a.value),
      },
      transactions: {
        totalCount: periodTxs.length,
        purchaseCount,
        purchaseTotal: fromPaise(purchaseTotalPaise),
        saleCount,
        saleTotal: fromPaise(saleTotalPaise),
        adjustmentCount,
        netTransactionValue: fromPaise(saleTotalPaise - purchaseTotalPaise),
        dailyActivity: Array.from(dailyMap.values())
          .sort((a, b) => a.date.localeCompare(b.date))
          .map((d) => ({ date: d.date, purchases: fromPaise(d.purchasesPaise), sales: fromPaise(d.salesPaise), count: d.count })),
        monthlyActivity: Array.from(monthlyMap.values())
          .sort((a, b) => a.month.localeCompare(b.month))
          .map((m) => ({ month: m.month, purchases: fromPaise(m.purchasesPaise), sales: fromPaise(m.salesPaise), count: m.count })),
      },
      recentActivity: userHistory.slice(0, 5).map((h) => ({ ...h, group: dateGroupLabel(h.ts) })),
      recentTransactions: periodTxs.slice(0, 5),
      unreadNotifications,
      pricingCount: getUserPricingList(req.user.id).length,
    });
  });

  /* ---------- REPORTS ---------- */
  app.get('/api/reports/summary', requireAuth, (req, res) => {
    const type = String(req.query.type || 'inventory').toLowerCase();
    const { fromTs, toTs, label } = parseDateBoundary(req.query);
    const pricingMap = getUserPricingMap(req.user.id);
    const user = safeUser(req.user);

    let title = 'Inventory Summary Report';
    let columns = [];
    let rows = [];
    let totals = {};

    const invList = DB.inventory
      .filter((i) => Number(i.userId) === req.user.id)
      .map((i) => enrichInventoryItem(i, pricingMap));
    const txList = DB.transactions
      .filter((t) => Number(t.userId) === req.user.id)
      .filter((t) => (fromTs === null || t.ts >= fromTs) && (toTs === null || t.ts <= toTs));

    if (type === 'inventory') {
      title = 'Inventory Summary Report';
      columns = ['ID', 'Material', 'Category', 'Qty', 'Unit', 'Normalized Qty', 'Base Unit', 'Rate (INR)', 'Est. Value (INR)', 'Purchase Cost (INR)', 'Supplier', 'Date'];
      rows = invList.map((it) => [
        it.id, it.material, it.category, it.quantity, it.unit, it.normalizedQty, it.baseUnit,
        it.pricePerKg, it.estimatedValue, it.purchaseCost ?? '', it.supplierName || '', it.date,
      ]);
      totals = {
        items: invList.length,
        totalWeightKg: roundHalfUp(invList.filter((i) => i.baseUnit !== 'pcs').reduce((s, i) => s + i.normalizedQty, 0), 4),
        totalPieces: roundHalfUp(invList.filter((i) => i.baseUnit === 'pcs').reduce((s, i) => s + i.normalizedQty, 0), 2),
        totalValue: fromPaise(invList.reduce((s, i) => s + toPaise(i.estimatedValue), 0)),
      };
    } else if (type === 'materials') {
      title = 'Material-wise Inventory Report';
      const byMat = new Map();
      for (const it of invList) {
        const key = `${it.material}::${it.baseUnit}`;
        const rec = byMat.get(key) || { material: it.material, category: it.category, baseUnit: it.baseUnit, qty: 0, valuePaise: 0, lots: 0 };
        rec.qty += it.normalizedQty;
        rec.valuePaise += toPaise(it.estimatedValue);
        rec.lots += 1;
        byMat.set(key, rec);
      }
      columns = ['Material', 'Category', 'Lots', 'Total Qty', 'Unit', 'Est. Value (INR)'];
      rows = Array.from(byMat.values())
        .sort((a, b) => b.valuePaise - a.valuePaise)
        .map((r) => [r.material, r.category, r.lots, roundHalfUp(r.qty, 4), r.baseUnit, fromPaise(r.valuePaise)]);
      totals = {
        materials: byMat.size,
        totalValue: fromPaise(Array.from(byMat.values()).reduce((s, r) => s + r.valuePaise, 0)),
      };
    } else if (type === 'purchases' || type === 'sales') {
      const target = type === 'purchases' ? 'purchase' : 'sale';
      title = type === 'purchases' ? 'Purchase History Report' : 'Sales History Report';
      const filtered = txList.filter((t) => t.type === target).sort((a, b) => b.ts - a.ts);
      columns = ['Receipt No', 'Date', 'Material', 'Qty', 'Unit', 'Norm. Qty', 'Rate (INR)', 'Gross (INR)', 'Deduction (INR)', 'Charges (INR)', 'Tax (INR)', 'Net Amount (INR)', target === 'purchase' ? 'Supplier' : 'Buyer'];
      rows = filtered.map((t) => [
        t.receiptNo, t.date, t.material, t.originalQuantity, t.unit, t.normalizedQuantity,
        t.ratePerBaseUnit, t.grossAmount, t.deduction, t.additionalCharges, t.taxAmount || 0, t.netAmount, t.partyName || '',
      ]);
      totals = {
        transactions: filtered.length,
        totalWeightKg: roundHalfUp(filtered.filter((t) => t.family === 'weight').reduce((s, t) => s + t.normalizedQuantity, 0), 4),
        totalGross: fromPaise(filtered.reduce((s, t) => s + toPaise(t.grossAmount), 0)),
        totalDeduction: fromPaise(filtered.reduce((s, t) => s + toPaise(t.deduction), 0)),
        totalCharges: fromPaise(filtered.reduce((s, t) => s + toPaise(t.additionalCharges), 0)),
        totalNet: fromPaise(filtered.reduce((s, t) => s + toPaise(t.netAmount), 0)),
      };
    } else if (type === 'buyers') {
      title = 'Buyer-wise Transactions Report';
      const byParty = new Map();
      for (const t of txList.filter((x) => x.type === 'sale')) {
        const key = t.partyId || t.partyName || 'Unassigned';
        const rec = byParty.get(key) || { name: t.partyName || 'Unassigned', count: 0, netPaise: 0, weightKg: 0, lastTs: 0 };
        rec.count += 1;
        rec.netPaise += toPaise(t.netAmount);
        if (t.family === 'weight') rec.weightKg += t.normalizedQuantity;
        rec.lastTs = Math.max(rec.lastTs, t.ts);
        byParty.set(key, rec);
      }
      columns = ['Buyer', 'Transactions', 'Total Weight (kg)', 'Total Sales (INR)', 'Last Transaction'];
      rows = Array.from(byParty.values())
        .sort((a, b) => b.netPaise - a.netPaise)
        .map((r) => [r.name, r.count, roundHalfUp(r.weightKg, 4), fromPaise(r.netPaise), r.lastTs ? formatDateDisplay(r.lastTs) : '']);
      totals = {
        buyers: byParty.size,
        totalSales: fromPaise(Array.from(byParty.values()).reduce((s, r) => s + r.netPaise, 0)),
      };
    } else if (type === 'suppliers') {
      title = 'Supplier-wise Transactions Report';
      const byParty = new Map();
      for (const t of txList.filter((x) => x.type === 'purchase')) {
        const key = t.partyId || t.partyName || 'Unassigned';
        const rec = byParty.get(key) || { name: t.partyName || 'Unassigned', count: 0, netPaise: 0, weightKg: 0, lastTs: 0 };
        rec.count += 1;
        rec.netPaise += toPaise(t.netAmount);
        if (t.family === 'weight') rec.weightKg += t.normalizedQuantity;
        rec.lastTs = Math.max(rec.lastTs, t.ts);
        byParty.set(key, rec);
      }
      columns = ['Supplier', 'Transactions', 'Total Weight (kg)', 'Total Purchases (INR)', 'Last Transaction'];
      rows = Array.from(byParty.values())
        .sort((a, b) => b.netPaise - a.netPaise)
        .map((r) => [r.name, r.count, roundHalfUp(r.weightKg, 4), fromPaise(r.netPaise), r.lastTs ? formatDateDisplay(r.lastTs) : '']);
      totals = {
        suppliers: byParty.size,
        totalPurchases: fromPaise(Array.from(byParty.values()).reduce((s, r) => s + r.netPaise, 0)),
      };
    } else if (type === 'monthly') {
      title = 'Monthly Business Summary Report';
      const byMonth = new Map();
      for (const t of txList) {
        const d = new Date(t.ts);
        const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
        const rec = byMonth.get(key) || { month: key, purchaseCount: 0, purchasePaise: 0, saleCount: 0, salePaise: 0, adjCount: 0 };
        if (t.type === 'purchase') { rec.purchaseCount += 1; rec.purchasePaise += toPaise(t.netAmount); }
        else if (t.type === 'sale') { rec.saleCount += 1; rec.salePaise += toPaise(t.netAmount); }
        else rec.adjCount += 1;
        byMonth.set(key, rec);
      }
      columns = ['Month', 'Purchases', 'Purchase Total (INR)', 'Sales', 'Sales Total (INR)', 'Adjustments', 'Net Flow (INR)'];
      rows = Array.from(byMonth.values())
        .sort((a, b) => a.month.localeCompare(b.month))
        .map((r) => [r.month, r.purchaseCount, fromPaise(r.purchasePaise), r.saleCount, fromPaise(r.salePaise), r.adjCount, fromPaise(r.salePaise - r.purchasePaise)]);
      const totalP = Array.from(byMonth.values()).reduce((s, r) => s + r.purchasePaise, 0);
      const totalS = Array.from(byMonth.values()).reduce((s, r) => s + r.salePaise, 0);
      totals = {
        months: byMonth.size,
        totalPurchases: fromPaise(totalP),
        totalSales: fromPaise(totalS),
        netFlow: fromPaise(totalS - totalP),
      };
    } else {
      return res.status(400).json({ success: false, error: 'Invalid report type.' });
    }

    res.json({
      success: true,
      report: {
        type,
        title,
        rangeLabel: label,
        generatedAt: new Date().toISOString(),
        businessName: user.business || user.name,
        currency: 'INR',
        columns,
        rows,
        totals,
      },
    });
  });

  /* ---------- HISTORY ---------- */
  app.get('/api/history', requireAuth, (req, res) => {
    const { type, q } = req.query;
    const { fromTs, toTs } = parseDateBoundary(req.query);
    let list = DB.history
      .filter((h) => Number(h.userId) === req.user.id)
      .map((h) => ({ ...h, group: dateGroupLabel(h.ts) }));

    if (type && type !== 'all') list = list.filter((h) => h.type === String(type));
    if (fromTs !== null) list = list.filter((h) => Number(h.ts || 0) >= fromTs);
    if (toTs !== null) list = list.filter((h) => Number(h.ts || 0) <= toTs);
    if (q) {
      const needle = String(q).trim().toLowerCase();
      list = list.filter(
        (h) =>
          String(h.name || '').toLowerCase().includes(needle) ||
          String(h.receiptNo || '').toLowerCase().includes(needle) ||
          String(h.partyName || '').toLowerCase().includes(needle) ||
          String(h.note || '').toLowerCase().includes(needle)
      );
    }
    list.sort((a, b) => Number(b.ts || 0) - Number(a.ts || 0));
    res.json({ success: true, history: list });
  });

  /* ---------- NOTIFICATIONS ---------- */
  app.get('/api/notifications', requireAuth, (req, res) => {
    const list = DB.notifications
      .filter((n) => Number(n.userId) === req.user.id)
      .sort((a, b) => Number(b.ts || 0) - Number(a.ts || 0));
    const unread = list.filter((n) => !n.read).length;
    res.json({ success: true, notifications: list, unread });
  });

  app.put('/api/notifications/:id/read', requireAuth, (req, res) => {
    const n = DB.notifications.find((x) => x.id === req.params.id && Number(x.userId) === req.user.id);
    if (!n) return res.status(404).json({ success: false, error: 'Notification not found.' });
    n.read = true;
    saveDB(DB);
    res.json({ success: true });
  });

  app.put('/api/notifications/read-all', requireAuth, (req, res) => {
    DB.notifications.forEach((n) => {
      if (Number(n.userId) === req.user.id) n.read = true;
    });
    saveDB(DB);
    res.json({ success: true });
  });

  app.delete('/api/notifications/:id', requireAuth, (req, res) => {
    const idx = DB.notifications.findIndex((x) => x.id === req.params.id && Number(x.userId) === req.user.id);
    if (idx === -1) return res.status(404).json({ success: false, error: 'Notification not found.' });
    DB.notifications.splice(idx, 1);
    saveDB(DB);
    res.json({ success: true });
  });

  app.delete('/api/notifications', requireAuth, (req, res) => {
    DB.notifications = DB.notifications.filter((n) => Number(n.userId) !== req.user.id);
    saveDB(DB);
    res.json({ success: true });
  });

  /* ---------- SETTINGS (Strict allowlist, no mass assignment) ---------- */
  app.get('/api/settings', requireAuth, (req, res) => {
    res.json({ success: true, settings: getUserSettings(req.user.id) });
  });

  app.put('/api/settings', requireAuth, (req, res) => {
    const current = getUserSettings(req.user.id);
    const body = req.body || {};

    if (body.notifications && typeof body.notifications === 'object') {
      const n = body.notifications;
      const nextN = { ...current.notifications };
      for (const k of ['pushScan', 'priceAlerts', 'invReminder', 'lowStockAlerts', 'transactionAlerts']) {
        if (typeof n[k] === 'boolean') nextN[k] = n[k];
      }
      current.notifications = nextN;
    }

    if (body.preferences && typeof body.preferences === 'object') {
      const p = body.preferences;
      const nextP = { ...current.preferences };
      if (typeof p.language === 'string' && ['English', 'Tamil', 'Hindi'].includes(p.language)) {
        nextP.language = p.language;
      }
      if (typeof p.currency === 'string' && ['INR (₹)'].includes(p.currency)) {
        nextP.currency = p.currency;
      }
      if (p.unit !== undefined) {
        const u = normalizeUnit(p.unit);
        if (!u || u === 'pcs') {
          return res.status(400).json({ success: false, error: 'Default weight unit must be g, kg, or t.' });
        }
        nextP.unit = u;
      }
      if (typeof p.theme === 'string' && ['light', 'dark', 'system'].includes(p.theme)) {
        nextP.theme = p.theme;
      }
      current.preferences = nextP;
    }

    if (body.lowStockThresholds && typeof body.lowStockThresholds === 'object') {
      const cleaned = {};
      for (const [k, v] of Object.entries(body.lowStockThresholds)) {
        const mat = String(k).trim();
        if (!mat) continue;
        if (v === null || v === '' || Number(v) === 0) continue;
        const num = Number(v);
        if (!isFinitePositive(num)) {
          return res.status(400).json({ success: false, error: `Invalid low-stock threshold for ${mat}.` });
        }
        cleaned[mat] = roundHalfUp(num, 2);
      }
      current.lowStockThresholds = cleaned;
      // Evaluate alerts against updated thresholds
      for (const mat of Object.keys(cleaned)) {
        checkLowStockAlert(req.user.id, mat);
      }
    }

    if (body.receipt && typeof body.receipt === 'object') {
      const r = body.receipt;
      const nextR = { ...(current.receipt || { prefix: 'SCR', footer: '', taxLabel: '', taxPercent: 0 }) };
      if (r.prefix !== undefined) {
        const p = String(r.prefix).replace(/[^A-Za-z0-9]/g, '').toUpperCase().slice(0, 8);
        if (p) nextR.prefix = p;
      }
      if (r.footer !== undefined) nextR.footer = String(r.footer).trim().slice(0, 200);
      if (r.taxLabel !== undefined) nextR.taxLabel = String(r.taxLabel).trim().slice(0, 40);
      if (r.taxPercent !== undefined) {
        const tp = Number(r.taxPercent || 0);
        if (!Number.isFinite(tp) || tp < 0 || tp > 100) {
          return res.status(400).json({ success: false, error: 'Tax percent must be between 0 and 100.' });
        }
        nextR.taxPercent = roundHalfUp(tp, 2);
      }
      current.receipt = nextR;
    }

    saveDB(DB);
    res.json({ success: true, settings: current });
  });

  /* ---------- METADATA ---------- */
  app.get('/api/meta', requireAuth, (_req, res) => {
    res.json({
      success: true,
      categories: CATEGORY_LIST,
      materials: Object.entries(MATERIAL_DEFAULTS).map(([name, meta]) => ({
        name,
        category: meta.category,
        defaultPricePerKg: meta.price,
        defaultUnit: meta.defaultUnit,
      })),
      units: ['g', 'kg', 't', 'pcs'],
    });
  });

  /* ============================================================
     ORGANIZATION WORKSPACE (Preserved for SCRAPIT-MERGED web compatibility)
     ============================================================ */
  function requireOrganization(req, res, next) {
    const session = getSessionFromReq(req);
    if (!session) return res.status(401).json({ success: false, error: 'Unauthorized' });
    if ((session.user.accountType || 'individual') !== 'organization') {
      return res.status(403).json({ success: false, error: 'Organization account required' });
    }
    req.user = session.user;
    next();
  }

  function getOrgRecord(user) {
    if (!DB.organizations) DB.organizations = {};
    const key = String(user.id);
    if (!DB.organizations[key]) {
      DB.organizations[key] = {
        wasteRequests: [],
        settings: {
          organizationName: user.organizationName || user.name || 'Organization',
          adminName: user.name || '',
          email: user.email || '',
          phone: user.phone || '',
          address: user.address || '',
        },
      };
    }
    return DB.organizations[key];
  }

  function orgTotals(org) {
    const requests = org.wasteRequests || [];
    const totalWaste = requests.reduce((sum, x) => sum + Number(x.quantity || 0), 0);
    const recovered = totalWaste * 0.746;
    const recoveredValue = totalWaste * 126;
    const co2Avoided = totalWaste * 0.64;
    const diversionRate = totalWaste ? 74.6 : 0;
    const credits = Math.round(recovered * 1.8);
    return { totalWaste, recovered, recoveredValue, co2Avoided, diversionRate, credits };
  }

  app.get('/api/org/overview', requireOrganization, (req, res) => {
    const org = getOrgRecord(req.user);
    const t = orgTotals(org);
    saveDB(DB);
    res.json({ success: true, ...t, recent: (org.wasteRequests || []).slice(0, 6) });
  });

  app.get('/api/org/waste', requireOrganization, (req, res) => {
    const org = getOrgRecord(req.user);
    res.json({ success: true, requests: org.wasteRequests || [] });
  });

  app.post('/api/org/waste', requireOrganization, (req, res) => {
    const type = String(req.body?.type || 'Mixed Recyclable').trim().slice(0, 100);
    const quantity = Number(req.body?.quantity || 0);
    const location = String(req.body?.location || '').trim().slice(0, 250);
    const date = String(req.body?.date || '').trim().slice(0, 30);
    if (!type || !Number.isFinite(quantity) || quantity <= 0 || !location) {
      return res.status(400).json({ success: false, error: 'Material type, positive quantity and pickup location are required.' });
    }
    const org = getOrgRecord(req.user);
    const item = { id: 'orgw_' + Date.now(), type, quantity, location, date, status: 'Submitted', createdAt: new Date().toISOString() };
    org.wasteRequests.unshift(item);
    saveDB(DB);
    res.status(201).json({ success: true, message: 'Bulk waste request submitted successfully.', request: item });
  });

  app.get('/api/org/report', requireOrganization, (req, res) => {
    const t = orgTotals(getOrgRecord(req.user));
    res.json({ success: true, totalWaste: t.totalWaste, recovered: t.recovered, co2Avoided: t.co2Avoided, recoveredValue: t.recoveredValue, diversionRate: t.diversionRate });
  });

  app.get('/api/org/analytics', requireOrganization, (req, res) => {
    const org = getOrgRecord(req.user);
    const t = orgTotals(org);
    const types = ['Metal', 'Plastic', 'Paper', 'E-Waste'];
    const requests = org.wasteRequests || [];
    const mixRaw = types.map((material) => ({
      material,
      value: requests.filter((x) => x.type === material).reduce((sum, x) => sum + Number(x.quantity || 0), 0),
    }));
    const totalMix = mixRaw.reduce((sum, x) => sum + x.value, 0) || 1;
    const mix = mixRaw.map((x) => ({ material: x.material, percent: Math.round((x.value / totalMix) * 100) }));
    res.json({ success: true, mix, collectionRate: requests.length ? 92 : 0, buyerReadiness: requests.length ? 81 : 0, reportingRate: requests.length ? 96 : 0, totalWaste: t.totalWaste });
  });

  app.get('/api/org/credits', requireOrganization, (req, res) => {
    const t = orgTotals(getOrgRecord(req.user));
    const earned = t.credits;
    res.json({ success: true, available: earned, earned, used: 0, projected: Math.round(earned * 1.25) });
  });

  app.get('/api/org/settings', requireOrganization, (req, res) => {
    const org = getOrgRecord(req.user);
    res.json({ success: true, ...org.settings });
  });

  app.put('/api/org/settings', requireOrganization, (req, res) => {
    const organizationName = String(req.body?.organizationName || '').trim().slice(0, 180);
    const adminName = String(req.body?.adminName || '').trim().slice(0, 120);
    const phone = String(req.body?.phone || '').trim().slice(0, 30);
    const address = String(req.body?.address || '').trim().slice(0, 300);
    if (organizationName.length < 2 || adminName.length < 2) {
      return res.status(400).json({ success: false, error: 'Organization name and admin name are required.' });
    }
    const org = getOrgRecord(req.user);
    org.settings = { ...org.settings, organizationName, adminName, phone, address, email: req.user.email };
    req.user.name = adminName;
    req.user.organizationName = organizationName;
    req.user.business = organizationName;
    req.user.phone = phone;
    req.user.address = address;
    saveDB(DB);
    res.json({ success: true, message: 'Organization settings updated.', user: safeUser(req.user) });
  });

  /* ---------- CONTACT (No global notification leak!) ---------- */
  app.post('/api/contact', (req, res) => {
    const { name, email, subject, message } = req.body || {};
    const cleanName = String(name || '').trim();
    const cleanEmail = String(email || '').trim();
    const cleanMessage = String(message || '').trim();
    if (cleanName.length < 2 || !/^\S+@\S+\.\S+$/.test(cleanEmail) || cleanMessage.length < 5) {
      return res.status(400).json({ success: false, error: 'Valid name, email, and message are required.' });
    }
    const rec = {
      id: 'm' + Date.now(),
      name: cleanName.slice(0, 120),
      email: cleanEmail.slice(0, 150),
      subject: String(subject || '(no subject)').trim().slice(0, 160),
      message: cleanMessage.slice(0, 2000),
      ts: Date.now(),
    };
    DB.messages.unshift(rec);
    saveDB(DB);
    res.status(201).json({ success: true, messageId: rec.id });
  });

  /* ---------- 404 & global error handler ---------- */
  app.use('/api', (_req, res) => {
    res.status(404).json({ success: false, error: 'API endpoint not found.' });
  });

  app.use((err, _req, res, _next) => {
    const status = err.status || (err.code === 'LIMIT_FILE_SIZE' ? 400 : 500);
    const msg = err.code === 'LIMIT_FILE_SIZE'
      ? 'Image exceeds 10 MB limit.'
      : (status < 500 || err.message ? err.message : 'Internal server error.');
    console.error('[ERROR]', status, msg);
    res.status(status).json({ success: false, error: msg });
  });

  return { app, DB_FILE };
}

/* ---------- Boot when run directly ---------- */
if (require.main === module) {
  const { app } = createApp();
  const DEFAULT_PORT = Number(process.env.PORT) || 3000;

  function startServer(port) {
    const server = app.listen(port, () => {
      console.log(`SCRAPIT server running at http://localhost:${port}`);
    });
    server.on('error', (error) => {
      if (error.code === 'EADDRINUSE' && port < DEFAULT_PORT + 10) {
        console.warn(`Port ${port} is busy, trying ${port + 1}...`);
        startServer(port + 1);
      } else {
        console.error('Server error:', error.message);
        process.exit(1);
      }
    });
  }
  startServer(DEFAULT_PORT);
}

module.exports = { createApp };
