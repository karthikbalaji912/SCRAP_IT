'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const {
  normalizeUnit,
  normalizeQuantity,
  calculateLine,
  calculateBulk,
  resolveCategory,
  validatePhone,
} = require('../lib/domain');
const { createApp } = require('../server');

/* ---------- Domain Calculation Unit Tests ---------- */
test('unit normalization and conversions', () => {
  assert.equal(normalizeUnit('kg'), 'kg');
  assert.equal(normalizeUnit('Kilograms (kg)'), 'kg');
  assert.equal(normalizeUnit('Grams (g)'), 'g');
  assert.equal(normalizeUnit('Tonnes (t)'), 't');
  assert.equal(normalizeUnit('pcs'), 'pcs');
  assert.equal(normalizeUnit('lbs'), null);

  assert.equal(normalizeQuantity(500, 'g').normalizedQuantity, 0.5);
  assert.equal(normalizeQuantity(1000, 'g').normalizedQuantity, 1);
  assert.equal(normalizeQuantity(1.25, 't').normalizedQuantity, 1250);
  assert.equal(normalizeQuantity(12, 'pcs').baseUnit, 'pcs');
});

test('exact monetary calculations and bulk totals', () => {
  const g500 = calculateLine({ quantity: 500, unit: 'g', ratePerBaseUnit: 200 });
  assert.equal(g500.normalizedQuantity, 0.5);
  assert.equal(g500.grossAmount, 100);
  assert.equal(g500.netAmount, 100);

  const tonne = calculateLine({ quantity: 2, unit: 't', ratePerBaseUnit: 40, deduction: 500, additionalCharges: 100 });
  assert.equal(tonne.normalizedQuantity, 2000);
  assert.equal(tonne.grossAmount, 80000);
  assert.equal(tonne.netAmount, 79600);

  // Floating-point edge case: 0.1 + 0.2 equivalent
  const bulk = calculateBulk([
    { material: 'Aluminium', quantity: 10, unit: 'kg', ratePerBaseUnit: 180 },
    { material: 'Copper', quantity: 5, unit: 'kg', ratePerBaseUnit: 720 },
    { material: 'Iron', quantity: 20, unit: 'kg', ratePerBaseUnit: 40 },
  ]);
  assert.equal(bulk.totalWeightKg, 35);
  assert.equal(bulk.grossAmount, 6200);
  assert.equal(bulk.netAmount, 6200);

  // Small decimal precision
  const tiny = calculateLine({ quantity: 333, unit: 'g', ratePerBaseUnit: 100.33 });
  assert.equal(tiny.grossAmount, 33.41);

  // Tax only when configured
  const taxed = calculateLine({ quantity: 10, unit: 'kg', ratePerBaseUnit: 100, taxPercent: 18 });
  assert.equal(taxed.taxAmount, 180);
  assert.equal(taxed.netAmount, 1180);
});

test('calculation validation rejects invalid inputs', () => {
  assert.throws(() => calculateLine({ quantity: 0, unit: 'kg', ratePerBaseUnit: 100 }));
  assert.throws(() => calculateLine({ quantity: -5, unit: 'kg', ratePerBaseUnit: 100 }));
  assert.throws(() => calculateLine({ quantity: 5, unit: 'kg', ratePerBaseUnit: -10 }));
  assert.throws(() => calculateLine({ quantity: NaN, unit: 'kg', ratePerBaseUnit: 10 }));
  assert.throws(() => calculateLine({ quantity: Infinity, unit: 'kg', ratePerBaseUnit: 10 }));
  assert.throws(() => calculateLine({ quantity: 5, unit: 'invalid', ratePerBaseUnit: 10 }));
  assert.throws(() => calculateLine({ quantity: 1, unit: 'kg', ratePerBaseUnit: 10, deduction: 50 }));
});

test('category resolution and phone validation', () => {
  assert.equal(resolveCategory('Aluminium'), 'Non-Ferrous Metal');
  assert.equal(resolveCategory('Iron'), 'Ferrous Metal');
  assert.equal(resolveCategory('Plastic'), 'Plastic');
  assert.equal(resolveCategory('Paper'), 'Paper');
  assert.equal(resolveCategory('E-Waste'), 'E-Waste');
  assert.equal(validatePhone('+91 98765 43210'), true);
  assert.equal(validatePhone('123'), false);
});

/* ---------- Full HTTP API Integration Tests ---------- */
test('end-to-end API workflow, isolation, transactions, reports, and security', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'scrapit-test-'));
  const dbFile = path.join(tmpDir, 'database.json');
  const uploadsDir = path.join(tmpDir, 'uploads');
  fs.mkdirSync(uploadsDir, { recursive: true });

  // Seed legacy plaintext user to verify migration
  fs.writeFileSync(dbFile, JSON.stringify({
    users: [{ id: 1, name: 'Aditya', email: 'admin@scrapit.com', password: 'scrapit123', role: 'Scrap Manager' }],
    tokens: {},
    inventory: [{ id: 'inv1', material: 'Aluminium', category: 'Metal', quantity: 2, pricePerKg: 180, estimatedValue: 360, date: '12 May 2026' }],
    history: [],
    notifications: [],
    buyers: [{ id: 'b1', name: 'Green Scrap Traders', distance: '2 km', materials: ['Aluminium'], rating: 4.5, reviews: 10, initials: 'GS', phone: '+919876543210' }],
    pricing: [{ material: 'Aluminium', pricePerKg: 180, changePercent: 5.2, trend: 'up', updatedAt: new Date().toISOString() }],
    settings: [{ userId: 1, notifications: { pushScan: true }, preferences: { language: 'English', currency: 'INR (₹)', unit: 'kg' } }],
    messages: [],
    uploads: [],
  }));

  const { app } = createApp({ dataDir: tmpDir, uploadsDir, dbFile });
  const server = app.listen(0);
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  async function api(url, { method = 'GET', token, body, headers = {} } = {}) {
    const h = { 'Content-Type': 'application/json', ...headers };
    if (token) h.Authorization = `Bearer ${token}`;
    const res = await fetch(`${base}${url}`, {
      method,
      headers: h,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const json = await res.json();
    return { status: res.status, json };
  }

  try {
    // 1. Legacy plaintext password was migrated to scrypt hash
    const disk = JSON.parse(fs.readFileSync(dbFile, 'utf-8'));
    assert.ok(disk.users[0].passwordHash.startsWith('scrypt$'));
    assert.equal(disk.users[0].password, undefined);

    // 2. Login works with original credentials; bad login returns 401
    const bad = await api('/api/auth/login', { method: 'POST', body: { email: 'admin@scrapit.com', password: 'wrong' } });
    assert.equal(bad.status, 401);

    const login = await api('/api/auth/login', { method: 'POST', body: { email: 'admin@scrapit.com', password: 'scrapit123', rememberMe: true } });
    assert.equal(login.status, 200);
    const tokenA = login.json.token;
    assert.ok(tokenA);

    // 3. Register second user & test strict isolation
    const regB = await api('/api/auth/register', { method: 'POST', body: { name: 'User B', email: 'b@scrapit.com', phone: '+919800000001', password: 'password123' } });
    assert.equal(regB.status, 201);
    const tokenB = regB.json.token;

    const dup = await api('/api/auth/register', { method: 'POST', body: { name: 'Dup', email: 'b@scrapit.com', password: 'password123' } });
    assert.equal(dup.status, 409);

    const invB = await api('/api/inventory', { token: tokenB });
    assert.equal(invB.json.inventory.length, 0);

    // User B cannot delete User A's inventory
    const steal = await api('/api/inventory/inv1', { method: 'DELETE', token: tokenB });
    assert.equal(steal.status, 404);

    // 4. Demo scan honestly reports deterministic_demo & null confidence
    const scan = await api('/api/scan/analyze', { method: 'POST', token: tokenA, body: { filename: 'copper.jpg' } });
    assert.equal(scan.status, 200);
    assert.equal(scan.json.demo, true);
    assert.equal(scan.json.result.demo, true);
    assert.equal(scan.json.result.confidence, null);

    // 5. Pricing has E-Waste and no fabricated changePercent before history exists
    const pr = await api('/api/pricing', { token: tokenA });
    assert.ok(pr.json.pricing.some((p) => p.material === 'E-Waste'));
    assert.equal(pr.json.pricing.find((p) => p.material === 'Aluminium').changePercent, null);

    // Manual price update records real history & computes exact changePercent
    const updP = await api('/api/pricing/Aluminium', { method: 'PUT', token: tokenA, body: { pricePerKg: 198, note: 'Supplier rate sheet' } });
    assert.equal(updP.status, 200);
    assert.equal(updP.json.price.changePercent, 10);
    assert.equal(updP.json.price.trend, 'up');

    // User B still sees baseline 180 (isolated!)
    const prB = await api('/api/pricing', { token: tokenB });
    assert.equal(prB.json.pricing.find((p) => p.material === 'Aluminium').pricePerKg, 180);

    // 6. Add inventory in grams (unit conversion test)
    const addInv = await api('/api/inventory', {
      method: 'POST',
      token: tokenA,
      body: { material: 'Copper', quantity: 500, unit: 'g', pricePerKg: 720, purchaseRate: 650 },
    });
    assert.equal(addInv.status, 201);
    assert.equal(addInv.json.item.normalizedQty, 0.5);
    assert.equal(addInv.json.item.estimatedValue, 360);
    assert.equal(addInv.json.item.purchaseCost, 325);
    assert.equal(addInv.json.item.unrealizedGainLoss, 35);

    // 7. Create Supplier, Custom Buyer & Atomic Transactions (end-to-end reconciliation!)
    const sup = await api('/api/suppliers', { method: 'POST', token: tokenA, body: { name: 'Metro Metals', phone: '+919811112222', materials: 'Aluminium, Copper' } });
    assert.equal(sup.status, 201);
    const buyer = await api('/api/buyers', { method: 'POST', token: tokenA, body: { name: 'Apex Foundry', phone: '+919822223333', materials: ['Aluminium'] } });
    assert.equal(buyer.status, 201);

    // Configure low-stock threshold for Aluminium
    const setRes = await api('/api/settings', {
      method: 'PUT',
      token: tokenA,
      body: { userId: 999, preferences: { unit: 'Kilograms (kg)' }, lowStockThresholds: { Aluminium: 5 } },
    });
    assert.equal(setRes.status, 200);
    assert.equal(setRes.json.settings.userId, 1); // mass assignment prevented
    assert.equal(setRes.json.settings.preferences.unit, 'kg');

    // Purchase 10 kg Aluminium with idempotency key
    const pBody = { type: 'purchase', material: 'Aluminium', quantity: 10, unit: 'kg', ratePerBaseUnit: 170, partyId: sup.json.supplier.id, clientRequestId: 'req-p-1' };
    const p1 = await api('/api/transactions', { method: 'POST', token: tokenA, body: pBody });
    const p2 = await api('/api/transactions', { method: 'POST', token: tokenA, body: pBody });
    assert.equal(p1.status, 201);
    assert.equal(p1.json.remainingStock, 12); // 2 + 10 = 12 kg
    assert.equal(p2.json.duplicate, true);
    assert.equal(p2.json.transaction.id, p1.json.transaction.id);

    // Attempt overselling 20 kg (must fail atomically!)
    const oversell = await api('/api/transactions', { method: 'POST', token: tokenA, body: { type: 'sale', material: 'Aluminium', quantity: 20, unit: 'kg', ratePerBaseUnit: 200, partyId: buyer.json.buyer.id } });
    assert.equal(oversell.status, 400);
    assert.equal(oversell.json.code, 'INSUFFICIENT_STOCK');

    // Valid sale of 9 kg Aluminium (leaves 3 kg, triggers low-stock alert below 5 kg)
    const sale = await api('/api/transactions', { method: 'POST', token: tokenA, body: { type: 'sale', material: 'Aluminium', quantity: 9, unit: 'kg', ratePerBaseUnit: 200, deduction: 50, additionalCharges: 20, partyId: buyer.json.buyer.id } });
    assert.equal(sale.status, 201);
    assert.equal(sale.json.remainingStock, 3);
    assert.equal(sale.json.transaction.grossAmount, 1800);
    assert.equal(sale.json.transaction.netAmount, 1770);

    // Second adjustment removing 0.5 kg still below threshold -> NO duplicate unread low-stock alert
    const adj = await api('/api/transactions', { method: 'POST', token: tokenA, body: { type: 'adjustment', adjustmentDirection: 'remove', material: 'Aluminium', quantity: 500, unit: 'g', ratePerBaseUnit: 0 } });
    assert.equal(adj.status, 201);
    assert.equal(adj.json.remainingStock, 2.5);
    const notifs = await api('/api/notifications', { token: tokenA });
    const lowStockAlerts = notifs.json.notifications.filter((n) => !n.read && n.alertKey === 'low_stock:aluminium');
    assert.equal(lowStockAlerts.length, 1);

    // 8. Reconcile dashboard analytics & reports
    const dash = await api('/api/analytics/dashboard?range=all', { token: tokenA });
    const invAll = await api('/api/inventory', { token: tokenA });
    assert.equal(dash.json.inventory.totalValuation, invAll.json.summary.totalEstimatedValue);
    assert.equal(dash.json.transactions.purchaseTotal, 1700);
    assert.equal(dash.json.transactions.saleTotal, 1770);
    assert.equal(dash.json.transactions.netTransactionValue, 70);

    const salesRep = await api('/api/reports/summary?type=sales&range=all', { token: tokenA });
    assert.equal(salesRep.json.report.totals.totalNet, 1770);

    const buyerDetail = await api(`/api/buyers/${buyer.json.buyer.id}/transactions`, { token: tokenA });
    assert.equal(buyerDetail.json.buyer.totalTransactionAmount, 1770);

    const supDetail = await api(`/api/suppliers/${sup.json.supplier.id}/transactions`, { token: tokenA });
    assert.equal(supDetail.json.supplier.totalPurchaseAmount, 1700);

    // Cannot delete directory buyer
    const delDir = await api('/api/buyers/b1', { method: 'DELETE', token: tokenA });
    assert.equal(delDir.status, 403);

    // 9. Calculation history save & retrieve
    const calcSave = await api('/api/calculations', {
      method: 'POST',
      token: tokenA,
      body: { title: 'Morning lot', items: [{ material: 'Aluminium', quantity: 10, unit: 'kg', ratePerBaseUnit: 180 }, { material: 'Copper', quantity: 5, unit: 'kg', ratePerBaseUnit: 720 }] },
    });
    assert.equal(calcSave.status, 201);
    assert.equal(calcSave.json.calculation.netAmount, 5400);

    // 10. Upload magic-byte rejection for disguised non-image file
    const form = new FormData();
    form.append('image', new Blob(['not an image at all'], { type: 'image/jpeg' }), 'fake.jpg');
    const badUp = await fetch(`${base}/api/uploads`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}` },
      body: form,
    });
    assert.equal(badUp.status, 400);

    // 11. Logout invalidates token
    const lo = await api('/api/auth/logout', { method: 'POST', token: tokenA });
    assert.equal(lo.status, 200);
    const afterLo = await api('/api/auth/me', { token: tokenA });
    assert.equal(afterLo.status, 401);

    // 12. Contact does not leak notifications to user B
    const beforeNotifB = (await api('/api/notifications', { token: tokenB })).json.notifications.length;
    const contact = await api('/api/contact', { method: 'POST', body: { name: 'Visitor', email: 'v@example.com', subject: 'Help', message: 'Testing contact isolation.' } });
    assert.equal(contact.status, 201);
    const afterNotifB = (await api('/api/notifications', { token: tokenB })).json.notifications.length;
    assert.equal(afterNotifB, beforeNotifB);
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
