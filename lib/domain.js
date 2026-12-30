/* ============================================================
   SCRAPIT — Pure Domain Logic (Calculations, Units, Validation)
   Shared by server.js and automated tests.
   ============================================================ */

'use strict';

const WEIGHT_UNITS = Object.freeze({
  g: { label: 'Grams (g)', toKgNum: 1, toKgDen: 1000, family: 'weight' },
  kg: { label: 'Kilograms (kg)', toKgNum: 1, toKgDen: 1, family: 'weight' },
  t: { label: 'Tonnes (t)', toKgNum: 1000, toKgDen: 1, family: 'weight' },
});

const COUNT_UNITS = Object.freeze({
  pcs: { label: 'Pieces (pcs)', family: 'count' },
});

const ALL_UNITS = Object.freeze({ ...WEIGHT_UNITS, ...COUNT_UNITS });

const CATEGORY_LIST = Object.freeze([
  'Ferrous Metal',
  'Non-Ferrous Metal',
  'Plastic',
  'Paper',
  'E-Waste',
  'Other',
]);

const MATERIAL_DEFAULTS = Object.freeze({
  Aluminium: { price: 180, category: 'Non-Ferrous Metal', legacyCategory: 'Metal', defaultUnit: 'kg' },
  Copper: { price: 720, category: 'Non-Ferrous Metal', legacyCategory: 'Metal', defaultUnit: 'kg' },
  Brass: { price: 480, category: 'Non-Ferrous Metal', legacyCategory: 'Metal', defaultUnit: 'kg' },
  'Stainless Steel': { price: 110, category: 'Non-Ferrous Metal', legacyCategory: 'Metal', defaultUnit: 'kg' },
  Iron: { price: 40, category: 'Ferrous Metal', legacyCategory: 'Metal', defaultUnit: 'kg' },
  Steel: { price: 45, category: 'Ferrous Metal', legacyCategory: 'Metal', defaultUnit: 'kg' },
  Plastic: { price: 30, category: 'Plastic', legacyCategory: 'Plastic', defaultUnit: 'kg' },
  Paper: { price: 15, category: 'Paper', legacyCategory: 'Paper', defaultUnit: 'kg' },
  Cardboard: { price: 12, category: 'Paper', legacyCategory: 'Paper', defaultUnit: 'kg' },
  'E-Waste': { price: 120, category: 'E-Waste', legacyCategory: 'E-Waste', defaultUnit: 'kg' },
});

function normalizeUnit(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (!s) return 'kg';
  if (s === 'kg' || s === 'kgs' || s === 'kilogram' || s === 'kilograms' || s.includes('(kg)')) return 'kg';
  if (s === 'g' || s === 'gm' || s === 'gms' || s === 'gram' || s === 'grams' || s.includes('(g)')) return 'g';
  if (s === 't' || s === 'ton' || s === 'tons' || s === 'tonne' || s === 'tonnes' || s.includes('(t)')) return 't';
  if (s === 'pcs' || s === 'pc' || s === 'piece' || s === 'pieces' || s.includes('(pcs)')) return 'pcs';
  return null;
}

function unitFamily(unit) {
  const norm = normalizeUnit(unit);
  if (!norm) return null;
  return ALL_UNITS[norm].family;
}

function isFinitePositive(val) {
  const n = Number(val);
  return Number.isFinite(n) && n > 0;
}

function isFiniteNonNegative(val) {
  const n = Number(val);
  return Number.isFinite(n) && n >= 0;
}

/**
 * Exact BigInt-backed decimal scaling to avoid IEEE-754 drift.
 * Parses numbers or numeric strings into a BigInt scaled by 10^scale.
 */
function parseScaled(input, scale) {
  const n = typeof input === 'number' ? input : Number(input);
  if (!Number.isFinite(n)) {
    throw new Error('Value must be a finite number.');
  }
  const str = typeof input === 'string'
    ? input.trim()
    : formatPlainNumber(n);
  if (!/^-?\d+(\.\d+)?$/.test(str)) {
    throw new Error('Invalid decimal format.');
  }
  const neg = str.startsWith('-');
  const abs = neg ? str.slice(1) : str;
  const [intPart, fracPart = ''] = abs.split('.');
  const padded = (fracPart + '0'.repeat(scale + 1)).slice(0, scale + 1);
  const mainFrac = padded.slice(0, scale);
  const roundDigit = Number(padded[scale] || '0');
  let big = BigInt(intPart + mainFrac);
  if (roundDigit >= 5) big += 1n;
  return neg ? -big : big;
}

function formatPlainNumber(n) {
  if (!Number.isFinite(n)) return '0';
  const s = n.toString();
  if (!s.includes('e') && !s.includes('E')) return s;
  return n.toFixed(10).replace(/\.?0+$/, '');
}

function roundHalfUp(value, decimals = 2) {
  const scale = decimals;
  const big = parseScaled(value, scale);
  return Number(big) / Math.pow(10, scale);
}

function toPaise(amount) {
  return Number(parseScaled(amount, 2));
}

function fromPaise(paise) {
  return Math.round(paise) / 100;
}

/**
 * Converts quantity to base unit:
 * - weight family -> kg (integer-accurate scaling)
 * - count family  -> pcs
 */
function normalizeQuantity(quantity, unit) {
  const norm = normalizeUnit(unit);
  if (!norm) throw new Error(`Unsupported unit: ${unit}`);
  const q = Number(quantity);
  if (!Number.isFinite(q)) throw new Error('Quantity must be a finite number.');

  if (WEIGHT_UNITS[norm]) {
    const info = WEIGHT_UNITS[norm];
    // Preserve up to 6 decimals in kg so 1 g = 0.001 kg, 0.5 g = 0.0005 kg exactly.
    const scaled = parseScaled(q, 6);
    const kgScaled = (scaled * BigInt(info.toKgNum)) / BigInt(info.toKgDen);
    return {
      unit: norm,
      baseUnit: 'kg',
      family: 'weight',
      originalQuantity: roundHalfUp(q, 4),
      normalizedQuantity: Number(kgScaled) / 1e6,
    };
  }
  return {
    unit: 'pcs',
    baseUnit: 'pcs',
    family: 'count',
    originalQuantity: roundHalfUp(q, 2),
    normalizedQuantity: roundHalfUp(q, 2),
  };
}

function calculateLine({
  quantity,
  unit = 'kg',
  ratePerBaseUnit,
  deduction = 0,
  additionalCharges = 0,
  taxPercent = 0,
  allowZeroQuantity = false,
}) {
  const normUnit = normalizeUnit(unit);
  if (!normUnit) {
    throw new Error(`Unsupported unit: ${unit}. Supported units are g, kg, t, pcs.`);
  }
  const qNum = Number(quantity);
  const rNum = Number(ratePerBaseUnit);
  const dNum = Number(deduction || 0);
  const cNum = Number(additionalCharges || 0);
  const tNum = Number(taxPercent || 0);

  if (!Number.isFinite(qNum) || (allowZeroQuantity ? qNum < 0 : qNum <= 0)) {
    throw new Error(allowZeroQuantity ? 'Quantity must be zero or greater.' : 'Quantity must be greater than zero.');
  }
  if (!Number.isFinite(rNum) || rNum < 0) {
    throw new Error('Rate must be zero or greater.');
  }
  if (!Number.isFinite(dNum) || dNum < 0) {
    throw new Error('Deduction cannot be negative.');
  }
  if (!Number.isFinite(cNum) || cNum < 0) {
    throw new Error('Additional charges cannot be negative.');
  }
  if (!Number.isFinite(tNum) || tNum < 0 || tNum > 100) {
    throw new Error('Tax percent must be between 0 and 100.');
  }

  const norm = normalizeQuantity(qNum, normUnit);
  // Compute gross in high precision using BigInt:
  // qty scaled by 10^6, rate scaled by 10^4 => product scaled by 10^10 => round to paise (10^2)
  const qtyScaled = parseScaled(norm.normalizedQuantity, 6);
  const rateScaled = parseScaled(rNum, 4);
  const prod = qtyScaled * rateScaled; // scale 10^10
  const divisor = 100000000n; // 10^8
  const half = divisor / 2n;
  const grossPaise = Number((prod + (prod >= 0n ? half : -half)) / divisor);

  const deductionPaise = toPaise(dNum);
  const additionalChargesPaise = toPaise(cNum);
  const subtotalPaise = grossPaise - deductionPaise + additionalChargesPaise;
  if (subtotalPaise < 0) {
    throw new Error('Deductions cannot exceed gross amount plus additional charges.');
  }
  // Optional tax only if user explicitly configured taxPercent > 0
  const taxBig = BigInt(subtotalPaise) * parseScaled(tNum, 4);
  const taxDiv = 1000000n; // 100 * 10^4
  const taxPaise = Number((taxBig + taxDiv / 2n) / taxDiv);
  const netPaise = subtotalPaise + taxPaise;

  return {
    unit: norm.unit,
    baseUnit: norm.baseUnit,
    family: norm.family,
    originalQuantity: norm.originalQuantity,
    normalizedQuantity: norm.normalizedQuantity,
    ratePerBaseUnit: roundHalfUp(rNum, 2),
    grossAmount: fromPaise(grossPaise),
    deduction: fromPaise(deductionPaise),
    additionalCharges: fromPaise(additionalChargesPaise),
    taxPercent: roundHalfUp(tNum, 2),
    taxAmount: fromPaise(taxPaise),
    netAmount: fromPaise(netPaise),
  };
}

function calculateBulk(lines, taxPercent = 0) {
  if (!Array.isArray(lines) || lines.length === 0) {
    throw new Error('At least one line item is required.');
  }
  const items = [];
  let grossPaise = 0;
  let deductionPaise = 0;
  let chargesPaise = 0;
  let totalWeightKgScaled = 0n;
  let totalPiecesScaled = 0n;

  for (const line of lines) {
    const calc = calculateLine({
      quantity: line.quantity,
      unit: line.unit || 'kg',
      ratePerBaseUnit: line.ratePerBaseUnit,
      deduction: line.deduction || 0,
      additionalCharges: line.additionalCharges || 0,
      taxPercent: 0, // Tax applied once on combined subtotal
    });
    items.push({
      material: String(line.material || '').trim(),
      ...calc,
    });
    grossPaise += toPaise(calc.grossAmount);
    deductionPaise += toPaise(calc.deduction);
    chargesPaise += toPaise(calc.additionalCharges);
    if (calc.family === 'weight') {
      totalWeightKgScaled += parseScaled(calc.normalizedQuantity, 6);
    } else {
      totalPiecesScaled += parseScaled(calc.normalizedQuantity, 2);
    }
  }

  const subtotalPaise = grossPaise - deductionPaise + chargesPaise;
  if (subtotalPaise < 0) {
    throw new Error('Total deductions cannot exceed gross amount plus additional charges.');
  }
  const tNum = Number(taxPercent || 0);
  if (!Number.isFinite(tNum) || tNum < 0 || tNum > 100) {
    throw new Error('Tax percent must be between 0 and 100.');
  }
  const taxBig = BigInt(subtotalPaise) * parseScaled(tNum, 4);
  const taxDiv = 1000000n;
  const taxPaise = Number((taxBig + taxDiv / 2n) / taxDiv);
  const netPaise = subtotalPaise + taxPaise;

  return {
    items,
    totalWeightKg: Number(totalWeightKgScaled) / 1e6,
    totalPieces: Number(totalPiecesScaled) / 100,
    grossAmount: fromPaise(grossPaise),
    deduction: fromPaise(deductionPaise),
    additionalCharges: fromPaise(chargesPaise),
    taxPercent: roundHalfUp(tNum, 2),
    taxAmount: fromPaise(taxPaise),
    netAmount: fromPaise(netPaise),
  };
}

function resolveCategory(material, explicitCategory) {
  const mat = String(material || '').trim();
  const exp = String(explicitCategory || '').trim();
  if (exp && CATEGORY_LIST.includes(exp)) return exp;
  const direct = Object.entries(MATERIAL_DEFAULTS).find(
    ([k]) => k.toLowerCase() === mat.toLowerCase()
  );
  if (direct) return direct[1].category;
  if (exp.toLowerCase() === 'metal') return 'Non-Ferrous Metal';
  if (exp.toLowerCase().includes('ferrous') && !exp.toLowerCase().includes('non')) return 'Ferrous Metal';
  if (exp.toLowerCase().includes('non-ferrous')) return 'Non-Ferrous Metal';
  if (exp.toLowerCase().includes('plastic')) return 'Plastic';
  if (exp.toLowerCase().includes('paper') || exp.toLowerCase().includes('cardboard')) return 'Paper';
  if (exp.toLowerCase().includes('e-waste') || exp.toLowerCase().includes('electr')) return 'E-Waste';
  return 'Other';
}

function categoryMatches(itemCategory, filter) {
  if (!filter || filter === 'All') return true;
  if (filter === 'Metal') {
    return itemCategory === 'Metal' || itemCategory === 'Ferrous Metal' || itemCategory === 'Non-Ferrous Metal';
  }
  return itemCategory === filter;
}

function formatDateDisplay(isoOrDate) {
  const d = isoOrDate ? new Date(isoOrDate) : new Date();
  if (Number.isNaN(d.getTime())) return String(isoOrDate || '');
  return d.toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' });
}

function dateGroupLabel(ts) {
  const d = new Date(Number(ts) || Date.now());
  const now = new Date();
  const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
  const startTarget = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  const diffDays = Math.round((startToday - startTarget) / 86400000);
  if (diffDays === 0) return 'Today';
  if (diffDays === 1) return 'Yesterday';
  return d.toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' });
}

function validatePhone(phone) {
  const s = String(phone || '').trim();
  if (!s) return true; // optional where allowed
  const digits = s.replace(/\D/g, '');
  return digits.length >= 7 && digits.length <= 15 && /^[+\d\s\-()]+$/.test(s);
}

function isValidImageMagic(filePath, ext) {
  const fs = require('fs');
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const buf = Buffer.alloc(12);
    const read = fs.readSync(fd, buf, 0, 12, 0);
    if (read < 4) return false;
    if (ext === '.jpg' || ext === '.jpeg') {
      return buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
    }
    if (ext === '.png') {
      return buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47;
    }
    if (ext === '.webp') {
      return read >= 12 &&
        buf.toString('ascii', 0, 4) === 'RIFF' &&
        buf.toString('ascii', 8, 12) === 'WEBP';
    }
    return false;
  } catch {
    return false;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

module.exports = {
  WEIGHT_UNITS,
  COUNT_UNITS,
  ALL_UNITS,
  CATEGORY_LIST,
  MATERIAL_DEFAULTS,
  normalizeUnit,
  unitFamily,
  isFinitePositive,
  isFiniteNonNegative,
  parseScaled,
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
};
