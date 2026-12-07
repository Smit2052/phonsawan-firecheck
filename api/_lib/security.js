/**
 * Shared Cyber-Hardening & Validation Utilities
 * Phonsawan Hospital Fire Extinguisher Inspection System (Write-Only)
 */

export const MAX_PAYLOAD_BYTES = 10 * 1024; // 10 KB strict limit
export const MIN_SUBMIT_ELAPSED_MS = 2000;  // 2 seconds Time-Trap minimum
export const MAX_SUBMIT_ELAPSED_MS = 24 * 60 * 60 * 1000; // 24 hours max form age

export const CHECKLIST_ITEMS = Object.freeze([
  'ตำแหน่งติดตั้งเข้าถึงได้',
  'ป้ายและสัญลักษณ์ชัดเจน',
  'สลักนิรภัยอยู่ครบ',
  'ซีลไม่ชำรุด',
  'เกจแรงดันอยู่ในช่วงปกติ',
  'สายฉีดและหัวฉีดไม่อุดตัน',
  'ตัวถังไม่เป็นสนิมหรือบุบ',
  'ไม่มีสิ่งกีดขวาง',
  'วันหมดอายุและการบำรุงรักษาถูกต้อง',
]);

export const ALLOWED_CHECK_RESULTS = new Set(['ผ่าน', 'ไม่ผ่าน', 'ไม่เกี่ยวข้อง']);
export const ALLOWED_URGENCY = new Set(['สูง', 'ปานกลาง', 'ต่ำ']);

const TANK_ID_REGEX = /^[A-Z0-9][A-Z0-9_-]{1,29}$/;
const DATETIME_LOCAL_REGEX = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/;
const DATE_ONLY_REGEX = /^(\d{4})-(\d{2})-(\d{2})$/;
const FORMULA_TRIGGER_REGEX = /^[\s]*[=+\-@\t\r]/;

// In-memory sliding-window rate limiter per warm Serverless instance
const rateLimitBuckets = new Map();

export function getClientIp(request) {
  const xff = request.headers.get('x-forwarded-for');
  if (xff) {
    return xff.split(',')[0].trim().slice(0, 64);
  }
  const realIp = request.headers.get('x-real-ip');
  return (realIp || 'unknown').trim().slice(0, 64);
}

/**
 * Basic sliding-window rate limit (per warm serverless instance).
 * Returns { allowed, remaining, retryAfterSec }.
 */
export function checkRateLimit(bucketKey, maxRequests, windowMs) {
  const now = Date.now();
  const windowStart = now - windowMs;

  // Periodic cleanup to avoid unbounded memory growth
  if (rateLimitBuckets.size > 500) {
    for (const [k, timestamps] of rateLimitBuckets.entries()) {
      const active = timestamps.filter((t) => t > windowStart);
      if (active.length === 0) rateLimitBuckets.delete(k);
      else rateLimitBuckets.set(k, active);
    }
  }

  const history = (rateLimitBuckets.get(bucketKey) || []).filter((t) => t > windowStart);
  if (history.length >= maxRequests) {
    const oldest = history[0];
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    rateLimitBuckets.set(bucketKey, history);
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  history.push(now);
  rateLimitBuckets.set(bucketKey, history);
  return { allowed: true, remaining: maxRequests - history.length, retryAfterSec: 0 };
}

/**
 * Verify request originates from the same host (blocks cross-site POST forgery).
 */
export function verifySameOrigin(request) {
  const origin = request.headers.get('origin');
  if (!origin) return true; // Non-browser or same-origin requests without Origin header
  const host = request.headers.get('x-forwarded-host') || request.headers.get('host');
  if (!host) return false;
  try {
    const originHost = new URL(origin).host.toLowerCase();
    return originHost === host.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * Strip ASCII control characters (preserving tabs/newlines where requested for formula check).
 */
export function stripUnsafeControlChars(str, allowNewlines = false) {
  if (typeof str !== 'string') return '';
  // Keep \t and \r intact until formula neutralization if at start; strip null bytes & C0 controls
  const cleaned = allowNewlines
    ? str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    : str.replace(/[\x00-\x08\x0A-\x0C\x0E-\x1F\x7F]/g, ' ');
  return cleaned;
}

/**
 * Escape HTML special characters to prevent XSS.
 */
export function sanitizeHtml(str) {
  return String(str).replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case '&': return '&amp;';
      case '<': return '&lt;';
      case '>': return '&gt;';
      case '"': return '&quot;';
      case "'": return '&#39;';
      default: return ch;
    }
  });
}

/**
 * Neutralize Spreadsheet/CSV Formula Injection.
 * Any value starting with =, +, -, @, \t, or \r (ignoring leading spaces)
 * is prefixed with a single quote (') so Sheets treats it strictly as plain text.
 */
export function neutralizeFormula(str) {
  if (typeof str !== 'string' || str.length === 0) return '';
  if (FORMULA_TRIGGER_REGEX.test(str)) {
    return `'${str.replace(/[\t\r]/g, ' ').trim()}`;
  }
  return str.replace(/[\t\r]/g, ' ').trim();
}

/**
 * Full text sanitization pipeline:
 * 1. Check formula trigger BEFORE stripping leading \t/\r
 * 2. Strip control characters
 * 3. Escape HTML special characters
 * 4. Apply formula-injection prefix if triggered
 */
export function sanitizeField(raw, { maxLength = 200, allowNewlines = false } = {}) {
  if (typeof raw !== 'string') return '';
  const hasFormulaTrigger = FORMULA_TRIGGER_REGEX.test(raw);
  const cleaned = stripUnsafeControlChars(raw, allowNewlines).replace(/[\t\r]/g, ' ').trim();
  const truncated = cleaned.slice(0, maxLength);
  const escaped = sanitizeHtml(truncated);
  if (hasFormulaTrigger || FORMULA_TRIGGER_REGEX.test(escaped)) {
    return `'${escaped}`;
  }
  return escaped;
}

/**
 * Validate calendar date YYYY-MM-DD strictly.
 */
export function isValidCalendarDate(dateStr) {
  const m = DATE_ONLY_REGEX.exec(dateStr);
  if (!m) return false;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  if (year < 2020 || year > 2100 || month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  const d = new Date(Date.UTC(year, month - 1, day));
  return d.getUTCFullYear() === year && d.getUTCMonth() === month - 1 && d.getUTCDate() === day;
}

/**
 * Validate datetime-local string YYYY-MM-DDTHH:mm strictly.
 */
export function isValidDateTimeLocal(dtStr) {
  const m = DATETIME_LOCAL_REGEX.exec(dtStr);
  if (!m) return false;
  const datePart = `${m[1]}-${m[2]}-${m[3]}`;
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  if (!isValidCalendarDate(datePart)) return false;
  return hour >= 0 && hour <= 23 && minute >= 0 && minute <= 59;
}

/**
 * Validate and sanitize full inspection submission payload.
 * Returns { ok: true, data } or { ok: false, status, error }.
 */
export function validateInspectionPayload(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, status: 400, error: 'รูปแบบข้อมูลไม่ถูกต้อง' };
  }

  // 1. Honeypot check
  if (typeof body.website === 'string' && body.website.trim().length > 0) {
    return { ok: false, status: 400, error: 'ไม่สามารถประมวลผลคำขอได้' };
  }

  // 2. Time-Trap check (>= 2 seconds since form load)
  const formLoadedAt = Number(body.formLoadedAt);
  const now = Date.now();
  if (!Number.isFinite(formLoadedAt) || formLoadedAt <= 0) {
    return { ok: false, status: 400, error: 'ข้อมูลเวลาโหลดหน้าฟอร์มไม่ถูกต้อง กรุณารีเฟรชหน้าเว็บ' };
  }
  const elapsed = now - formLoadedAt;
  if (elapsed < MIN_SUBMIT_ELAPSED_MS) {
    return { ok: false, status: 429, error: 'ส่งข้อมูลเร็วผิดปกติ กรุณาตรวจสอบรายละเอียดก่อนส่งอีกครั้ง' };
  }
  if (elapsed > MAX_SUBMIT_ELAPSED_MS) {
    return { ok: false, status: 400, error: 'หน้าฟอร์มหมดอายุการใช้งาน กรุณารีเฟรชหน้าเว็บก่อนส่งใหม่' };
  }

  // 3. Tank ID strict regex
  if (typeof body.tankId !== 'string' || !TANK_ID_REGEX.test(body.tankId.trim())) {
    return { ok: false, status: 400, error: 'รหัสถังดับเพลิงไม่ถูกต้อง' };
  }
  const tankId = body.tankId.trim();

  // 4. Inspector name
  if (typeof body.inspector !== 'string' || body.inspector.trim().length < 2 || body.inspector.trim().length > 100) {
    return { ok: false, status: 400, error: 'กรุณาระบุชื่อผู้ตรวจ (2–100 ตัวอักษร)' };
  }
  const inspector = sanitizeField(body.inspector, { maxLength: 100 });

  // 5. Inspection date & year
  if (typeof body.inspectionDate !== 'string' || !isValidDateTimeLocal(body.inspectionDate.trim())) {
    return { ok: false, status: 400, error: 'รูปแบบวันที่และเวลาตรวจไม่ถูกต้อง' };
  }
  const inspectionDate = body.inspectionDate.trim();
  const ceYear = Number(inspectionDate.slice(0, 4));
  const expectedBeYear = ceYear + 543;

  const rawYear = Number(body.inspectionYear);
  const inspectionYear = Number.isInteger(rawYear) && rawYear >= 2560 && rawYear <= 2650
    ? rawYear
    : expectedBeYear;

  // 6. Checklist (strictly 9 items with allowed enum results)
  if (!Array.isArray(body.checks) || body.checks.length !== CHECKLIST_ITEMS.length) {
    return { ok: false, status: 400, error: 'รายการตรวจเช็คต้องมีครบทั้ง 9 หัวข้อ' };
  }

  const sanitizedChecks = [];
  let failedCount = 0;

  for (let i = 0; i < CHECKLIST_ITEMS.length; i++) {
    const entry = body.checks[i];
    if (!entry || typeof entry !== 'object') {
      return { ok: false, status: 400, error: `ข้อมูลหัวข้อตรวจที่ ${i + 1} ไม่ถูกต้อง` };
    }
    const result = typeof entry.result === 'string' ? entry.result.trim() : '';
    if (!ALLOWED_CHECK_RESULTS.has(result)) {
      return { ok: false, status: 400, error: `ผลตรวจหัวข้อที่ ${i + 1} ต้องเป็น ผ่าน, ไม่ผ่าน หรือ ไม่เกี่ยวข้อง เท่านั้น` };
    }
    const rawNote = entry.note == null ? '' : entry.note;
    if (typeof rawNote !== 'string' || rawNote.length > 200) {
      return { ok: false, status: 400, error: `หมายเหตุหัวข้อที่ ${i + 1} ยาวเกินกำหนด (สูงสุด 200 ตัวอักษร)` };
    }
    if (result === 'ไม่ผ่าน') failedCount++;

    sanitizedChecks.push({
      item: CHECKLIST_ITEMS[i],
      result,
      note: sanitizeField(rawNote, { maxLength: 200 }),
    });
  }

  const hasFailure = failedCount > 0;
  const status = hasFailure ? 'ไม่ผ่าน' : 'ผ่าน';

  // 7. Defect fields (strictly required if hasFailure, cleared otherwise)
  let defect = '';
  let urgency = '';
  let assignee = '';
  let due = '';

  if (hasFailure) {
    if (typeof body.defect !== 'string' || body.defect.trim().length < 2 || body.defect.trim().length > 500) {
      return { ok: false, status: 400, error: 'กรุณาระบุรายละเอียดข้อบกพร่อง (2–500 ตัวอักษร)' };
    }
    const rawUrgency = typeof body.urgency === 'string' ? body.urgency.trim() : '';
    if (!ALLOWED_URGENCY.has(rawUrgency)) {
      return { ok: false, status: 400, error: 'ระดับความเร่งด่วนต้องเป็น สูง, ปานกลาง หรือ ต่ำ เท่านั้น' };
    }
    if (typeof body.assignee !== 'string' || body.assignee.trim().length < 2 || body.assignee.trim().length > 100) {
      return { ok: false, status: 400, error: 'กรุณาระบุผู้รับผิดชอบดำเนินการ (2–100 ตัวอักษร)' };
    }
    const rawDue = typeof body.due === 'string' ? body.due.trim() : '';
    if (!isValidCalendarDate(rawDue)) {
      return { ok: false, status: 400, error: 'รูปแบบกำหนดวันแก้ไขไม่ถูกต้อง' };
    }

    defect = sanitizeField(body.defect, { maxLength: 500, allowNewlines: true });
    urgency = rawUrgency;
    assignee = sanitizeField(body.assignee, { maxLength: 100 });
    due = rawDue;
  }

  return {
    ok: true,
    data: {
      tankId,
      inspector,
      inspectionYear,
      inspectionDate,
      status,
      hasFailure,
      failedCount,
      checks: sanitizedChecks,
      defect,
      urgency,
      assignee,
      due,
    },
  };
}

/**
 * Standard JSON Response helper with strict no-store security headers.
 */
export function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, private',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    },
  });
}
