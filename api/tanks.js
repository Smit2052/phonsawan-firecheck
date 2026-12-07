import {
  checkRateLimit,
  getClientIp,
  jsonResponse,
  sanitizeField,
} from './_lib/security.js';

/**
 * GET /api/tanks
 * Read-Only Vercel Serverless Function Proxy.
 * Returns ONLY tank ID and installation metadata (building, floor, zone, type, size)
 * for dropdown & QR code selection — strictly excludes inspection history, status,
 * defect details, or inspector names.
 */
export default {
  async fetch(request) {
    if (request.method !== 'GET') {
      return jsonResponse(
        { success: false, error: 'Method Not Allowed' },
        405,
        { Allow: 'GET' }
      );
    }

    // Basic per-IP rate limit (60 requests per 5 minutes)
    const ip = getClientIp(request);
    const rl = checkRateLimit(`tanks:${ip}`, 60, 5 * 60 * 1000);
    if (!rl.allowed) {
      return jsonResponse(
        { success: false, error: 'มีการเรียกใช้งานถี่เกินไป กรุณารอสักครู่แล้วลองใหม่' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    const gasUrl = process.env.GAS_WEBHOOK_URL;
    const secretKey = process.env.API_SECRET_KEY;

    if (!gasUrl || !secretKey) {
      console.error('[api/tanks] Missing GAS_WEBHOOK_URL or API_SECRET_KEY environment variable');
      return jsonResponse(
        { success: false, error: 'ระบบยังไม่ได้ตั้งค่าการเชื่อมต่อฐานข้อมูล' },
        503
      );
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 15000);

      let gasRes;
      try {
        gasRes = await fetch(gasUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
          body: JSON.stringify({
            action: 'getTanks',
            secretKey,
          }),
          redirect: 'follow',
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timeout);
      }

      if (!gasRes.ok) {
        console.error('[api/tanks] Upstream GAS HTTP error:', gasRes.status);
        return jsonResponse(
          { success: false, error: 'ไม่สามารถดึงข้อมูลรายการถังดับเพลิงจากฐานข้อมูลได้' },
          502
        );
      }

      const text = await gasRes.text();
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        console.error('[api/tanks] Upstream GAS returned non-JSON payload');
        return jsonResponse(
          { success: false, error: 'รูปแบบข้อมูลจากฐานข้อมูลไม่ถูกต้อง' },
          502
        );
      }

      if (!parsed.success || !Array.isArray(parsed.tanks)) {
        console.error('[api/tanks] Upstream GAS error:', parsed.error || 'Unknown');
        return jsonResponse(
          { success: false, error: 'ไม่สามารถโหลดรายการถังดับเพลิงได้' },
          502
        );
      }

      // Strictly whitelist ONLY non-sensitive installation metadata (no history/status/defects)
      const safeTanks = parsed.tanks
        .filter((t) => t && typeof t.id === 'string' && t.id.trim().length > 0)
        .map((t) => ({
          id: String(t.id).trim().slice(0, 30),
          building: sanitizeField(String(t.building || ''), { maxLength: 100 }),
          floor: sanitizeField(String(t.floor || ''), { maxLength: 30 }),
          zone: sanitizeField(String(t.zone || ''), { maxLength: 120 }),
          type: sanitizeField(String(t.type || ''), { maxLength: 60 }),
          size: sanitizeField(String(t.size || ''), { maxLength: 40 }),
        }));

      return jsonResponse(
        { success: true, tanks: safeTanks },
        200,
        { 'Cache-Control': 'no-store, private' }
      );
    } catch (err) {
      const isAbort = err && err.name === 'AbortError';
      console.error('[api/tanks] Fetch failed:', isAbort ? 'Timeout' : err.message);
      return jsonResponse(
        {
          success: false,
          error: isAbort
            ? 'การเชื่อมต่อฐานข้อมูลหมดเวลา กรุณาลองใหม่อีกครั้ง'
            : 'เกิดข้อผิดพลาดในการเชื่อมต่อฐานข้อมูล',
        },
        isAbort ? 504 : 502
      );
    }
  },
};
