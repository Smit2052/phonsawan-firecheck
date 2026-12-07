import crypto from 'node:crypto';
import {
  MAX_PAYLOAD_BYTES,
  checkRateLimit,
  getClientIp,
  jsonResponse,
  validateInspectionPayload,
  verifySameOrigin,
} from './_lib/security.js';

function addDays(dateStr, days) {
  const base = new Date(`${dateStr}T12:00:00Z`);
  base.setUTCDate(base.getUTCDate() + days);
  return base.toISOString().slice(0, 10);
}

function generateReportId(dateOnly) {
  const compactDate = dateOnly.replace(/-/g, '');
  const rand = crypto.randomBytes(2).toString('hex').toUpperCase();
  return `RPT-${compactDate}-${rand}`;
}

/**
 * POST /api/submit
 * Write-Only Cyber-Hardened Proxy for Fire Extinguisher Inspection Reports.
 * - Enforces POST + JSON + Same-Origin + 10KB payload ceiling
 * - Enforces Honeypot + Time-Trap (>= 2s) + per-IP Rate Limiting
 * - Enforces Strict Schema Validation + HTML/Formula Injection Sanitization
 * - Injects API_SECRET_KEY server-side and forwards to GAS_WEBHOOK_URL
 */
export default {
  async fetch(request) {
    if (request.method !== 'POST') {
      return jsonResponse(
        { success: false, error: 'Method Not Allowed' },
        405,
        { Allow: 'POST' }
      );
    }

    // 1. Same-Origin verification
    if (!verifySameOrigin(request)) {
      return jsonResponse(
        { success: false, error: 'คำขอไม่ได้มาจากโดเมนที่อนุญาต' },
        403
      );
    }

    // 2. Content-Type check
    const contentType = request.headers.get('content-type') || '';
    if (!contentType.toLowerCase().includes('application/json')) {
      return jsonResponse(
        { success: false, error: 'Content-Type ต้องเป็น application/json' },
        415
      );
    }

    // 3. Per-IP Rate Limiting (max 15 submissions per 10 minutes)
    const ip = getClientIp(request);
    const rl = checkRateLimit(`submit:${ip}`, 15, 10 * 60 * 1000);
    if (!rl.allowed) {
      return jsonResponse(
        { success: false, error: 'ส่งรายงานถี่เกินกำหนด กรุณารอสักครู่แล้วลองใหม่อีกครั้ง' },
        429,
        { 'Retry-After': String(rl.retryAfterSec) }
      );
    }

    // 4. Strict Payload Size Limit (<= 10 KB)
    const contentLengthHeader = request.headers.get('content-length');
    if (contentLengthHeader && Number(contentLengthHeader) > MAX_PAYLOAD_BYTES) {
      return jsonResponse(
        { success: false, error: 'ขนาดข้อมูลเกินขีดจำกัดที่อนุญาต (สูงสุด 10KB)' },
        413
      );
    }

    let rawText;
    try {
      rawText = await request.text();
    } catch {
      return jsonResponse({ success: false, error: 'ไม่สามารถอ่านข้อมูลคำขอได้' }, 400);
    }

    if (Buffer.byteLength(rawText, 'utf8') > MAX_PAYLOAD_BYTES) {
      return jsonResponse(
        { success: false, error: 'ขนาดข้อมูลเกินขีดจำกัดที่อนุญาต (สูงสุด 10KB)' },
        413
      );
    }

    let body;
    try {
      body = JSON.parse(rawText);
    } catch {
      return jsonResponse({ success: false, error: 'รูปแบบ JSON ไม่ถูกต้อง' }, 400);
    }

    // 5. Strict Schema Validation + Anti-Bot + Sanitization
    const validation = validateInspectionPayload(body);
    if (!validation.ok) {
      return jsonResponse({ success: false, error: validation.error }, validation.status);
    }

    const gasUrl = process.env.GAS_WEBHOOK_URL;
    const secretKey = process.env.API_SECRET_KEY;
    if (!gasUrl || !secretKey) {
      console.error('[api/submit] Missing GAS_WEBHOOK_URL or API_SECRET_KEY environment variable');
      return jsonResponse(
        { success: false, error: 'ระบบยังไม่ได้ตั้งค่าการเชื่อมต่อฐานข้อมูล' },
        503
      );
    }

    const data = validation.data;
    const dateOnly = data.inspectionDate.slice(0, 10);
    const nextDate = addDays(dateOnly, 30);
    const reportId = generateReportId(dateOnly);

    const upstreamPayload = {
      action: 'saveReport',
      secretKey,
      report: {
        id: reportId,
        tankId: data.tankId,
        inspectionYear: data.inspectionYear,
        inspectionDate: data.inspectionDate,
        dateOnly,
        nextDate,
        inspector: data.inspector,
        status: data.status,
        failedCount: data.failedCount,
        checks: data.checks,
        defect: data.defect,
        urgency: data.urgency,
        assignee: data.assignee,
        due: data.due,
      },
    };

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 20000);

      let gasRes;
      try {
        gasRes = await fetch(gasUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
          body: JSON.stringify(upstreamPayload),
          redirect: 'follow',
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timeout);
      }

      if (!gasRes.ok) {
        console.error('[api/submit] Upstream GAS HTTP error:', gasRes.status);
        return jsonResponse(
          { success: false, error: 'ไม่สามารถบันทึกข้อมูลไปยัง Google Sheets ได้ในขณะนี้' },
          502
        );
      }

      const gasText = await gasRes.text();
      let gasJson;
      try {
        gasJson = JSON.parse(gasText);
      } catch {
        console.error('[api/submit] Upstream GAS returned non-JSON response');
        return jsonResponse(
          { success: false, error: 'เซิร์ฟเวอร์ฐานข้อมูลตอบกลับผิดรูปแบบ' },
          502
        );
      }

      if (!gasJson.success) {
        const statusCode = gasJson.code === 'TANK_NOT_FOUND' ? 400 : 502;
        console.error('[api/submit] Upstream GAS rejected request:', gasJson.error);
        return jsonResponse(
          {
            success: false,
            error:
              gasJson.code === 'TANK_NOT_FOUND'
                ? 'ไม่พบรหัสถังดับเพลิงนี้ในระบบฐานข้อมูล'
                : 'ไม่สามารถบันทึกรายงานลงฐานข้อมูลได้',
          },
          statusCode
        );
      }

      return jsonResponse({
        success: true,
        reportId,
        tankId: data.tankId,
        status: data.status,
        nextInspectionDate: nextDate,
      });
    } catch (err) {
      const isAbort = err && err.name === 'AbortError';
      console.error('[api/submit] Upstream request error:', isAbort ? 'Timeout' : err.message);
      return jsonResponse(
        {
          success: false,
          error: isAbort
            ? 'การบันทึกข้อมูลใช้เวลานานเกินกำหนด กรุณาตรวจสอบหรือลองใหม่อีกครั้ง'
            : 'เกิดข้อผิดพลาดในการเชื่อมต่อฐานข้อมูล',
        },
        isAbort ? 504 : 502
      );
    }
  },
};
