# แบบฟอร์มตรวจเช็คถังดับเพลิง (โรงพยาบาลโพนสวรรค์)

ระบบบันทึกผลตรวจเช็คถังดับเพลิงหน้างานแบบ **Write-Only & Cyber-Hardened** บน Vercel Serverless + Google Apps Script + Google Sheets

## โครงสร้างโปรเจกต์
- `index.html` — หน้าฟอร์มหน้างานแบบ Single-File Mobile-First (ไม่มีหน้ารายงาน/แอดมิน/ล็อกอิน/อัปโหลดรูป)
- `api/tanks.js` — Serverless Proxy แบบ Read-Only คืนเฉพาะรหัสถังและตำแหน่งติดตั้งสำหรับ Dropdown / QR Code (`?tank=FE-A101`)
- `api/submit.js` — Serverless Proxy แบบ Write-Only พร้อมตรวจสอบ Schema, Payload Limit (10KB), Honeypot, Time-Trap (>= 2s), Rate Limiting, XSS & Formula Injection Defense
- `api/_lib/security.js` — ไลบรารีตรวจสอบความปลอดภัยและ Sanitize ข้อมูล (ไม่เปิดเป็น Public Endpoint)
- `vercel.json` — Production Security Headers (`CSP` แบบ SHA-256 Hash, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HSTS`)
- `gas/Code.gs` — โค้ด Google Apps Script สำหรับจัดการแผ่นงาน `Tanks` และ `Reports` ใน Google Sheets

## Environment Variables (Vercel)
- `GAS_WEBHOOK_URL` — Web App URL ของ Google Apps Script
- `API_SECRET_KEY` — รหัสลับที่ตรงกับ Script Properties บน Google Apps Script
