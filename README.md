# แบบฟอร์มตรวจเช็คถังดับเพลิง (โรงพยาบาลโพนสวรรค์)

ระบบบันทึกผลตรวจเช็คถังดับเพลิงหน้างานแบบ **Write-Only & Cyber-Hardened** บน Vercel Serverless + Google Apps Script + Google Sheets

## สถาปัตยกรรมฐานข้อมูลแบบแยกไฟล์ (Split Operational / History)
เพื่อความเร็วสูงสุดและป้องกันไฟล์หลักบวมเมื่อใช้งานระยะยาว ระบบแยกฐานข้อมูลเป็น 2 ไฟล์ Google Sheets:
1. **Active Operational Sheet (ไฟล์หลักที่รัน Apps Script):** เก็บเฉพาะแผ่นงาน `Tanks` (ข้อมูลถังดับเพลิงและสถานะล่าสุดเท่านั้น) และ `HistoryIndex` (ดัชนีลิงก์ไปยังไฟล์ประวัติ) ทำให้ `GET /api/tanks` ไม่ต้องแตะข้อมูลประวัติย้อนหลังเลย
2. **Dedicated History Log Sheet (ไฟล์ประวัติย้อนหลังแยกต่างหาก):** เก็บรายงานการตรวจทั้งหมดโดยแบ่งแท็บอัตโนมัติตามปี พ.ศ. (`Reports_2569`, `Reports_2570`, ...) ผ่าน Script Property `HISTORY_SPREADSHEET_ID`

## โครงสร้างโปรเจกต์
- `index.html` — หน้าฟอร์มหน้างานแบบ Single-File Mobile-First (ไม่มีหน้ารายงาน/แอดมิน/ล็อกอิน/อัปโหลดรูป)
- `api/tanks.js` — Serverless Proxy แบบ Read-Only คืนเฉพาะรหัสถังและตำแหน่งติดตั้งสำหรับ Dropdown / QR Code (`?tank=FE-A101`)
- `api/submit.js` — Serverless Proxy แบบ Write-Only พร้อมตรวจสอบ Schema, Payload Limit (10KB), Honeypot, Time-Trap (>= 2s), Rate Limiting, XSS & Formula Injection Defense
- `api/_lib/security.js` — ไลบรารีตรวจสอบความปลอดภัยและ Sanitize ข้อมูล (ไม่เปิดเป็น Public Endpoint)
- `vercel.json` — Production Security Headers (`CSP` แบบ SHA-256 Hash, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `HSTS`)
- `gas/Code.gs` — โค้ด Google Apps Script สำหรับจัดการไฟล์หลัก (`Tanks`, `HistoryIndex`) และไฟล์ประวัติย้อนหลัง (`Reports_<พ.ศ.>`)

## Environment Variables & Script Properties
- **Vercel:** `GAS_WEBHOOK_URL`, `API_SECRET_KEY`
- **Google Apps Script (Script Properties):** `API_SECRET_KEY`, `HISTORY_SPREADSHEET_ID`
