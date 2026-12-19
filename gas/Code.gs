/**
 * =============================================================================
 * Google Apps Script Backend (Code.gs) — Split Operational / History Architecture
 * ระบบแบบฟอร์มตรวจเช็คถังดับเพลิง (โรงพยาบาลโพนสวรรค์) — Write-Only & Cyber-Hardened
 * =============================================================================
 *
 * สถาปัตยกรรมแยกฐานข้อมูล 2 ไฟล์ (เพื่อความเร็วและป้องกันไฟล์หลักโตเกินไป):
 *   1. Active Operational Spreadsheet (ไฟล์หลักที่ผูกสคริปต์นี้):
 *      - Tanks        : รายการถังดับเพลิงและสถานะล่าสุดเท่านั้น (ขนาดคงที่ โหลดเร็วตลอดกาล)
 *      - HistoryIndex : ดัชนีลิงก์ไปยังไฟล์ประวัติย้อนหลังสำหรับเจ้าหน้าที่
 *   2. Dedicated History Spreadsheet (ไฟล์ประวัติย้อนหลังแยกต่างหาก):
 *      - Reports_<พ.ศ.> : สร้างแท็บแยกตามปี พ.ศ. อัตโนมัติ (เช่น Reports_2569, Reports_2570)
 *
 * การตั้งค่า Script Properties (Project Settings -> Script Properties):
 *   - API_SECRET_KEY         : รหัสลับตรงกับ Vercel Environment Variable
 *   - HISTORY_SPREADSHEET_ID : Spreadsheet ID ของไฟล์ Google Sheets ประวัติย้อนหลัง
 *   - SPREADSHEET_ID         : (ไม่บังคับ หากเป็นสคริปต์ที่ผูกกับไฟล์หลักโดยตรง)
 *
 * การ Deploy เป็น Web App:
 *   - Execute as: Me
 *   - Who has access: Anyone
 */

var SHEET_TANKS = 'Tanks';
var SHEET_HISTORY_INDEX = 'HistoryIndex';
var REPORT_SHEET_PREFIX = 'Reports_';

var ALLOWED_RESULTS = {
  'ผ่าน': true,
  'ไม่ผ่าน': true,
  'ไม่เกี่ยวข้อง': true
};

var ALLOWED_URGENCY = {
  'สูง': true,
  'ปานกลาง': true,
  'ต่ำ': true
};

var CHECKLIST_TITLES = [
  'ตำแหน่งติดตั้งเข้าถึงได้',
  'ป้ายและสัญลักษณ์ชัดเจน',
  'สลักนิรภัยอยู่ครบ',
  'ซีลไม่ชำรุด',
  'เกจแรงดันอยู่ในช่วงปกติ',
  'สายฉีดและหัวฉีดไม่อุดตัน',
  'ตัวถังไม่เป็นสนิมหรือบุบ',
  'ไม่มีสิ่งกีดขวาง',
  'วันหมดอายุและการบำรุงรักษาถูกต้อง'
];

var REPORT_HEADERS = [
  'ReportID', 'SubmittedAt', 'InspectionYear', 'InspectionDateTime',
  'TankID', 'Location', 'Inspector', 'OverallStatus', 'FailedCount',
  'C1_Access', 'C2_Signage', 'C3_Pin', 'C4_Seal', 'C5_Gauge',
  'C6_Hose', 'C7_Body', 'C8_Obstruction', 'C9_Expiry',
  'ItemNotes', 'Defect', 'Urgency', 'Assignee', 'DueDate'
];

/**
 * ปฏิเสธ GET request โดยตรง (ลด Attack Surface — รองรับเฉพาะ POST จาก Vercel Proxy)
 */
function doGet() {
  return jsonOut({
    success: false,
    error: 'Method not allowed'
  });
}

/**
 * จุดรับข้อมูลหลักจาก Vercel Serverless Proxy (POST JSON)
 */
function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return jsonOut({ success: false, error: 'Empty payload' });
    }

    if (e.postData.contents.length > 12000) {
      return jsonOut({ success: false, error: 'Payload too large' });
    }

    var payload;
    try {
      payload = JSON.parse(e.postData.contents);
    } catch (parseErr) {
      return jsonOut({ success: false, error: 'Invalid JSON' });
    }

    // ตรวจสอบ API_SECRET_KEY ทุกครั้งก่อนประมวลผล
    var expectedSecret = PropertiesService.getScriptProperties().getProperty('API_SECRET_KEY');
    if (!expectedSecret || !constantTimeEquals(String(payload.secretKey || ''), String(expectedSecret))) {
      return jsonOut({ success: false, error: 'Unauthorized' });
    }

    var action = String(payload.action || '');
    if (action === 'getTanks') {
      return handleGetTanks();
    }
    if (action === 'saveReport') {
      return handleSaveReport(payload.report);
    }

    return jsonOut({ success: false, error: 'Unsupported action' });
  } catch (err) {
    return jsonOut({ success: false, error: 'Internal server error' });
  }
}

/**
 * ดึงเฉพาะรหัสถังและตำแหน่งติดตั้งจากไฟล์หลัก (Read-Only Minimal Projection)
 * ไม่เปิดไฟล์ประวัติย้อนหลังเลย ทำให้การโหลดหน้าฟอร์มและ QR Code เร็วที่สุด
 */
function handleGetTanks() {
  var ss = getActiveOperationalSpreadsheet();
  var sheet = ss.getSheetByName(SHEET_TANKS);
  if (!sheet) {
    return jsonOut({ success: false, error: 'Tanks sheet not found' });
  }

  var lastRow = sheet.getLastRow();
  if (lastRow < 2) {
    return jsonOut({ success: true, tanks: [] });
  }

  // อ่านเฉพาะคอลัมน์ A:F (TankID, Building, Floor, Zone, Type, Size)
  var values = sheet.getRange(2, 1, lastRow - 1, 6).getDisplayValues();
  var tanks = [];

  for (var i = 0; i < values.length; i++) {
    var id = String(values[i][0] || '').trim();
    if (!id) continue;
    tanks.push({
      id: id,
      building: String(values[i][1] || '').trim(),
      floor: String(values[i][2] || '').trim(),
      zone: String(values[i][3] || '').trim(),
      type: String(values[i][4] || '').trim(),
      size: String(values[i][5] || '').trim()
    });
  }

  return jsonOut({ success: true, tanks: tanks });
}

/**
 * บันทึกรายงานลงไฟล์ประวัติย้อนหลัง (แยกแท็บตามปี พ.ศ. เช่น Reports_2569)
 * และอัปเดตเฉพาะสถานะล่าสุดในแผ่นงาน Tanks ของไฟล์หลัก
 */
function handleSaveReport(report) {
  if (!report || typeof report !== 'object') {
    return jsonOut({ success: false, error: 'Invalid report payload' });
  }

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);

  try {
    var activeSs = getActiveOperationalSpreadsheet();
    var tanksSheet = activeSs.getSheetByName(SHEET_TANKS);
    if (!tanksSheet) {
      return jsonOut({ success: false, error: 'Tanks sheet missing' });
    }

    var historySs = getHistorySpreadsheet();
    if (!historySs) {
      return jsonOut({ success: false, error: 'History spreadsheet not configured (HISTORY_SPREADSHEET_ID)' });
    }

    var tankId = String(report.tankId || '').trim();
    if (!/^[A-Z0-9][A-Z0-9_-]{1,29}$/.test(tankId)) {
      return jsonOut({ success: false, error: 'Invalid tankId' });
    }

    // ค้นหาถังในแผ่นงาน Tanks (ไฟล์หลักขนาดเล็ก ค้นหาเร็วมาก)
    var tankLastRow = tanksSheet.getLastRow();
    var tankRowIdx = -1;
    var tankLocation = '';

    if (tankLastRow >= 2) {
      var tankRows = tanksSheet.getRange(2, 1, tankLastRow - 1, 6).getDisplayValues();
      for (var i = 0; i < tankRows.length; i++) {
        if (String(tankRows[i][0] || '').trim() === tankId) {
          tankRowIdx = i + 2;
          tankLocation = tankRows[i][1] + ' · ชั้น ' + tankRows[i][2] + ' · ' + tankRows[i][3];
          break;
        }
      }
    }

    if (tankRowIdx === -1) {
      return jsonOut({ success: false, code: 'TANK_NOT_FOUND', error: 'Tank not found' });
    }

    // ตรวจสอบรายการตรวจทั้ง 9 หัวข้ออีกครั้งฝั่ง GAS (Defense in Depth)
    var checks = report.checks;
    if (!Array.isArray(checks) || checks.length !== 9) {
      return jsonOut({ success: false, error: 'Checks must contain exactly 9 items' });
    }

    var checkResults = [];
    var notesSummary = [];
    var failedCount = 0;

    for (var j = 0; j < 9; j++) {
      var c = checks[j] || {};
      var resVal = String(c.result || '').trim();
      if (!ALLOWED_RESULTS[resVal]) {
        return jsonOut({ success: false, error: 'Invalid check result at index ' + j });
      }
      if (resVal === 'ไม่ผ่าน') failedCount++;
      checkResults.push(resVal);

      var noteVal = sanitizeForSheet(c.note || '', 200);
      if (noteVal && noteVal !== "'") {
        var cleanNoteText = noteVal.charAt(0) === "'" ? noteVal.slice(1) : noteVal;
        if (cleanNoteText) {
          notesSummary.push((j + 1) + '. ' + CHECKLIST_TITLES[j] + ': ' + cleanNoteText);
        }
      }
    }

    var hasFailure = failedCount > 0;
    var overallStatus = hasFailure ? 'ไม่ผ่าน' : 'ผ่าน';

    var reportId = sanitizeForSheet(report.id || '', 40);
    var inspectionDate = sanitizeForSheet(report.inspectionDate || '', 25);
    var dateOnly = String(report.dateOnly || inspectionDate.slice(0, 10)).replace(/[^0-9-]/g, '').slice(0, 10);
    var nextDate = String(report.nextDate || '').replace(/[^0-9-]/g, '').slice(0, 10);
    var inspector = sanitizeForSheet(report.inspector || '', 100);

    var inspectionYear = String(report.inspectionYear || '').replace(/[^0-9]/g, '').slice(0, 4);
    if (inspectionYear.length !== 4) {
      var fallbackCe = Number(dateOnly.slice(0, 4)) || new Date().getFullYear();
      inspectionYear = String(fallbackCe + 543);
    }

    var defect = '';
    var urgency = '';
    var assignee = '';
    var due = '';

    if (hasFailure) {
      defect = sanitizeForSheet(report.defect || '', 500);
      var rawUrgency = String(report.urgency || '').trim();
      if (!ALLOWED_URGENCY[rawUrgency]) {
        return jsonOut({ success: false, error: 'Invalid urgency level' });
      }
      urgency = rawUrgency;
      assignee = sanitizeForSheet(report.assignee || '', 100);
      due = String(report.due || '').replace(/[^0-9-]/g, '').slice(0, 10);
    }

    var submittedAt = Utilities.formatDate(new Date(), 'Asia/Bangkok', 'yyyy-MM-dd HH:mm:ss');
    var combinedNotes = notesSummary.length > 0 ? neutralizeFormulaOnly(notesSummary.join(' | ')) : '';

    // 1. บันทึกรายงานลงไฟล์ประวัติย้อนหลัง (แยกแท็บตามปี พ.ศ. เช่น Reports_2569)
    var reportSheetName = REPORT_SHEET_PREFIX + inspectionYear;
    var reportsSheet = getOrCreateYearlyReportSheet(historySs, reportSheetName);

    var reportRow = [
      reportId,
      submittedAt,
      inspectionYear,
      inspectionDate,
      tankId,
      neutralizeFormulaOnly(tankLocation),
      inspector,
      overallStatus,
      failedCount,
      checkResults[0],
      checkResults[1],
      checkResults[2],
      checkResults[3],
      checkResults[4],
      checkResults[5],
      checkResults[6],
      checkResults[7],
      checkResults[8],
      combinedNotes,
      defect,
      urgency,
      assignee,
      due
    ];

    var nextReportRow = reportsSheet.getLastRow() + 1;
    var reportRange = reportsSheet.getRange(nextReportRow, 1, 1, reportRow.length);
    reportRange.setNumberFormat('@');
    reportRange.setValues([reportRow]);

    // 2. อัปเดตสถานะล่าสุดในแผ่นงาน Tanks ของไฟล์หลัก (คอลัมน์ G-N = 8 คอลัมน์)
    var tankUpdateValues = [[
      dateOnly,
      nextDate,
      overallStatus,
      inspector,
      defect,
      urgency,
      assignee,
      due
    ]];
    var tankUpdateRange = tanksSheet.getRange(tankRowIdx, 7, 1, 8);
    tankUpdateRange.setNumberFormat('@');
    tankUpdateRange.setValues(tankUpdateValues);

    return jsonOut({
      success: true,
      reportId: reportId,
      status: overallStatus,
      archiveSheet: reportSheetName
    });
  } finally {
    lock.releaseLock();
  }
}

/**
 * ดึงหรือสร้างแท็บประวัติประจำปี พ.ศ. ในไฟล์ประวัติย้อนหลังอัตโนมัติ
 */
function getOrCreateYearlyReportSheet(historySs, sheetName) {
  var sheet = historySs.getSheetByName(sheetName);
  if (!sheet) {
    sheet = historySs.insertSheet(sheetName);
    sheet.getRange(1, 1, 1, REPORT_HEADERS.length).setValues([REPORT_HEADERS])
      .setFontWeight('bold').setBackground('#18303b').setFontColor('#ffffff');
    sheet.setFrozenRows(1);
  } else if (sheet.getLastRow() === 0) {
    sheet.getRange(1, 1, 1, REPORT_HEADERS.length).setValues([REPORT_HEADERS])
      .setFontWeight('bold').setBackground('#18303b').setFontColor('#ffffff');
    sheet.setFrozenRows(1);
  }
  return sheet;
}

/**
 * Sanitize อักขระ HTML แบบ Idempotent (ป้องกัน XSS และไม่ Escape ซ้ำซ้อน)
 * พร้อมป้องกัน Formula Injection ใน Google Sheets ด้วยเครื่องหมาย ' นำหน้า
 */
function sanitizeForSheet(raw, maxLen) {
  if (raw === null || raw === undefined) return '';
  var str = String(raw);

  var alreadyPrefixed = /^'[\s]*[=+\-@\t\r]/.test(str);
  if (alreadyPrefixed) {
    str = str.slice(1);
  }

  var hasFormula = /^[\s]*[=+\-@\t\r]/.test(str);
  str = str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').replace(/[\t\r]/g, ' ').trim();
  if (maxLen && str.length > maxLen) {
    str = str.slice(0, maxLen);
  }

  str = str
    .replace(/&(?!amp;|lt;|gt;|quot;|#39;)/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

  if (alreadyPrefixed || hasFormula || /^[\s]*[=+\-@\t\r]/.test(str)) {
    return "'" + str;
  }
  return str;
}

function neutralizeFormulaOnly(str) {
  if (!str) return '';
  var s = String(str).replace(/[\t\r]/g, ' ').trim();
  if (/^[\s]*[=+\-@]/.test(s)) {
    return "'" + s;
  }
  return s;
}

/**
 * เปรียบเทียบ Secret Key แบบ Constant-Time เพื่อป้องกัน Timing Attack
 */
function constantTimeEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  var diff = a.length ^ b.length;
  var len = Math.max(a.length, b.length);
  for (var i = 0; i < len; i++) {
    var ca = i < a.length ? a.charCodeAt(i) : 0;
    var cb = i < b.length ? b.charCodeAt(i) : 0;
    diff |= (ca ^ cb);
  }
  return diff === 0 && a.length > 0;
}

function getActiveOperationalSpreadsheet() {
  var id = PropertiesService.getScriptProperties().getProperty('SPREADSHEET_ID');
  if (id) {
    return SpreadsheetApp.openById(id);
  }
  return SpreadsheetApp.getActiveSpreadsheet();
}

function getHistorySpreadsheet() {
  var historyId = PropertiesService.getScriptProperties().getProperty('HISTORY_SPREADSHEET_ID');
  if (!historyId) {
    return null;
  }
  return SpreadsheetApp.openById(historyId.trim());
}

function jsonOut(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

/**
 * ตั้งค่าไฟล์หลัก (Active Operational Sheet):
 * - รีเซ็ต/สร้างแผ่นงาน Tanks พร้อม 12 ถังตั้งต้นของโรงพยาบาลโพนสวรรค์
 * - สร้างแผ่นงาน HistoryIndex แสดงลิงก์ไปยังไฟล์ประวัติย้อนหลัง
 * - ลบแผ่นงาน Reports ออกจากไฟล์หลัก (เพราะแยกเก็บไปไว้ที่ไฟล์ประวัติแล้ว)
 */
function setupHospitalSheets() {
  var ss = getActiveOperationalSpreadsheet();

  // 1. ตั้งค่าแผ่นงาน Tanks
  var tanksSheet = ss.getSheetByName(SHEET_TANKS) || ss.insertSheet(SHEET_TANKS);
  tanksSheet.clear();
  var tankHeaders = [[
    'TankID', 'Building', 'Floor', 'Zone', 'Type', 'Size',
    'LastInspected', 'NextInspection', 'Status', 'LastInspector',
    'Defect', 'Urgency', 'Assignee', 'DueDate'
  ]];
  var initialTanks = [
    ['FE-A101', 'อาคารผู้ป่วยนอก (OPD)', '1', 'โถงต้อนรับและจุดคัดกรอง', 'ผงเคมีแห้ง', '10 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-A102', 'อาคารผู้ป่วยนอก (OPD)', '1', 'ห้องตรวจโรคทั่วไป', 'ผงเคมีแห้ง', '10 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-A103', 'อาคารผู้ป่วยนอก (OPD)', '2', 'ห้องประชุมและสำนักงาน', 'CO2', '15 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-A104', 'อาคารผู้ป่วยนอก (OPD)', '2', 'ห้องเซิร์ฟเวอร์และเวชระเบียน', 'CO2', '15 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-B101', 'อาคารอุบัติเหตุ-ฉุกเฉิน (ER)', '1', 'โถงรับผู้ป่วยฉุกเฉิน', 'ผงเคมีแห้ง', '15 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-B102', 'อาคารอุบัติเหตุ-ฉุกเฉิน (ER)', '1', 'ห้องทำหัตถการและจ่ายยา', 'CO2', '10 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-C101', 'อาคารผู้ป่วยใน (IPD)', '1', 'เคาน์เตอร์พยาบาลหอผู้ป่วยชาย', 'ผงเคมีแห้ง', '10 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-C102', 'อาคารผู้ป่วยใน (IPD)', '2', 'เคาน์เตอร์พยาบาลหอผู้ป่วยหญิง', 'ผงเคมีแห้ง', '10 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-C103', 'อาคารผู้ป่วยใน (IPD)', '2', 'บันไดหนีไฟทิศตะวันออก', 'ผงเคมีแห้ง', '15 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-D101', 'อาคารคลังยาและพัสดุ', '1', 'ห้องคลังเวชภัณฑ์', 'ผงเคมีแห้ง', '15 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-D102', 'อาคารซักฟอกและโรงครัว', '1', 'หน้าห้องครัวโภชนาการ', 'โฟม', '20 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', ''],
    ['FE-E101', 'อาคารห้องไฟฟ้าและเครื่องกำเนิดไฟ', '1', 'ห้องตู้ควบคุมไฟฟ้าหลัก (MDB)', 'CO2', '15 ปอนด์', '', '', 'รอตรวจ', '', '', '', '', '']
  ];

  tanksSheet.getRange(1, 1, 1, tankHeaders[0].length).setValues(tankHeaders)
    .setFontWeight('bold').setBackground('#18303b').setFontColor('#ffffff');
  tanksSheet.getRange(2, 1, initialTanks.length, initialTanks[0].length).setNumberFormat('@').setValues(initialTanks);
  tanksSheet.setFrozenRows(1);

  // 2. ตั้งค่าแผ่นงาน HistoryIndex (ดัชนีลิงก์ไปไฟล์ประวัติแยกต่างหาก)
  var indexSheet = ss.getSheetByName(SHEET_HISTORY_INDEX) || ss.insertSheet(SHEET_HISTORY_INDEX);
  indexSheet.clear();
  var historyId = PropertiesService.getScriptProperties().getProperty('HISTORY_SPREADSHEET_ID') || '';
  var historyUrl = historyId ? ('https://docs.google.com/spreadsheets/d/' + historyId + '/edit') : '(ยังไม่ได้ตั้งค่า HISTORY_SPREADSHEET_ID)';
  var indexRows = [
    ['รายการ', 'รายละเอียด / ลิงก์'],
    ['บทบาทของไฟล์นี้ (Active Operational Sheet)', 'เก็บเฉพาะข้อมูลถังดับเพลิงและสถานะล่าสุดในแผ่นงาน Tanks เพื่อให้ระบบตอบสนองเร็วที่สุด'],
    ['ไฟล์ประวัติย้อนหลัง (Dedicated History Log)', historyUrl],
    ['รูปแบบแท็บประวัติย้อนหลัง', 'ระบบสร้างแท็บแยกตามปี พ.ศ. อัตโนมัติในไฟล์ประวัติ เช่น Reports_2569, Reports_2570'],
    ['อัปเดตโครงสร้างล่าสุด', Utilities.formatDate(new Date(), 'Asia/Bangkok', 'yyyy-MM-dd HH:mm:ss')]
  ];
  indexSheet.getRange(1, 1, 1, 2).setFontWeight('bold').setBackground('#18303b').setFontColor('#ffffff');
  indexSheet.getRange(1, 1, indexRows.length, 2).setValues(indexRows);
  indexSheet.setFrozenRows(1);

  // 3. ลบแผ่นงาน Reports เดิมและแผ่นงานว่างเริ่มต้นออกจากไฟล์หลัก (แยกไปอยู่ไฟล์ประวัติแล้ว)
  var removable = ['Reports', 'Sheet1', 'แผ่นงาน1', 'ชีต1'];
  for (var r = 0; r < removable.length; r++) {
    var oldSheet = ss.getSheetByName(removable[r]);
    if (oldSheet && ss.getSheets().length > 2) {
      ss.deleteSheet(oldSheet);
    }
  }
}

/**
 * ตั้งค่า / ล้างข้อมูลทดสอบในไฟล์ประวัติย้อนหลัง (History Spreadsheet)
 * สร้างแท็บ Reports_<ปีพ.ศ.ปัจจุบัน> ให้สะอาดพร้อมใช้งานจริง
 */
function setupHistorySheet() {
  var historySs = getHistorySpreadsheet();
  if (!historySs) {
    throw new Error('กรุณาตั้งค่า Script Property ชื่อ HISTORY_SPREADSHEET_ID ก่อนรัน setupHistorySheet()');
  }

  var currentBeYear = new Date().getFullYear() + 543;
  var currentTabName = REPORT_SHEET_PREFIX + currentBeYear;

  var sheet = historySs.getSheetByName(currentTabName) || historySs.insertSheet(currentTabName);
  sheet.clear();
  sheet.getRange(1, 1, 1, REPORT_HEADERS.length).setValues([REPORT_HEADERS])
    .setFontWeight('bold').setBackground('#18303b').setFontColor('#ffffff');
  sheet.setFrozenRows(1);

  // ลบแผ่นงานว่างเริ่มต้นถ้ามีแท็บประวัติแล้ว
  var removable = ['Sheet1', 'แผ่นงาน1', 'ชีต1'];
  for (var r = 0; r < removable.length; r++) {
    var defSheet = historySs.getSheetByName(removable[r]);
    if (defSheet && historySs.getSheets().length > 1) {
      historySs.deleteSheet(defSheet);
    }
  }
}
