/**
 * =============================================================================
 * Google Apps Script Backend (Code.gs)
 * ระบบแบบฟอร์มตรวจเช็คถังดับเพลิง (โรงพยาบาลโพนสวรรค์) — Write-Only & Cyber-Hardened
 * =============================================================================
 *
 * การตั้งค่า Script Properties (Project Settings -> Script Properties):
 *   - API_SECRET_KEY : รหัสลับตรงกับ Vercel Environment Variable
 *   - SPREADSHEET_ID : (ไม่บังคับ หากเป็นสคริปต์ที่ผูกกับ Google Sheets โดยตรง)
 *
 * การ Deploy เป็น Web App:
 *   - Execute as: Me
 *   - Who has access: Anyone
 */

var SHEET_TANKS = 'Tanks';
var SHEET_REPORTS = 'Reports';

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
 * ดึงเฉพาะรหัสถังและตำแหน่งติดตั้ง (Read-Only Minimal Projection)
 * ไม่เปิดเผยประวัติการตรวจ สถานะ ชื่อผู้ตรวจ หรือรายละเอียดข้อบกพร่อง
 */
function handleGetTanks() {
  var ss = getSpreadsheet();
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
 * บันทึกรายงานการตรวจลงแผ่นงาน Reports และอัปเดตสถานะล่าสุดในแผ่นงาน Tanks
 */
function handleSaveReport(report) {
  if (!report || typeof report !== 'object') {
    return jsonOut({ success: false, error: 'Invalid report payload' });
  }

  var lock = LockService.getScriptLock();
  lock.waitLock(15000);

  try {
    var ss = getSpreadsheet();
    var tanksSheet = ss.getSheetByName(SHEET_TANKS);
    var reportsSheet = ss.getSheetByName(SHEET_REPORTS);

    if (!tanksSheet || !reportsSheet) {
      return jsonOut({ success: false, error: 'Required sheets missing' });
    }

    var tankId = String(report.tankId || '').trim();
    if (!/^[A-Z0-9][A-Z0-9_-]{1,29}$/.test(tankId)) {
      return jsonOut({ success: false, error: 'Invalid tankId' });
    }

    // ค้นหาถังในแผ่นงาน Tanks เพื่อยืนยันว่ามีอยู่จริงและดึงตำแหน่งที่ถูกต้อง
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
        // แสดงหมายเหตุโดยตัดเครื่องหมาย ' นำหน้าเฉพาะภายในสตริงรวม แล้วค่อยป้องกัน Formula ที่ต้นสตริงรวมอีกครั้ง
        var cleanNoteText = noteVal.charAt(0) === "'" ? noteVal.slice(1) : noteVal;
        if (cleanNoteText) {
          notesSummary.push((j + 1) + '. ' + CHECKLIST_TITLES[j] + ': ' + cleanNoteText);
        }
      }
    }

    var hasFailure = failedCount > 0;
    var overallStatus = hasFailure ? 'ไม่ผ่าน' : 'ผ่าน';

    var reportId = sanitizeForSheet(report.id || '', 40);
    var inspectionYear = String(report.inspectionYear || '').replace(/[^0-9]/g, '').slice(0, 4);
    var inspectionDate = sanitizeForSheet(report.inspectionDate || '', 25);
    var dateOnly = String(report.dateOnly || inspectionDate.slice(0, 10)).replace(/[^0-9-]/g, '').slice(0, 10);
    var nextDate = String(report.nextDate || '').replace(/[^0-9-]/g, '').slice(0, 10);
    var inspector = sanitizeForSheet(report.inspector || '', 100);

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

    // บันทึกแถวใหม่ลงแผ่นงาน Reports (คอลัมน์ A-W = 23 คอลัมน์)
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

    // อัปเดตสถานะล่าสุดในแผ่นงาน Tanks (คอลัมน์ G-N = 8 คอลัมน์)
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
      status: overallStatus
    });
  } finally {
    lock.releaseLock();
  }
}

/**
 * Sanitize อักขระ HTML แบบ Idempotent (ป้องกัน XSS และไม่ Escape ซ้ำซ้อน)
 * พร้อมป้องกัน Formula Injection ใน Google Sheets ด้วยเครื่องหมาย ' นำหน้า
 */
function sanitizeForSheet(raw, maxLen) {
  if (raw === null || raw === undefined) return '';
  var str = String(raw);

  // ตรวจสอบกรณีที่ API ส่งมาพร้อม ' นำหน้าเพื่อกัน Formula Injection แล้ว
  var alreadyPrefixed = /^'[\s]*[=+\-@\t\r]/.test(str);
  if (alreadyPrefixed) {
    str = str.slice(1);
  }

  var hasFormula = /^[\s]*[=+\-@\t\r]/.test(str);
  str = str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '').replace(/[\t\r]/g, ' ').trim();
  if (maxLen && str.length > maxLen) {
    str = str.slice(0, maxLen);
  }

  // Escape HTML อย่างปลอดภัยโดยไม่ Escape entity ที่ถูก Escape มาแล้วซ้ำ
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

function getSpreadsheet() {
  var id = PropertiesService.getScriptProperties().getProperty('SPREADSHEET_ID');
  if (id) {
    return SpreadsheetApp.openById(id);
  }
  return SpreadsheetApp.getActiveSpreadsheet();
}

function jsonOut(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

/**
 * ฟังก์ชันช่วยตั้งค่าแผ่นงาน Tanks และ Reports พร้อมข้อมูลตั้งต้นของโรงพยาบาลโพนสวรรค์
 * (สามารถรันครั้งเดียวจาก Apps Script Editor เพื่อเตรียมโครงสร้างฐานข้อมูล)
 */
function setupHospitalSheets() {
  var ss = getSpreadsheet();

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

  // 2. ตั้งค่าแผ่นงาน Reports
  var reportsSheet = ss.getSheetByName(SHEET_REPORTS) || ss.insertSheet(SHEET_REPORTS);
  reportsSheet.clear();
  var reportHeaders = [[
    'ReportID', 'SubmittedAt', 'InspectionYear', 'InspectionDateTime',
    'TankID', 'Location', 'Inspector', 'OverallStatus', 'FailedCount',
    'C1_Access', 'C2_Signage', 'C3_Pin', 'C4_Seal', 'C5_Gauge',
    'C6_Hose', 'C7_Body', 'C8_Obstruction', 'C9_Expiry',
    'ItemNotes', 'Defect', 'Urgency', 'Assignee', 'DueDate'
  ]];
  reportsSheet.getRange(1, 1, 1, reportHeaders[0].length).setValues(reportHeaders)
    .setFontWeight('bold').setBackground('#18303b').setFontColor('#ffffff');
  reportsSheet.setFrozenRows(1);

  // ลบ Sheet1 เริ่มต้นถ้ายังอยู่และมีชีตอื่นครบแล้ว
  var defaultSheet = ss.getSheetByName('Sheet1') || ss.getSheetByName('แผ่นงาน1');
  if (defaultSheet && ss.getSheets().length > 2) {
    ss.deleteSheet(defaultSheet);
  }
}
