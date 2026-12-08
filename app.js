(function () {
  'use strict';

  const STORAGE_KEY = 'campusledger_sms_data_v1';
  const SESSION_KEY = 'campusledger_sms_session_v1';
  const THEME_KEY = 'campusledger_theme_v1';

  const GRADE_POINTS = {
    'A': 4.0,
    'A-': 3.7,
    'B+': 3.3,
    'B': 3.0,
    'B-': 2.7,
    'C+': 2.3,
    'C': 2.0,
    'C-': 1.7,
    'D': 1.0,
    'F': 0.0
  };

  const state = {
    banner: null,
    search: '',
    courseFilter: '',
    yearFilter: '',
    statusFilter: '',
    sortBy: 'created_at_desc',
    page: 1,
    limit: 10,
    mobileMenuOpen: false,
    adminSidebarOpen: false,
    searchDebounceTimer: null,
    selectedIds: new Set(),
    simCredits: 12,
    simGpa: 3.7,
    cmdOpen: false,
    cmdQuery: '',
    cmdActiveIdx: 0,
    theme: 'light'
  };

  function initTheme() {
    try {
      const saved = window.localStorage.getItem(THEME_KEY);
      state.theme = saved === 'dark' ? 'dark' : 'light';
    } catch {
      state.theme = 'light';
    }
    document.documentElement.setAttribute('data-theme', state.theme);
  }

  function toggleTheme() {
    state.theme = state.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', state.theme);
    try {
      window.localStorage.setItem(THEME_KEY, state.theme);
    } catch {
      // ignore storage failure
    }
  }

  function renderThemeToggleBtn() {
    const isDark = state.theme === 'dark';
    return `<button type="button" class="theme-toggle-btn" data-action="toggle-theme" aria-label="Toggle color theme">${isDark ? 'Light Mode' : 'Dark Mode'}</button>`;
  }

  // ==========================================================================
  // Pure JS Helpers: Escaping, Sanitization & Validation
  // ==========================================================================

  function esc(value) {
    if (value === null || value === undefined) return '';
    return String(value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function cleanText(value) {
    if (typeof value !== 'string') return '';
    return value.replace(/[\u0000-\u001F\u007F]/g, '').replace(/\s+/g, ' ').trim();
  }

  function cleanAddress(value) {
    if (typeof value !== 'string') return '';
    return value
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
      .replace(/[\r\n\t]+/g, ', ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function normalizeEmail(value) {
    return cleanText(value).toLowerCase();
  }

  function isValidEmail(email) {
    return Boolean(email && email.length <= 255 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email));
  }

  function isStrongPassword(password) {
    return (
      typeof password === 'string' &&
      password.length >= 8 &&
      password.length <= 128 &&
      /[A-Z]/.test(password) &&
      /[a-z]/.test(password) &&
      /\d/.test(password)
    );
  }

  function isValidPastDate(value) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const parts = value.split('-').map((n) => Number.parseInt(n, 10));
    const dt = new Date(Date.UTC(parts[0], parts[1] - 1, parts[2]));
    if (
      dt.getUTCFullYear() !== parts[0] ||
      dt.getUTCMonth() + 1 !== parts[1] ||
      dt.getUTCDate() !== parts[2]
    ) {
      return false;
    }
    const now = new Date();
    const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
    return parts[0] >= 1900 && dt < todayUtc;
  }

  function formatDisplayDate(value) {
    if (!value) return 'Not provided';
    const dt = new Date(value);
    if (Number.isNaN(dt.getTime())) return String(value);
    return dt.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
  }

  function generateStrongPassword(length) {
    const len = length || 12;
    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const digits = '23456789';
    const special = '!@#$%&*';
    const all = upper + lower + digits + special;
    const pick = (pool) => {
      const arr = new Uint32Array(1);
      window.crypto.getRandomValues(arr);
      return pool[arr[0] % pool.length];
    };
    const chars = [pick(upper), pick(lower), pick(digits), pick(special)];
    while (chars.length < len) chars.push(pick(all));
    for (let i = chars.length - 1; i > 0; i--) {
      const arr = new Uint32Array(1);
      window.crypto.getRandomValues(arr);
      const j = arr[0] % (i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    return chars.join('');
  }

  // ==========================================================================
  // Cryptographic Hashing (Web Crypto SHA-256 + Pure JS Fallback)
  // ==========================================================================

  function sha256PureJs(ascii) {
    function rightRotate(value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    }
    const mathPow = Math.pow;
    const maxWord = mathPow(2, 32);
    let result = '';
    const words = [];
    const asciiBitLength = ascii.length * 8;
    let hash = (sha256PureJs.h = sha256PureJs.h || []);
    let k = (sha256PureJs.k = sha256PureJs.k || []);
    let primeCounter = k.length;
    const isComposite = {};
    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (mathPow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (mathPow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    ascii += '\x80';
    while ((ascii.length % 64) - 56) ascii += '\x00';
    for (let i = 0; i < ascii.length; i++) {
      const j = ascii.charCodeAt(i);
      if (j >> 8) return '';
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;
    for (let j = 0; j < words.length; ) {
      const w = words.slice(j, (j += 16));
      const oldHash = hash.slice(0);
      hash = hash.slice(0, 8);
      for (let i = 0; i < 64; i++) {
        const w15 = w[i - 15];
        const w2 = w[i - 2];
        const a = hash[0];
        const e = hash[4];
        const temp1 =
          hash[7] +
          (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
          ((e & hash[5]) ^ (~e & hash[6])) +
          k[i] +
          (w[i] =
            i < 16
              ? w[i]
              : (w[i - 16] +
                  (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                  w[i - 7] +
                  (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                0);
        const temp2 =
          (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
          ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }
      for (let i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    for (let i = 0; i < 8; i++) {
      for (let j = 3; j + 1; j--) {
        const b = (hash[i] >> (j * 8)) & 255;
        result += (b < 16 ? 0 : '') + b.toString(16);
      }
    }
    return result;
  }

  function randomHex(byteCount) {
    const bytes = new Uint8Array(byteCount);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  async function sha256Hex(input) {
    if (window.crypto && window.crypto.subtle) {
      const encoded = new TextEncoder().encode(input);
      const digest = await window.crypto.subtle.digest('SHA-256', encoded);
      return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
    }
    const utf8 = unescape(encodeURIComponent(input));
    return sha256PureJs(utf8);
  }

  async function hashPassword(password, existingSalt) {
    const salt = existingSalt || randomHex(16);
    const digest = await sha256Hex(`${salt}:${password}`);
    return `${salt}:${digest}`;
  }

  async function verifyPassword(password, storedHash) {
    if (!storedHash || !storedHash.includes(':')) return false;
    const salt = storedHash.split(':')[0];
    const computed = await hashPassword(password, salt);
    return computed === storedHash;
  }

  // ==========================================================================
  // Local Storage Repository
  // ==========================================================================

  function readDb() {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) {
        return { nextId: 1, users: [] };
      }
      const parsed = JSON.parse(raw);
      return {
        nextId: Number(parsed.nextId) || 1,
        users: Array.isArray(parsed.users) ? parsed.users : []
      };
    } catch {
      throw new Error('Browser storage is unavailable or corrupted.');
    }
  }

  function writeDb(db) {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(db));
    } catch {
      throw new Error('Unable to save changes to browser storage.');
    }
  }

  function getSessionUser() {
    try {
      const raw = window.localStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const { userId } = JSON.parse(raw);
      const db = readDb();
      const user = db.users.find((u) => u.id === userId);
      return user ? sanitizeUserOutput(user) : null;
    } catch {
      return null;
    }
  }

  function setSessionUser(userId) {
    if (!userId) {
      window.localStorage.removeItem(SESSION_KEY);
    } else {
      window.localStorage.setItem(SESSION_KEY, JSON.stringify({ userId }));
    }
  }

  function isProfileComplete(u) {
    return Boolean(
      u.student_id &&
        u.date_of_birth &&
        u.phone &&
        u.address &&
        u.course &&
        u.year_of_study !== null &&
        u.year_of_study !== undefined
    );
  }

  function sanitizeUserOutput(u) {
    return {
      id: u.id,
      name: u.name,
      email: u.email,
      role: u.role,
      student_id: u.student_id || null,
      date_of_birth: u.date_of_birth || null,
      phone: u.phone || null,
      address: u.address || null,
      course: u.course || null,
      year_of_study: u.year_of_study ? Number(u.year_of_study) : null,
      enrollments: Array.isArray(u.enrollments) ? u.enrollments : [],
      profile_completed: u.role === 'student' ? isProfileComplete(u) : true,
      created_at: u.created_at,
      updated_at: u.updated_at
    };
  }

  function computeStudentMetrics(student) {
    const courses = Array.isArray(student.enrollments) ? student.enrollments : [];
    if (courses.length === 0) {
      return { gpa: null, totalCredits: 0, avgAttendance: null, courseCount: 0, standing: 'No Courses' };
    }
    let weightedSum = 0;
    let totalCredits = 0;
    let attSum = 0;
    for (const c of courses) {
      const cr = Math.max(1, Number(c.credits) || 3);
      const pts = GRADE_POINTS[c.grade] !== undefined ? GRADE_POINTS[c.grade] : 3.0;
      weightedSum += pts * cr;
      totalCredits += cr;
      attSum += Math.min(100, Math.max(0, Number(c.attendance) || 0));
    }
    const gpa = totalCredits > 0 ? weightedSum / totalCredits : 0;
    const avgAttendance = Math.round(attSum / courses.length);
    let standing = 'Good Standing';
    if (gpa >= 3.7) standing = 'Dean’s List';
    else if (gpa < 2.5) standing = 'Academic Watch';
    return { gpa, totalCredits, avgAttendance, courseCount: courses.length, standing };
  }

  async function seedSampleCohort() {
    const db = readDb();
    const now = new Date();
    const samples = [
      {
        name: 'Aarav Patel',
        email: 'aarav.patel@campus.edu',
        student_id: 'STU-2026-001',
        date_of_birth: '2004-05-14',
        phone: '+1 (555) 234-8910',
        address: '412 University Way, Apt 3B, Boston, MA 02115',
        course: 'Computer Science',
        year_of_study: 3,
        enrollments: [
          { id: 'c1', code: 'CS-301', title: 'Algorithms & Complexity', credits: 4, grade: 'A', attendance: 96 },
          { id: 'c2', code: 'CS-315', title: 'Database Systems', credits: 3, grade: 'A-', attendance: 92 },
          { id: 'c3', code: 'MATH-240', title: 'Linear Algebra', credits: 3, grade: 'B+', attendance: 89 }
        ]
      },
      {
        name: 'Maya Lin',
        email: 'maya.lin@campus.edu',
        student_id: 'STU-2026-002',
        date_of_birth: '2003-11-22',
        phone: '+1 (555) 391-4420',
        address: '89 Commonwealth Ave, Brookline, MA 02446',
        course: 'Data Science & AI',
        year_of_study: 4,
        enrollments: [
          { id: 'c4', code: 'DS-410', title: 'Machine Learning Systems', credits: 4, grade: 'A', attendance: 98 },
          { id: 'c5', code: 'STAT-350', title: 'Bayesian Inference', credits: 3, grade: 'A', attendance: 95 },
          { id: 'c6', code: 'CS-420', title: 'Distributed Computing', credits: 3, grade: 'A-', attendance: 91 }
        ]
      },
      {
        name: 'Liam O’Connor',
        email: 'liam.oconnor@campus.edu',
        student_id: 'STU-2026-003',
        date_of_birth: '2005-02-08',
        phone: '+1 (555) 608-1174',
        address: '15 Newbury St, Suite 4, Boston, MA 02116',
        course: 'Business Administration',
        year_of_study: 2,
        enrollments: [
          { id: 'c7', code: 'BUS-210', title: 'Corporate Finance', credits: 3, grade: 'B+', attendance: 88 },
          { id: 'c8', code: 'ECON-202', title: 'Macroeconomics', credits: 3, grade: 'B', attendance: 84 }
        ]
      },
      {
        name: 'Sofia Rodriguez',
        email: 'sofia.rodriguez@campus.edu',
        student_id: 'STU-2026-004',
        date_of_birth: '2004-08-30',
        phone: '+1 (555) 742-9053',
        address: '220 Beacon St, Somerville, MA 02143',
        course: 'Graphic Design',
        year_of_study: 3,
        enrollments: [
          { id: 'c9', code: 'DES-304', title: 'Typography & Systems', credits: 4, grade: 'A', attendance: 97 },
          { id: 'c10', code: 'DES-322', title: 'Motion & Interaction', credits: 3, grade: 'B+', attendance: 90 }
        ]
      },
      {
        name: 'Noah Kim',
        email: 'noah.kim@campus.edu',
        student_id: 'STU-2026-005',
        date_of_birth: '2005-07-11',
        phone: '+1 (555) 812-3049',
        address: '74 Mount Auburn St, Cambridge, MA 02138',
        course: 'Computer Science',
        year_of_study: 2,
        enrollments: [
          { id: 'c11', code: 'CS-204', title: 'Systems Programming', credits: 4, grade: 'B', attendance: 79 },
          { id: 'c12', code: 'CS-212', title: 'Discrete Structures', credits: 3, grade: 'C+', attendance: 74 }
        ]
      },
      {
        name: 'Elena Vance',
        email: 'elena.vance@campus.edu',
        student_id: null,
        date_of_birth: null,
        phone: null,
        address: null,
        course: 'Biomedical Engineering',
        year_of_study: 1,
        enrollments: [
          { id: 'c13', code: 'BME-101', title: 'Intro to Bioengineering', credits: 3, grade: 'A-', attendance: 93 }
        ]
      }
    ];

    const demoPwHash = await hashPassword('CampusDemo2026!');
    let added = 0;
    samples.forEach((s, idx) => {
      const existsEmail = db.users.some((u) => u.email === s.email);
      const existsSid = s.student_id && db.users.some((u) => u.student_id === s.student_id);
      if (!existsEmail && !existsSid) {
        const ts = new Date(now.getTime() - (samples.length - idx) * 86400000).toISOString();
        db.users.push({
          id: db.nextId++,
          name: s.name,
          email: s.email,
          password_hash: demoPwHash,
          role: 'student',
          student_id: s.student_id,
          date_of_birth: s.date_of_birth,
          phone: s.phone,
          address: s.address,
          course: s.course,
          year_of_study: s.year_of_study,
          enrollments: s.enrollments,
          created_at: ts,
          updated_at: ts
        });
        added++;
      }
    });
    if (added > 0) writeDb(db);
    return added;
  }

  function syncStudentToApi(method, payload, studentIdCode) {
    try {
      if (method === 'POST' && payload.student_id && payload.phone && payload.course && payload.date_of_birth) {
        fetch('/api/students', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            fullName: payload.name,
            studentId: payload.student_id,
            email: payload.email,
            phone: payload.phone,
            course: payload.course,
            dob: payload.date_of_birth
          })
        }).catch(() => {});
      }
    } catch {
      // background best-effort sync
    }
  }

  function hasAdminAccount() {
    const db = readDb();
    return db.users.some((u) => u.role === 'admin');
  }

  function getStudentsList() {
    const db = readDb();
    return db.users.filter((u) => u.role === 'student').map(sanitizeUserOutput);
  }

  // ==========================================================================
  // Validation Functions
  // ==========================================================================

  function validateProfileFields(values, requireAll) {
    const errors = {};
    const studentId = cleanText(values.student_id || '');
    const dob = cleanText(values.date_of_birth || '');
    const phone = cleanText(values.phone || '');
    const address = cleanAddress(values.address || '');
    const course = cleanText(values.course || '');
    const yearRaw =
      values.year_of_study === null || values.year_of_study === undefined
        ? ''
        : String(values.year_of_study).trim();

    if (studentId) {
      if (studentId.length < 3 || studentId.length > 32) {
        errors.student_id = 'Student ID must be 3 to 32 characters.';
      } else if (!/^[A-Za-z0-9_-]+$/.test(studentId)) {
        errors.student_id = 'Use only letters, numbers, hyphens, or underscores.';
      }
    } else if (requireAll) {
      errors.student_id = 'Student ID is required.';
    }

    if (dob) {
      if (!isValidPastDate(dob)) {
        errors.date_of_birth = 'Enter a valid past date (YYYY-MM-DD).';
      }
    } else if (requireAll) {
      errors.date_of_birth = 'Date of birth is required.';
    }

    if (phone) {
      const digits = phone.replace(/\D/g, '').length;
      if (!/^[+]?[\d\s()-]{7,20}$/.test(phone) || digits < 7 || digits > 15) {
        errors.phone = 'Enter a valid phone number (7 to 15 digits).';
      }
    } else if (requireAll) {
      errors.phone = 'Phone number is required.';
    }

    if (address) {
      if (address.length < 5 || address.length > 500) {
        errors.address = 'Address must be 5 to 500 characters.';
      }
    } else if (requireAll) {
      errors.address = 'Address is required.';
    }

    if (course) {
      if (course.length < 2 || course.length > 120) {
        errors.course = 'Course must be 2 to 120 characters.';
      }
    } else if (requireAll) {
      errors.course = 'Course is required.';
    }

    let parsedYear = null;
    if (yearRaw) {
      const num = Number(yearRaw);
      if (!Number.isInteger(num) || num < 1 || num > 8) {
        errors.year_of_study = 'Year of study must be between 1 and 8.';
      } else {
        parsedYear = num;
      }
    } else if (requireAll) {
      errors.year_of_study = 'Year of study is required.';
    }

    return {
      errors,
      cleaned: {
        student_id: studentId || null,
        date_of_birth: dob || null,
        phone: phone || null,
        address: address || null,
        course: course || null,
        year_of_study: parsedYear
      }
    };
  }

  // ==========================================================================
  // Zero-Dependency Pure JS PDF 1.4 Report Builder (Latest Live Data)
  // ==========================================================================

  function sanitizePdfText(value) {
    return cleanText(String(value || ''))
      .replace(/[^\x20-\x7E]/g, '?')
      .replace(/\\/g, '\\\\')
      .replace(/\(/g, '\\(')
      .replace(/\)/g, '\\)');
  }

  function wrapPdfCell(text, maxChars) {
    const cleaned = cleanText(String(text || '')) || '-';
    if (cleaned.length <= maxChars) return [cleaned];
    const words = cleaned.split(' ');
    const lines = [];
    let current = '';
    for (const word of words) {
      if (!current) {
        if (word.length <= maxChars) {
          current = word;
        } else {
          for (let i = 0; i < word.length; i += maxChars) {
            lines.push(word.slice(i, i + maxChars));
          }
        }
      } else if (current.length + 1 + word.length <= maxChars) {
        current += ' ' + word;
      } else {
        lines.push(current);
        if (word.length <= maxChars) {
          current = word;
        } else {
          for (let i = 0; i < word.length; i += maxChars) {
            lines.push(word.slice(i, i + maxChars));
          }
          current = '';
        }
      }
    }
    if (current) lines.push(current);
    return lines.length ? lines : ['-'];
  }

  function buildStudentsPdfBlob(students, exportedBy) {
    const exportedAt = new Date();
    const pageW = 842; // A4 Landscape width in pt
    const pageH = 595; // A4 Landscape height in pt
    const margin = 36;
    const contentW = pageW - margin * 2; // 770pt
    const completeCount = students.filter((s) => s.profile_completed).length;

    const cols = [
      { key: 'idx', label: '#', x: margin, w: 26, chars: 4 },
      { key: 'student_id', label: 'Student ID', x: margin + 26, w: 78, chars: 14 },
      { key: 'name', label: 'Full Name', x: margin + 104, w: 112, chars: 22 },
      { key: 'email', label: 'Email Address', x: margin + 216, w: 145, chars: 28 },
      { key: 'course', label: 'Course', x: margin + 361, w: 112, chars: 21 },
      { key: 'year', label: 'Yr', x: margin + 473, w: 28, chars: 3 },
      { key: 'dob', label: 'DOB', x: margin + 501, w: 72, chars: 12 },
      { key: 'phone', label: 'Phone', x: margin + 573, w: 86, chars: 16 },
      { key: 'address', label: 'Address', x: margin + 659, w: 111, chars: 22 }
    ];

    const pages = [];
    let cmds = [];

    function pdfY(topY) {
      return (pageH - topY).toFixed(2);
    }

    function drawTableHeader(topY) {
      cmds.push(`0.059 0.090 0.165 rg ${margin} ${pdfY(topY + 24)} ${contentW} 24 re f`);
      cmds.push('1 1 1 rg');
      for (const c of cols) {
        cmds.push(`BT /F2 8.5 Tf ${c.x + 4} ${pdfY(topY + 16)} Td (${sanitizePdfText(c.label)}) Tj ET`);
      }
      return topY + 24;
    }

    function drawHeader() {
      cmds.push(`0.145 0.388 0.922 rg ${margin} ${pdfY(32)} ${contentW} 4 re f`);
      cmds.push(`0.059 0.090 0.165 rg BT /F2 16 Tf ${margin} ${pdfY(56)} Td (Student Management System - Student Directory Report) Tj ET`);
      cmds.push(`0.278 0.333 0.412 rg BT /F1 9 Tf ${margin} ${pdfY(74)} Td (Export Date: ${sanitizePdfText(exportedAt.toLocaleString())} (${exportedAt.toISOString()})) Tj ET`);
      cmds.push(`0.278 0.333 0.412 rg BT /F1 9 Tf ${margin} ${pdfY(88)} Td (Generated By: ${sanitizePdfText(exportedBy.name)} (${sanitizePdfText(exportedBy.email)})) Tj ET`);
      cmds.push(`0.945 0.961 0.976 rg ${margin} ${pdfY(126)} ${contentW} 26 re f`);
      cmds.push(`0.796 0.835 0.882 RG 0.8 w ${margin} ${pdfY(126)} ${contentW} 26 re S`);
      cmds.push(
        `0.059 0.090 0.165 rg BT /F2 9.5 Tf ${margin + 12} ${pdfY(116)} Td (Total Students: ${students.length}   |   Completed Profiles: ${completeCount}   |   Pending Profiles: ${students.length - completeCount}) Tj ET`
      );
    }

    drawHeader();
    let curY = 138;

    if (students.length === 0) {
      cmds.push(`0.973 0.980 0.988 rg ${margin} ${pdfY(200)} ${contentW} 48 re f`);
      cmds.push(`0.278 0.333 0.412 rg BT /F1 11 Tf ${margin + 190} ${pdfY(180)} Td (No student records found at the time of this export.) Tj ET`);
      pages.push(cmds);
    } else {
      curY = drawTableHeader(curY);
      const bottomLimit = pageH - 52;

      students.forEach((s, idx) => {
        const cellLines = {
          idx: [String(idx + 1)],
          student_id: wrapPdfCell(s.student_id || 'Pending', cols[1].chars),
          name: wrapPdfCell(s.name, cols[2].chars),
          email: wrapPdfCell(s.email, cols[3].chars),
          course: wrapPdfCell(s.course || '-', cols[4].chars),
          year: [s.year_of_study ? String(s.year_of_study) : '-'],
          dob: [s.date_of_birth || '-'],
          phone: wrapPdfCell(s.phone || '-', cols[7].chars),
          address: wrapPdfCell(s.address || '-', cols[8].chars)
        };
        const maxLines = Math.max(...Object.values(cellLines).map((l) => l.length));
        const rowH = Math.max(22, maxLines * 11 + 10);

        if (curY + rowH > bottomLimit) {
          pages.push(cmds);
          cmds = [];
          curY = drawTableHeader(margin);
        }

        if (idx % 2 === 1) {
          cmds.push(`0.973 0.980 0.988 rg ${margin} ${pdfY(curY + rowH)} ${contentW} ${rowH} re f`);
        }
        cmds.push(`0.886 0.910 0.941 RG 0.5 w ${margin} ${pdfY(curY + rowH)} m ${margin + contentW} ${pdfY(curY + rowH)} l S`);

        for (const c of cols) {
          const font = c.key === 'name' ? '/F2' : '/F1';
          const color = c.key === 'student_id' && !s.student_id ? '0.580 0.639 0.722 rg' : '0.059 0.090 0.165 rg';
          const lines = cellLines[c.key];
          lines.forEach((line, lineIdx) => {
            cmds.push(`${color} BT ${font} 8 Tf ${c.x + 4} ${pdfY(curY + 14 + lineIdx * 11)} Td (${sanitizePdfText(line)}) Tj ET`);
          });
        }
        curY += rowH;
      });
      pages.push(cmds);
    }

    const totalPages = pages.length;
    const objects = [];
    const addObj = (body) => {
      objects.push(body);
      return objects.length;
    };

    const fontRegularId = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>');
    const fontBoldId = addObj('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>');
    const pagesPlaceholderIdx = addObj(''); // reserved for /Pages
    const pageIds = [];

    pages.forEach((pageCmds, i) => {
      const footerY = pageH - 22;
      pageCmds.push(
        `0.392 0.455 0.545 rg BT /F1 8 Tf ${margin} ${pdfY(footerY)} Td (CampusLedger Student Management System | Export Date: ${exportedAt.toISOString().slice(0, 10)}) Tj ET`
      );
      pageCmds.push(
        `0.392 0.455 0.545 rg BT /F1 8 Tf ${pageW - margin - 58} ${pdfY(footerY)} Td (Page ${i + 1} of ${totalPages}) Tj ET`
      );
      const streamData = pageCmds.join('\n');
      const contentId = addObj(`<< /Length ${streamData.length} >>\nstream\n${streamData}\nendstream`);
      const pageId = addObj(
        `<< /Type /Page /Parent ${pagesPlaceholderIdx} 0 R /MediaBox [0 0 ${pageW} ${pageH}] /Resources << /Font << /F1 ${fontRegularId} 0 R /F2 ${fontBoldId} 0 R >> >> /Contents ${contentId} 0 R >>`
      );
      pageIds.push(pageId);
    });

    objects[pagesPlaceholderIdx - 1] = `<< /Type /Pages /Kids [${pageIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageIds.length} >>`;
    const catalogId = addObj(`<< /Type /Catalog /Pages ${pagesPlaceholderIdx} 0 R >>`);

    let pdf = '%PDF-1.4\n';
    const offsets = [0];
    objects.forEach((obj, idx) => {
      offsets.push(pdf.length);
      pdf += `${idx + 1} 0 obj\n${obj}\nendobj\n`;
    });
    const xrefPos = pdf.length;
    pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i <= objects.length; i++) {
      pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
    }
    pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xrefPos}\n%%EOF`;

    return new Blob([pdf], { type: 'application/pdf' });
  }

  function downloadLatestStudentsPdf(adminUser) {
    const students = getStudentsList().sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
    const blob = buildStudentsPdfBlob(students, adminUser);
    const filename = `students-report-${new Date().toISOString().slice(0, 10)}.pdf`;
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
    return filename;
  }

  function csvCell(val) {
    const str = String(val === null || val === undefined ? '' : val);
    if (/[",\r\n]/.test(str)) {
      return `"${str.replace(/"/g, '""')}"`;
    }
    return str;
  }

  function downloadStudentsCsv(studentsList) {
    const headers = [
      'Student ID',
      'Full Name',
      'Email',
      'Course',
      'Year of Study',
      'GPA',
      'Avg Attendance %',
      'Status',
      'DOB',
      'Phone',
      'Address',
      'Registered At'
    ];
    const rows = studentsList.map((s) => {
      const m = computeStudentMetrics(s);
      return [
        s.student_id || 'Pending',
        s.name,
        s.email,
        s.course || '',
        s.year_of_study || '',
        m.gpa !== null ? m.gpa.toFixed(2) : '',
        m.avgAttendance !== null ? `${m.avgAttendance}%` : '',
        s.profile_completed ? 'Complete' : 'Pending',
        s.date_of_birth || '',
        s.phone || '',
        s.address || '',
        s.created_at
      ]
        .map(csvCell)
        .join(',');
    });
    const csvContent = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const filename = `students-export-${new Date().toISOString().slice(0, 10)}.csv`;
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
    return filename;
  }

  // ==========================================================================
  // Digital Student ID Card (Verification Matrix & PNG Pass Download)
  // ==========================================================================

  function getInitials(name) {
    const parts = cleanText(name || 'ST').split(' ').filter(Boolean);
    if (parts.length === 0) return 'ST';
    if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
    return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
  }

  function buildQrMatrixBits(seedStr) {
    const size = 11;
    const grid = Array.from({ length: size }, () => Array(size).fill(false));
    const drawFinder = (ox, oy) => {
      for (let y = 0; y < 3; y++) {
        for (let x = 0; x < 3; x++) {
          grid[oy + y][ox + x] = x === 0 || x === 2 || y === 0 || y === 2 || (x === 1 && y === 1);
        }
      }
    };
    drawFinder(0, 0);
    drawFinder(size - 3, 0);
    drawFinder(0, size - 3);
    let h = 2166136261;
    for (let i = 0; i < seedStr.length; i++) {
      h ^= seedStr.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const inFinder = (x < 4 && y < 4) || (x >= size - 4 && y < 4) || (x < 4 && y >= size - 4);
        if (inFinder) continue;
        h ^= (x * 31 + y * 17) & 0xff;
        h = Math.imul(h, 16777619);
        grid[y][x] = ((h >>> 24) & 1) === 1;
      }
    }
    return grid;
  }

  function renderVerificationMatrixSvg(student) {
    const grid = buildQrMatrixBits(`${student.student_id || 'PENDING'}:${student.email}`);
    const cell = 4;
    const dim = grid.length * cell;
    const rects = [];
    grid.forEach((row, y) => {
      row.forEach((on, x) => {
        if (on) rects.push(`<rect x="${x * cell}" y="${y * cell}" width="${cell}" height="${cell}" fill="#0f172a"/>`);
      });
    });
    return `<svg width="${dim}" height="${dim}" viewBox="0 0 ${dim} ${dim}" aria-hidden="true">${rects.join('')}</svg>`;
  }

  function renderDigitalIdCard(student) {
    const metrics = computeStudentMetrics(student);
    const code = student.student_id || `TMP-${String(student.id).padStart(4, '0')}`;
    return `
      <div>
        <div class="id-card-frame">
          <div class="id-card-top">
            <div class="id-card-uni">
              <span class="id-crest">CL</span>
              <div>
                <div style="font-weight:700;font-size:0.88rem;line-height:1.15">CampusLedger University</div>
                <div style="font-size:0.72rem;color:#94a3b8">Official Digital Student Pass</div>
              </div>
            </div>
            <span class="font-mono" style="font-size:0.75rem;color:#93c5fd">${student.profile_completed ? 'VERIFIED' : 'PROVISIONAL'}</span>
          </div>
          <div class="id-card-body">
            <div class="id-avatar">${esc(getInitials(student.name))}</div>
            <div style="min-width:0">
              <div style="font-family:'Plus Jakarta Sans',sans-serif;font-weight:700;font-size:1.1rem;color:#fff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(student.name)}</div>
              <div style="font-size:0.8rem;color:#cbd5e1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(student.email)}</div>
              <div class="font-mono" style="font-size:0.8rem;color:#93c5fd;margin-top:4px">${esc(code)}</div>
            </div>
          </div>
          <div class="id-meta-grid">
            <div><span class="id-meta-label">Program</span><span class="id-meta-val">${esc(student.course || 'Undeclared')}</span></div>
            <div><span class="id-meta-label">Cohort</span><span class="id-meta-val tabular-nums">${student.year_of_study ? `Year ${student.year_of_study}` : 'Pending'}</span></div>
            <div><span class="id-meta-label">CGPA</span><span class="id-meta-val font-mono">${metrics.gpa !== null ? metrics.gpa.toFixed(2) : 'N/A'}</span></div>
            <div><span class="id-meta-label">Standing</span><span class="id-meta-val">${esc(metrics.standing)}</span></div>
          </div>
          <div class="id-card-footer">
            <div style="font-size:0.74rem;color:#94a3b8;line-height:1.4">
              <div>Issued ${esc(formatDisplayDate(student.created_at))}</div>
              <div class="font-mono" style="color:#cbd5e1">REG-${String(student.id).padStart(5, '0')}</div>
            </div>
            <div class="id-qr-box" title="Verification Matrix">${renderVerificationMatrixSvg(student)}</div>
          </div>
        </div>
        <div class="id-card-actions">
          <button type="button" class="btn btn-secondary btn-sm" data-action="download-id-card" data-id="${student.id}">Download ID Card (PNG)</button>
        </div>
      </div>
    `;
  }

  function downloadIdCardPng(student) {
    const canvas = document.createElement('canvas');
    canvas.width = 760;
    canvas.height = 460;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const grad = ctx.createLinearGradient(0, 0, 760, 460);
    grad.addColorStop(0, '#0f172a');
    grad.addColorStop(0.55, '#1e293b');
    grad.addColorStop(1, '#172554');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 760, 460);

    ctx.fillStyle = 'rgba(255,255,255,0.08)';
    ctx.fillRect(0, 84, 760, 1);
    ctx.fillRect(0, 344, 760, 1);

    ctx.fillStyle = '#3b82f6';
    ctx.fillRect(36, 22, 42, 42);
    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 18px sans-serif';
    ctx.fillText('CL', 45, 49);

    ctx.font = 'bold 20px sans-serif';
    ctx.fillText('CampusLedger University', 92, 43);
    ctx.fillStyle = '#94a3b8';
    ctx.font = '14px sans-serif';
    ctx.fillText('Official Digital Student Identification Pass', 92, 63);

    ctx.fillStyle = '#2563eb';
    ctx.fillRect(36, 114, 92, 92);
    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 34px sans-serif';
    ctx.fillText(getInitials(student.name), 58, 172);

    const code = student.student_id || `TMP-${String(student.id).padStart(4, '0')}`;
    const metrics = computeStudentMetrics(student);

    ctx.fillStyle = '#ffffff';
    ctx.font = 'bold 28px sans-serif';
    ctx.fillText(student.name, 148, 146);
    ctx.fillStyle = '#cbd5e1';
    ctx.font = '16px sans-serif';
    ctx.fillText(student.email, 148, 174);
    ctx.fillStyle = '#93c5fd';
    ctx.font = 'bold 17px monospace';
    ctx.fillText(code, 148, 202);

    ctx.fillStyle = '#94a3b8';
    ctx.font = '12px sans-serif';
    ctx.fillText('PROGRAM', 36, 250);
    ctx.fillText('COHORT', 330, 250);
    ctx.fillText('CGPA / STANDING', 510, 250);

    ctx.fillStyle = '#f8fafc';
    ctx.font = 'bold 18px sans-serif';
    ctx.fillText(student.course || 'Undeclared', 36, 276);
    ctx.fillText(student.year_of_study ? `Year ${student.year_of_study}` : 'Pending', 330, 276);
    ctx.fillText(`${metrics.gpa !== null ? metrics.gpa.toFixed(2) : 'N/A'} · ${metrics.standing}`, 510, 276);

    const grid = buildQrMatrixBits(`${student.student_id || 'PENDING'}:${student.email}`);
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(632, 358, 84, 84);
    ctx.fillStyle = '#0f172a';
    const cell = 6;
    grid.forEach((row, y) => {
      row.forEach((on, x) => {
        if (on) ctx.fillRect(641 + x * cell, 367 + y * cell, cell, cell);
      });
    });

    ctx.fillStyle = '#94a3b8';
    ctx.font = '14px sans-serif';
    ctx.fillText(`Issued: ${formatDisplayDate(student.created_at)}   ·   Registry ID: REG-${String(student.id).padStart(5, '0')}`, 36, 405);

    const url = canvas.toDataURL('image/png');
    const a = document.createElement('a');
    a.href = url;
    a.download = `campusledger-id-${code.toLowerCase()}.png`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // ==========================================================================
  // Routing & Navigation Helpers
  // ==========================================================================

  function getRoute() {
    const hash = window.location.hash.replace(/^#/, '');
    return hash || '/';
  }

  function navigate(path, banner) {
    if (banner !== undefined) {
      state.banner = banner;
    }
    state.mobileMenuOpen = false;
    state.adminSidebarOpen = false;
    window.location.hash = `#${path}`;
  }

  function renderBanner(banner) {
    if (!banner || !banner.message) return '';
    return `
      <div class="alert alert-${esc(banner.type || 'info')}" role="alert" style="margin-bottom: 18px">
        <div class="alert-content">
          <span>${esc(banner.message)}</span>
        </div>
        <button type="button" class="alert-close" data-action="dismiss-banner" aria-label="Dismiss">&times;</button>
      </div>
    `;
  }

  function renderFormField(opts) {
    const id = opts.id || opts.name;
    const isPassword = opts.type === 'password';
    const reqMark = opts.required ? '<span class="form-required">*</span>' : '';
    const errClass = opts.error ? 'form-input-error' : '';
    const disabledAttr = opts.disabled ? 'disabled' : '';
    const fullClass = opts.fullWidth ? 'form-field-full' : '';

    let control = '';
    if (opts.type === 'textarea') {
      control = `<textarea id="${esc(id)}" name="${esc(opts.name)}" rows="${opts.rows || 3}" placeholder="${esc(opts.placeholder || '')}" ${disabledAttr} class="form-textarea ${errClass}">${esc(opts.value || '')}</textarea>`;
    } else if (opts.type === 'select') {
      const optionsHtml = (opts.options || [])
        .map(
          (o) =>
            `<option value="${esc(o.value)}" ${String(opts.value || '') === String(o.value) ? 'selected' : ''}>${esc(o.label)}</option>`
        )
        .join('');
      control = `<select id="${esc(id)}" name="${esc(opts.name)}" ${disabledAttr} class="form-select ${errClass}">${optionsHtml}</select>`;
    } else if (isPassword) {
      control = `
        <div class="input-with-action">
          <input id="${esc(id)}" name="${esc(opts.name)}" type="password" value="${esc(opts.value || '')}" placeholder="${esc(opts.placeholder || '')}" ${disabledAttr} class="form-input ${errClass}" />
          <button type="button" class="input-action-btn" data-action="toggle-pw" data-target="${esc(id)}">Show</button>
        </div>
      `;
    } else {
      control = `<input id="${esc(id)}" name="${esc(opts.name)}" type="${esc(opts.type || 'text')}" value="${esc(opts.value || '')}" placeholder="${esc(opts.placeholder || '')}" ${disabledAttr} class="form-input ${errClass}" />`;
    }

    const bottomText = opts.error
      ? `<span class="form-error">${esc(opts.error)}</span>`
      : opts.hint
        ? `<span class="form-hint">${esc(opts.hint)}</span>`
        : '';

    return `
      <div class="form-field ${fullClass}">
        <div class="form-label-row">
          <label class="form-label" for="${esc(id)}">${esc(opts.label)}${reqMark}</label>
          ${opts.labelAction || ''}
        </div>
        ${control}
        ${bottomText}
      </div>
    `;
  }

  function yearSelectOptions() {
    const arr = [{ value: '', label: 'Select year of study' }];
    for (let i = 1; i <= 8; i++) arr.push({ value: String(i), label: `Year ${i}` });
    return arr;
  }

  // ==========================================================================
  // Views: Landing & Auth
  // ==========================================================================

  function renderLandingView(user) {
    const studentCount = getStudentsList().length;
    const headerActions = user
      ? `${renderThemeToggleBtn()}<a href="#${user.role === 'admin' ? '/admin/dashboard' : '/student/dashboard'}" class="btn btn-primary btn-sm">Go to ${user.role === 'admin' ? 'Admin Console' : 'Student Dashboard'} &rarr;</a>`
      : `${renderThemeToggleBtn()}<a href="#/student/login" class="btn btn-secondary btn-sm">Student Sign In</a><a href="#/admin/login" class="btn btn-dark btn-sm">Admin Sign In</a>`;

    return `
      <div class="landing-shell">
        <header class="landing-header">
          <div class="container landing-header-inner">
            <a href="#/" class="brand-mark"><span class="brand-icon">CL</span><span>CampusLedger</span></a>
            <div style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">${headerActions}</div>
          </div>
        </header>
        <main class="landing-main">
          <div class="container">
            <section class="hero-section">
              <div class="meta-line" style="justify-content:center;margin-bottom:14px">
                <span>Academic Records</span>
                <span aria-hidden="true">&middot;</span>
                <span>Digital Student IDs</span>
                <span aria-hidden="true">&middot;</span>
                <span>GPA &amp; Cohort Analytics</span>
              </div>
              <h1 class="hero-title">Student Management System</h1>
              <p class="hero-subtitle">A responsive portal for students to manage their profiles, digital campus ID pass, and GPA planner, and for administrators to search, analyze, and export live student PDF &amp; CSV reports.</p>
              ${studentCount === 0 ? `<div style="margin-top:20px;display:flex;justify-content:center;gap:10px;flex-wrap:wrap"><button type="button" class="btn btn-secondary btn-sm" data-action="seed-sample-cohort">Load 6 Sample Students to Explore</button></div>` : ''}
            </section>
            ${renderBanner(state.banner)}
            <section class="portal-grid">
              <article class="card portal-card portal-card-student">
                <div class="portal-icon-wrap portal-icon-student"><strong>ST</strong></div>
                <div>
                  <h2 style="font-size:1.35rem;margin-bottom:6px">Student Portal</h2>
                  <p style="color:var(--text-secondary);font-size:0.94rem">Create your student account, generate your downloadable Digital ID Pass, and simulate your semester GPA.</p>
                </div>
                <ul class="feature-list">
                  <li>&#10003; Quick account registration &amp; saved profile details</li>
                  <li>&#10003; Official Digital Campus ID Pass with PNG download</li>
                  <li>&#10003; Course enrollment, attendance &amp; What-If GPA Simulator</li>
                </ul>
                <div class="portal-actions">
                  <a href="#/student/register" class="btn btn-primary">Create Student Account</a>
                  <a href="#/student/login" class="btn btn-secondary">Student Sign In</a>
                </div>
              </article>
              <article class="card portal-card portal-card-admin">
                <div class="portal-icon-wrap portal-icon-admin"><strong>AD</strong></div>
                <div>
                  <h2 style="font-size:1.35rem;margin-bottom:6px">Administrator Console</h2>
                  <p style="color:var(--text-secondary);font-size:0.94rem">Protected administration workspace for bulk student operations, cohort analytics, and instant reporting.</p>
                </div>
                <ul class="feature-list">
                  <li>&#10003; Visual cohort analytics, completion ring &amp; GPA insights</li>
                  <li>&#10003; Command Palette (Ctrl/Cmd+K), multi-select &amp; bulk actions</li>
                  <li>&#10003; Export live student records to formatted PDF or CSV</li>
                </ul>
                <div class="portal-actions">
                  <a href="#/admin/login" class="btn btn-dark">${hasAdminAccount() ? 'Admin Sign In' : 'Setup Admin Account'} &rarr;</a>
                </div>
              </article>
            </section>
          </div>
        </main>
      </div>
    `;
  }

  function renderStudentRegisterView(values = {}, errors = {}) {
    return `
      <div class="auth-page">
        <div class="card auth-card">
          <div class="auth-header">
            <a href="#/" class="brand-mark" style="justify-content:center"><span class="brand-icon">CL</span><span>CampusLedger</span></a>
            <h1>Student Registration</h1>
            <p>Create your account to set up and manage your student profile.</p>
          </div>
          <form id="student-register-form" class="auth-form" novalidate>
            ${renderBanner(state.banner)}
            ${renderFormField({ name: 'name', label: 'Full Name', value: values.name, error: errors.name, required: true, placeholder: 'e.g. Jordan Rivera' })}
            ${renderFormField({ name: 'email', label: 'Email Address', type: 'email', value: values.email, error: errors.email, required: true, placeholder: 'you@university.edu' })}
            ${renderFormField({ name: 'password', label: 'Password', type: 'password', value: values.password, error: errors.password, required: true, hint: 'At least 8 characters with uppercase, lowercase, and a number.', placeholder: 'Create a strong password' })}
            ${renderFormField({ name: 'confirmPassword', label: 'Confirm Password', type: 'password', value: values.confirmPassword, error: errors.confirmPassword, required: true, placeholder: 'Re-enter your password' })}
            <button type="submit" class="btn btn-primary btn-full">Create Student Account</button>
          </form>
          <div class="auth-footer">
            <span>Already registered? <a href="#/student/login" class="text-link">Sign in here</a></span>
            <span>Administrator access? <a href="#/admin/login" class="text-link">Admin Sign In</a></span>
          </div>
        </div>
      </div>
    `;
  }

  function renderStudentLoginView(values = {}, errors = {}) {
    return `
      <div class="auth-page">
        <div class="card auth-card">
          <div class="auth-header">
            <a href="#/" class="brand-mark" style="justify-content:center"><span class="brand-icon">CL</span><span>CampusLedger</span></a>
            <h1>Student Sign In</h1>
            <p>Access your student dashboard and saved profile details.</p>
          </div>
          <form id="student-login-form" class="auth-form" novalidate>
            ${renderBanner(state.banner)}
            ${renderFormField({ name: 'email', label: 'Email Address', type: 'email', value: values.email, error: errors.email, required: true, placeholder: 'you@university.edu' })}
            ${renderFormField({ name: 'password', label: 'Password', type: 'password', value: values.password, error: errors.password, required: true, placeholder: 'Enter your password' })}
            <button type="submit" class="btn btn-primary btn-full">Sign In to Student Portal</button>
            <button type="button" class="btn btn-secondary btn-full" data-action="demo-student-login">Explore as Sample Student (Aarav Patel)</button>
          </form>
          <div class="auth-footer">
            <span>New student? <a href="#/student/register" class="text-link">Register an account</a></span>
            <span>Administrator access? <a href="#/admin/login" class="text-link">Go to Admin Sign In</a></span>
          </div>
        </div>
      </div>
    `;
  }

  function renderAdminAuthView(values = {}, errors = {}) {
    const adminExists = hasAdminAccount();
    if (!adminExists) {
      return `
        <div class="auth-page auth-page-admin">
          <div class="card auth-card">
            <div class="auth-header">
              <a href="#/" class="brand-mark" style="justify-content:center"><span class="brand-icon brand-icon-dark">AD</span><span>CampusLedger</span></a>
              <h1>Initial Admin Setup</h1>
              <p>Create the first administrator account (no hard-coded credentials are stored).</p>
            </div>
            <form id="admin-setup-form" class="auth-form" novalidate>
              ${renderBanner(state.banner)}
              ${renderFormField({ name: 'name', label: 'Admin Full Name', value: values.name, error: errors.name, required: true, placeholder: 'e.g. Campus Registrar' })}
              ${renderFormField({ name: 'email', label: 'Admin Email', type: 'email', value: values.email, error: errors.email, required: true, placeholder: 'admin@university.edu' })}
              ${renderFormField({ name: 'password', label: 'Admin Password', type: 'password', value: values.password, error: errors.password, required: true, hint: '8+ characters with uppercase, lowercase, and a number.', placeholder: 'Create a strong password' })}
              ${renderFormField({ name: 'confirmPassword', label: 'Confirm Password', type: 'password', value: values.confirmPassword, error: errors.confirmPassword, required: true, placeholder: 'Re-enter password' })}
              <button type="submit" class="btn btn-dark btn-full">Create Admin Account</button>
            </form>
            <div class="auth-footer">
              <span>Student portal? <a href="#/student/login" class="text-link">Student Sign In</a></span>
            </div>
          </div>
        </div>
      `;
    }

    return `
      <div class="auth-page auth-page-admin">
        <div class="card auth-card">
          <div class="auth-header">
            <a href="#/" class="brand-mark" style="justify-content:center"><span class="brand-icon brand-icon-dark">AD</span><span>CampusLedger</span></a>
            <h1>Administrator Sign In</h1>
            <p>Restricted access for authorized academic administrators.</p>
          </div>
          <form id="admin-login-form" class="auth-form" novalidate>
            ${renderBanner(state.banner)}
            ${renderFormField({ name: 'email', label: 'Admin Email', type: 'email', value: values.email, error: errors.email, required: true, placeholder: 'admin@university.edu' })}
            ${renderFormField({ name: 'password', label: 'Password', type: 'password', value: values.password, error: errors.password, required: true, placeholder: 'Enter admin password' })}
            <button type="submit" class="btn btn-dark btn-full">Sign In to Admin Console</button>
          </form>
          <div class="auth-footer">
            <span>Student portal? <a href="#/student/login" class="text-link">Student Sign In</a></span>
          </div>
        </div>
      </div>
    `;
  }

  // ==========================================================================
  // Views: Student Portal
  // ==========================================================================

  function renderStudentShell(user, activeRoute, innerHtml) {
    return `
      <div class="student-shell">
        <header class="student-navbar">
          <div class="container student-navbar-inner">
            <a href="#/student/dashboard" class="brand-mark"><span class="brand-icon">CL</span><span>CampusLedger Student</span></a>
            <nav class="student-nav-links" aria-label="Student navigation">
              <a href="#/student/dashboard" class="nav-pill ${activeRoute === '/student/dashboard' ? 'active' : ''}">My Overview</a>
              <a href="#/student/academics" class="nav-pill ${activeRoute === '/student/academics' ? 'active' : ''}">Academics &amp; GPA</a>
              <a href="#/student/profile" class="nav-pill ${activeRoute === '/student/profile' ? 'active' : ''}">Profile Details</a>
            </nav>
            <div class="student-nav-right">
              ${renderThemeToggleBtn()}
              <span class="user-chip">${esc(user.name)}</span>
              <button type="button" class="btn btn-secondary btn-sm" data-action="logout">Sign Out</button>
            </div>
            <button type="button" class="mobile-menu-btn" data-action="toggle-student-menu" aria-label="Toggle menu">${state.mobileMenuOpen ? 'Close' : 'Menu'}</button>
          </div>
          <div class="student-mobile-drawer ${state.mobileMenuOpen ? 'open' : ''}">
            <a href="#/student/dashboard" class="nav-pill ${activeRoute === '/student/dashboard' ? 'active' : ''}">My Overview</a>
            <a href="#/student/academics" class="nav-pill ${activeRoute === '/student/academics' ? 'active' : ''}">Academics &amp; GPA</a>
            <a href="#/student/profile" class="nav-pill ${activeRoute === '/student/profile' ? 'active' : ''}">Profile Details</a>
            <div style="display:flex;justify-content:space-between;align-items:center;padding-top:8px;gap:8px;flex-wrap:wrap">
              ${renderThemeToggleBtn()}
              <button type="button" class="btn btn-secondary btn-sm" data-action="logout">Sign Out</button>
            </div>
          </div>
        </header>
        <main class="student-main"><div class="container">${innerHtml}</div></main>
      </div>
    `;
  }

  function renderStudentDashboardView(user) {
    const keys = ['student_id', 'date_of_birth', 'phone', 'address', 'course', 'year_of_study'];
    const filled = keys.filter((k) => user[k] !== null && user[k] !== '').length;
    const pct = Math.round((filled / keys.length) * 100);
    const metrics = computeStudentMetrics(user);

    const inner = `
      <div class="page-header">
        <div><h1>Student Overview</h1><p>Review your saved academic record, digital student ID pass, and standing.</p></div>
        <div class="page-actions">
          <a href="#/student/academics" class="btn btn-secondary">GPA &amp; Courses</a>
          <a href="#/student/profile" class="btn btn-primary">${user.profile_completed ? 'Update Profile' : 'Complete Profile'}</a>
        </div>
      </div>
      ${renderBanner(state.banner)}
      ${!user.profile_completed ? `<div class="alert alert-warning" style="margin-bottom:20px"><div class="alert-content"><span>Your student profile is ${pct}% complete (${filled} of ${keys.length} fields filled). Add your remaining details on the Profile page.</span></div></div>` : ''}
      <div class="card card-padded" style="margin-bottom:20px">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:12px">
          <div>
            <h2 style="font-size:1.3rem">${esc(user.name)}</h2>
            <div class="meta-line" style="margin-top:4px">
              <span>${esc(user.email)}</span>
              <span aria-hidden="true">&middot;</span>
              <span class="tabular-nums">${metrics.gpa !== null ? `CGPA ${metrics.gpa.toFixed(2)}` : 'No grades logged'}</span>
              <span aria-hidden="true">&middot;</span>
              <span>${esc(metrics.standing)}</span>
            </div>
          </div>
          <span class="badge ${user.profile_completed ? 'badge-success' : 'badge-warning'}">${user.profile_completed ? 'Profile Complete' : `${pct}% Complete`}</span>
        </div>
        <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
      </div>
      <div class="student-overview-grid">
        <div class="card card-padded">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px;gap:12px;flex-wrap:wrap">
            <h2 style="font-size:1.12rem">Saved Student Details</h2>
            <span class="table-sub-text">Last updated: ${esc(formatDisplayDate(user.updated_at))}</span>
          </div>
          <div class="detail-grid">
            <div class="detail-item"><span class="detail-label">Student ID</span><span class="detail-value font-mono ${!user.student_id ? 'detail-empty' : ''}">${esc(user.student_id || 'Not added yet')}</span></div>
            <div class="detail-item"><span class="detail-label">Email Address</span><span class="detail-value">${esc(user.email)}</span></div>
            <div class="detail-item"><span class="detail-label">Course / Program</span><span class="detail-value ${!user.course ? 'detail-empty' : ''}">${esc(user.course || 'Not added yet')}</span></div>
            <div class="detail-item"><span class="detail-label">Year of Study</span><span class="detail-value tabular-nums ${!user.year_of_study ? 'detail-empty' : ''}">${user.year_of_study ? `Year ${esc(user.year_of_study)}` : 'Not added yet'}</span></div>
            <div class="detail-item"><span class="detail-label">Date of Birth</span><span class="detail-value tabular-nums ${!user.date_of_birth ? 'detail-empty' : ''}">${esc(user.date_of_birth || 'Not added yet')}</span></div>
            <div class="detail-item"><span class="detail-label">Phone Number</span><span class="detail-value tabular-nums ${!user.phone ? 'detail-empty' : ''}">${esc(user.phone || 'Not added yet')}</span></div>
            <div class="detail-item detail-item-full"><span class="detail-label">Residential Address</span><span class="detail-value ${!user.address ? 'detail-empty' : ''}">${esc(user.address || 'Not added yet')}</span></div>
          </div>
        </div>
        <div>
          <h2 style="font-size:1rem;margin-bottom:10px;color:var(--text-secondary)">Digital Student ID Pass</h2>
          ${renderDigitalIdCard(user)}
        </div>
      </div>
    `;
    return renderStudentShell(user, '/student/dashboard', inner);
  }

  function renderStudentAcademicsView(user) {
    const courses = Array.isArray(user.enrollments) ? user.enrollments : [];
    const metrics = computeStudentMetrics(user);
    const currentPoints = (metrics.gpa || 0) * metrics.totalCredits;
    const projectedGpa =
      metrics.totalCredits + state.simCredits > 0
        ? (currentPoints + state.simGpa * state.simCredits) / (metrics.totalCredits + state.simCredits)
        : state.simGpa;

    const gradeOpts = Object.keys(GRADE_POINTS)
      .map((g) => `<option value="${g}">${g} (${GRADE_POINTS[g].toFixed(1)})</option>`)
      .join('');

    const inner = `
      <div class="page-header">
        <div><h1>Academics &amp; GPA Planner</h1><p>Track enrolled courses, attendance health, and simulate your future cumulative GPA.</p></div>
        <div class="page-actions">
          <a href="#/student/dashboard" class="btn btn-secondary">&larr; Overview</a>
        </div>
      </div>
      ${renderBanner(state.banner)}
      <section class="gpa-summary-grid">
        <article class="card stat-card">
          <div><div class="stat-label">Cumulative GPA</div><div class="stat-value font-mono">${metrics.gpa !== null ? metrics.gpa.toFixed(2) : '0.00'}</div><div class="stat-sub">${esc(metrics.standing)}</div></div>
          <span class="stat-icon" style="background:var(--brand-primary-soft);color:var(--brand-primary)">GPA</span>
        </article>
        <article class="card stat-card">
          <div><div class="stat-label">Enrolled Credits</div><div class="stat-value font-mono">${metrics.totalCredits}</div><div class="stat-sub">${metrics.courseCount} active course${metrics.courseCount === 1 ? '' : 's'}</div></div>
          <span class="stat-icon" style="background:var(--brand-indigo-soft);color:var(--brand-indigo)">CR</span>
        </article>
        <article class="card stat-card">
          <div><div class="stat-label">Avg Attendance</div><div class="stat-value font-mono">${metrics.avgAttendance !== null ? `${metrics.avgAttendance}%` : '—'}</div><div class="stat-sub">${metrics.avgAttendance !== null && metrics.avgAttendance >= 85 ? 'Healthy attendance' : metrics.avgAttendance !== null ? 'Needs attention' : 'Add a course'}</div></div>
          <span class="stat-icon" style="background:var(--success-soft);color:var(--success)">ATT</span>
        </article>
      </section>

      <div class="card card-padded" style="margin-bottom:20px">
        <h2 style="font-size:1.1rem;margin-bottom:14px">Add Course Module</h2>
        <form id="student-course-form" novalidate>
          <div class="form-grid">
            ${renderFormField({ name: 'code', label: 'Course Code', required: true, placeholder: 'e.g. CS-340' })}
            ${renderFormField({ name: 'title', label: 'Course Title', required: true, placeholder: 'e.g. Operating Systems' })}
            ${renderFormField({ name: 'credits', label: 'Credits', type: 'number', value: '3', required: true, placeholder: '1 - 6' })}
            ${renderFormField({ name: 'attendance', label: 'Attendance %', type: 'number', value: '92', required: true, placeholder: '0 - 100' })}
            <div class="form-field">
              <label class="form-label" for="course-grade">Grade<span class="form-required">*</span></label>
              <select id="course-grade" name="grade" class="form-select">${gradeOpts}</select>
            </div>
            <div class="form-field" style="justify-content:flex-end">
              <button type="submit" class="btn btn-primary">Add Course to Transcript</button>
            </div>
          </div>
        </form>
      </div>

      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;padding:18px 20px;border-bottom:1px solid var(--border-color)">
          <h2 style="font-size:1.1rem">Enrolled Courses</h2>
          <span class="table-sub-text tabular-nums">${courses.length} record${courses.length === 1 ? '' : 's'}</span>
        </div>
        ${courses.length === 0 ? `
          <div class="empty-state">
            <h3>No courses added yet</h3>
            <p>Add your current semester courses above to calculate your CGPA and unlock the What-If Grade Simulator.</p>
          </div>
        ` : `
          <div class="course-table-wrap">
            <table class="data-table">
              <thead><tr><th>Code</th><th>Course Title</th><th>Credits</th><th>Attendance</th><th>Grade</th><th style="text-align:right">Action</th></tr></thead>
              <tbody>
                ${courses.map((c) => {
                  const attColor = c.attendance >= 85 ? 'var(--success)' : c.attendance >= 75 ? 'var(--warning)' : 'var(--danger)';
                  const gOpts = Object.keys(GRADE_POINTS)
                    .map((g) => `<option value="${g}" ${c.grade === g ? 'selected' : ''}>${g}</option>`)
                    .join('');
                  return `
                    <tr>
                      <td class="font-mono">${esc(c.code)}</td>
                      <td><div class="table-primary-text">${esc(c.title)}</div></td>
                      <td class="tabular-nums">${esc(c.credits)}</td>
                      <td>
                        <div class="attendance-pill-track"><div class="attendance-pill-fill" style="width:${c.attendance}%;background:${attColor}"></div></div>
                        <span class="tabular-nums">${esc(c.attendance)}%</span>
                      </td>
                      <td>
                        <select class="grade-select-inline" data-action="change-course-grade" data-course-id="${esc(c.id)}" aria-label="Grade for ${esc(c.code)}">${gOpts}</select>
                      </td>
                      <td style="text-align:right">
                        <button type="button" class="btn btn-ghost btn-sm" style="color:var(--danger)" data-action="remove-course" data-course-id="${esc(c.id)}">Remove</button>
                      </td>
                    </tr>
                  `;
                }).join('')}
              </tbody>
            </table>
          </div>
        `}
      </div>

      <section class="simulator-panel">
        <div>
          <h2 style="font-size:1.1rem">What-If Semester GPA Simulator</h2>
          <p style="color:var(--text-secondary);font-size:0.9rem;margin-top:4px">Adjust upcoming semester credits and target term GPA to project your new cumulative standing.</p>
          <div class="sim-controls">
            <label style="font-size:0.86rem;font-weight:600">
              Next Term Credits: <span id="sim-credits-label" class="font-mono">${state.simCredits}</span>
              <input id="sim-credits-range" type="range" min="3" max="24" step="1" value="${state.simCredits}" style="display:block;margin-top:6px;width:160px" />
            </label>
            <label style="font-size:0.86rem;font-weight:600">
              Expected Term GPA: <span id="sim-gpa-label" class="font-mono">${state.simGpa.toFixed(2)}</span>
              <input id="sim-gpa-range" type="range" min="1.0" max="4.0" step="0.05" value="${state.simGpa}" style="display:block;margin-top:6px;width:160px" />
            </label>
          </div>
        </div>
        <div class="sim-result-box">
          <div class="stat-label">Projected CGPA</div>
          <div id="sim-projected-gpa" class="stat-value font-mono" style="color:var(--brand-primary)">${projectedGpa.toFixed(2)}</div>
          <div id="sim-projected-delta" class="stat-sub font-mono">${metrics.gpa !== null ? `${projectedGpa >= metrics.gpa ? '+' : ''}${(projectedGpa - metrics.gpa).toFixed(2)} change` : 'Target baseline'}</div>
        </div>
      </section>
    `;
    return renderStudentShell(user, '/student/academics', inner);
  }

  function renderStudentProfileView(user, formValues, errors = {}) {
    const v = formValues || user;
    const inner = `
      <div class="page-header">
        <div><h1>Profile Details</h1><p>Add or update your academic, contact, and enrollment details.</p></div>
        <div class="page-actions"><a href="#/student/dashboard" class="btn btn-secondary">&larr; Back to Overview</a></div>
      </div>
      <div class="card card-padded">
        ${renderBanner(state.banner)}
        <form id="student-profile-form" novalidate>
          <div class="form-grid">
            ${renderFormField({ name: 'name', label: 'Full Name', value: v.name, error: errors.name, required: true, placeholder: 'Your full name' })}
            ${renderFormField({ name: 'email', label: 'Account Email', type: 'email', value: user.email, disabled: true, hint: 'Registered account email.' })}
            ${renderFormField({ name: 'student_id', label: 'Student ID', value: v.student_id, error: errors.student_id, required: true, placeholder: 'e.g. STU-2026-001', hint: '3-32 chars (letters, numbers, hyphens, underscores).' })}
            ${renderFormField({ name: 'date_of_birth', label: 'Date of Birth', type: 'date', value: v.date_of_birth, error: errors.date_of_birth, required: true })}
            ${renderFormField({ name: 'course', label: 'Course / Program', value: v.course, error: errors.course, required: true, placeholder: 'e.g. Computer Science' })}
            ${renderFormField({ name: 'year_of_study', label: 'Year of Study', type: 'select', value: v.year_of_study ? String(v.year_of_study) : '', error: errors.year_of_study, required: true, options: yearSelectOptions() })}
            ${renderFormField({ name: 'phone', label: 'Phone Number', type: 'tel', value: v.phone, error: errors.phone, required: true, placeholder: '+1 (555) 234-5678' })}
            ${renderFormField({ name: 'address', label: 'Residential Address', type: 'textarea', rows: 3, value: v.address, error: errors.address, required: true, fullWidth: true, placeholder: 'Street address, city, postal code' })}
          </div>
          <div style="display:flex;justify-content:flex-end;gap:12px;margin-top:24px;padding-top:18px;border-top:1px solid var(--border-color)">
            <a href="#/student/dashboard" class="btn btn-secondary">Cancel</a>
            <button type="submit" class="btn btn-primary">Save Profile Details</button>
          </div>
        </form>
      </div>
    `;
    return renderStudentShell(user, '/student/profile', inner);
  }

  // ==========================================================================
  // Views: Admin Console
  // ==========================================================================

  function renderAdminShell(user, activeRoute, innerHtml) {
    return `
      <div class="admin-shell">
        ${state.adminSidebarOpen ? '<div class="admin-mobile-overlay" data-action="close-admin-sidebar"></div>' : ''}
        <aside class="admin-sidebar ${state.adminSidebarOpen ? 'mobile-open' : ''}">
          <div class="admin-brand">
            <span class="brand-icon">AD</span>
            <div><div class="admin-brand-title">CampusLedger</div><div class="admin-brand-sub">Admin Console</div></div>
          </div>
          <nav class="admin-nav">
            <a href="#/admin/dashboard" class="admin-nav-link ${activeRoute === '/admin/dashboard' ? 'active' : ''}">Dashboard</a>
            <a href="#/admin/students" class="admin-nav-link ${activeRoute === '/admin/students' ? 'active' : ''}">Student Records</a>
            <button type="button" class="admin-nav-link" data-action="open-cmd-palette">
              <span>Quick Jump</span>
              <span class="kbd-hint">Ctrl+K</span>
            </button>
            <button type="button" class="admin-nav-link" data-action="open-admin-settings">Admin Credentials</button>
            <button type="button" class="admin-nav-link" data-action="toggle-theme">${state.theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}</button>
          </nav>
          <div class="admin-sidebar-footer">
            <div class="admin-user-meta"><strong>${esc(user.name)}</strong><span>${esc(user.email)}</span></div>
            <button type="button" class="btn btn-secondary btn-sm btn-full" data-action="logout">Sign Out</button>
          </div>
        </aside>
        <div class="admin-content-wrap">
          <div class="admin-mobile-header">
            <strong>CampusLedger Admin</strong>
            <div style="display:flex;gap:8px;align-items:center">
              <button type="button" class="btn btn-ghost btn-sm" style="color:#fff" data-action="open-cmd-palette">Search</button>
              <button type="button" class="btn btn-ghost btn-sm" style="color:#fff" data-action="toggle-admin-sidebar">${state.adminSidebarOpen ? 'Close' : 'Menu'}</button>
            </div>
          </div>
          <main class="admin-main">${innerHtml}</main>
        </div>
      </div>
    `;
  }

  function renderCompletionDonutSvg(completed, pending, total) {
    const r = 46;
    const circ = 2 * Math.PI * r;
    const compLen = total > 0 ? (completed / total) * circ : 0;
    const pendLen = total > 0 ? (pending / total) * circ : 0;
    const pct = total > 0 ? Math.round((completed / total) * 100) : 0;
    return `
      <svg width="124" height="124" viewBox="0 0 124 124" aria-label="Profile completion chart">
        <circle cx="62" cy="62" r="${r}" fill="none" stroke="var(--bg-muted)" stroke-width="14"/>
        ${total > 0 ? `<circle cx="62" cy="62" r="${r}" fill="none" stroke="var(--warning)" stroke-width="14" stroke-dasharray="${pendLen} ${circ}" stroke-dashoffset="${-compLen}" transform="rotate(-90 62 62)"/>` : ''}
        ${total > 0 ? `<circle cx="62" cy="62" r="${r}" fill="none" stroke="var(--success)" stroke-width="14" stroke-dasharray="${compLen} ${circ}" transform="rotate(-90 62 62)"/>` : ''}
        <text x="62" y="60" text-anchor="middle" fill="var(--text-primary)" font-family="Plus Jakarta Sans, sans-serif" font-weight="800" font-size="20">${pct}%</text>
        <text x="62" y="77" text-anchor="middle" fill="var(--text-muted)" font-size="10" font-weight="600">COMPLETE</text>
      </svg>
    `;
  }

  function renderAdminDashboardView(user) {
    const students = getStudentsList();
    const total = students.length;
    const completed = students.filter((s) => s.profile_completed).length;
    const pending = total - completed;
    const coursesMap = new Map();
    const yearsMap = new Map();
    let gpaSum = 0;
    let gpaCount = 0;

    students.forEach((s) => {
      if (s.course) coursesMap.set(s.course, (coursesMap.get(s.course) || 0) + 1);
      if (s.year_of_study) yearsMap.set(s.year_of_study, (yearsMap.get(s.year_of_study) || 0) + 1);
      const m = computeStudentMetrics(s);
      if (m.gpa !== null) {
        gpaSum += m.gpa;
        gpaCount++;
      }
    });

    const avgGpa = gpaCount > 0 ? (gpaSum / gpaCount).toFixed(2) : '—';
    const byYear = [...yearsMap.entries()].sort((a, b) => a[0] - b[0]);
    const byCourse = [...coursesMap.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 8);
    const maxYear = Math.max(1, ...byYear.map((x) => x[1]));
    const maxCourse = Math.max(1, ...byCourse.map((x) => x[1]));
    const recent = [...students].sort((a, b) => new Date(b.created_at) - new Date(a.created_at)).slice(0, 5);

    const inner = `
      <div class="page-header">
        <div><h1>Admin Dashboard</h1><p>Real-time summary of student registrations, academic standing, and cohort distribution.</p></div>
        <div class="page-actions">
          ${total === 0 ? `<button type="button" class="btn btn-secondary" data-action="seed-sample-cohort">Load Sample Cohort</button>` : ''}
          <button type="button" class="btn btn-secondary" data-action="export-csv">Export CSV</button>
          <button type="button" class="btn btn-secondary" data-action="export-pdf">Download Latest PDF</button>
          <a href="#/admin/students" class="btn btn-primary">Manage Students &rarr;</a>
        </div>
      </div>
      ${renderBanner(state.banner)}
      <section class="stats-grid">
        <article class="card stat-card"><div><div class="stat-label">Total Students</div><div class="stat-value tabular-nums">${total}</div><div class="stat-sub">Registered accounts</div></div><span class="stat-icon" style="background:var(--brand-primary-soft);color:var(--brand-primary)">ST</span></article>
        <article class="card stat-card"><div><div class="stat-label">Completed Profiles</div><div class="stat-value tabular-nums">${completed}</div><div class="stat-sub">${total ? `${Math.round((completed / total) * 100)}% of roster` : 'No students yet'}</div></div><span class="stat-icon" style="background:var(--success-soft);color:var(--success)">OK</span></article>
        <article class="card stat-card"><div><div class="stat-label">Cohort Avg GPA</div><div class="stat-value font-mono">${avgGpa}</div><div class="stat-sub">${gpaCount} graded student${gpaCount === 1 ? '' : 's'}</div></div><span class="stat-icon" style="background:var(--brand-indigo-soft);color:var(--brand-indigo)">GPA</span></article>
        <article class="card stat-card"><div><div class="stat-label">Active Courses</div><div class="stat-value tabular-nums">${coursesMap.size}</div><div class="stat-sub">Distinct programs</div></div><span class="stat-icon" style="background:var(--warning-soft);color:var(--warning)">CR</span></article>
      </section>
      <section class="two-col-grid">
        <div class="card card-padded">
          <h2 style="font-size:1.08rem">Profile Readiness &amp; Cohort Breakdown</h2>
          <div class="donut-layout">
            ${renderCompletionDonutSvg(completed, pending, total)}
            <div class="donut-legend">
              <div class="donut-legend-row"><span><span class="donut-swatch" style="background:var(--success)"></span>Completed Profiles</span><strong class="tabular-nums">${completed}</strong></div>
              <div class="donut-legend-row"><span><span class="donut-swatch" style="background:var(--warning)"></span>Pending Profiles</span><strong class="tabular-nums">${pending}</strong></div>
              <div class="donut-legend-row" style="border-bottom:none"><span><span class="donut-swatch" style="background:var(--brand-primary)"></span>Total Enrolled</span><strong class="tabular-nums">${total}</strong></div>
            </div>
          </div>
          ${byYear.length > 0 ? `<div class="bar-list" style="margin-top:20px;padding-top:16px;border-top:1px solid var(--border-color)">${byYear.map(([yr, cnt]) => `<div><div class="bar-item-head"><span>Year ${yr}</span><strong class="tabular-nums">${cnt}</strong></div><div class="bar-track"><div class="bar-fill" style="width:${(cnt / maxYear) * 100}%"></div></div></div>`).join('')}</div>` : ''}
        </div>
        <div class="card card-padded">
          <h2 style="font-size:1.08rem">Enrollment by Course</h2>
          ${byCourse.length === 0 ? '<p style="color:var(--text-muted);margin-top:16px;font-size:0.9rem">No course data recorded yet.</p>' : `<div class="bar-list">${byCourse.map(([cr, cnt]) => `<div><div class="bar-item-head"><span>${esc(cr)}</span><strong class="tabular-nums">${cnt}</strong></div><div class="bar-track"><div class="bar-fill" style="width:${(cnt / maxCourse) * 100}%;background:var(--brand-indigo)"></div></div></div>`).join('')}</div>`}
        </div>
      </section>
      <section class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;padding:18px 20px;border-bottom:1px solid var(--border-color)">
          <h2 style="font-size:1.08rem">Recently Registered Students</h2>
          <a href="#/admin/students" class="text-link" style="font-size:0.88rem">View All Students</a>
        </div>
        ${recent.length === 0 ? '<div class="empty-state"><h3>No students registered yet</h3><p>Add a student from Student Records, load sample cohort data, or let students self-register.</p><div style="display:flex;gap:10px;flex-wrap:wrap;justify-content:center"><button type="button" class="btn btn-secondary btn-sm" data-action="seed-sample-cohort">Load Sample Cohort</button><a href="#/admin/students" class="btn btn-primary btn-sm">Go to Student Records</a></div></div>' : `
          <div class="table-wrapper"><table class="data-table">
            <thead><tr><th>Student</th><th>Student ID</th><th>Course</th><th>CGPA</th><th>Status</th><th>Registered</th></tr></thead>
            <tbody>${recent.map((s) => {
              const m = computeStudentMetrics(s);
              return `<tr><td><div class="table-primary-text">${esc(s.name)}</div><div class="table-sub-text">${esc(s.email)}</div></td><td class="font-mono">${s.student_id ? esc(s.student_id) : '<span class="table-sub-text">Pending</span>'}</td><td>${s.course ? `${esc(s.course)}${s.year_of_study ? `<div class="table-sub-text">Year ${s.year_of_study}</div>` : ''}` : '<span class="table-sub-text">Not specified</span>'}</td><td class="font-mono">${m.gpa !== null ? m.gpa.toFixed(2) : '<span class="table-sub-text">—</span>'}</td><td><span class="badge ${s.profile_completed ? 'badge-success' : 'badge-warning'}">${s.profile_completed ? 'Complete' : 'Pending'}</span></td><td class="tabular-nums">${esc(formatDisplayDate(s.created_at))}</td></tr>`;
            }).join('')}</tbody>
          </table></div>
        `}
      </section>
    `;
    return renderAdminShell(user, '/admin/dashboard', inner);
  }

  function getFilteredStudents() {
    const all = getStudentsList();
    const search = state.search.toLowerCase();
    let list = all.filter((s) => {
      if (search) {
        const hit =
          (s.name || '').toLowerCase().includes(search) ||
          (s.email || '').toLowerCase().includes(search) ||
          (s.student_id || '').toLowerCase().includes(search) ||
          (s.course || '').toLowerCase().includes(search);
        if (!hit) return false;
      }
      if (state.courseFilter && s.course !== state.courseFilter) return false;
      if (state.yearFilter && String(s.year_of_study || '') !== state.yearFilter) return false;
      if (state.statusFilter === 'complete' && !s.profile_completed) return false;
      if (state.statusFilter === 'incomplete' && s.profile_completed) return false;
      return true;
    });

    list.sort((a, b) => {
      switch (state.sortBy) {
        case 'created_at_asc':
          return new Date(a.created_at) - new Date(b.created_at);
        case 'name_asc':
          return (a.name || '').localeCompare(b.name || '');
        case 'name_desc':
          return (b.name || '').localeCompare(a.name || '');
        case 'id_asc':
          return (a.student_id || 'zzz').localeCompare(b.student_id || 'zzz');
        case 'year_asc':
          return (a.year_of_study || 99) - (b.year_of_study || 99);
        case 'gpa_desc':
          return (computeStudentMetrics(b).gpa ?? -1) - (computeStudentMetrics(a).gpa ?? -1);
        default:
          return new Date(b.created_at) - new Date(a.created_at);
      }
    });

    const courses = [...new Set(all.map((s) => s.course).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    return { list, courses, totalAll: all.length };
  }

  function renderStudentsDirectoryContent() {
    const { list, courses, totalAll } = getFilteredStudents();
    const total = list.length;
    const totalPages = Math.max(1, Math.ceil(total / state.limit));
    if (state.page > totalPages) state.page = totalPages;
    const startIdx = (state.page - 1) * state.limit;
    const paged = list.slice(startIdx, startIdx + state.limit);
    const hasFilters = Boolean(state.search || state.courseFilter || state.yearFilter || state.statusFilter);

    const courseSelect = document.getElementById('filter-course');
    if (courseSelect) {
      courseSelect.innerHTML =
        '<option value="">All Courses</option>' +
        courses.map((c) => `<option value="${esc(c)}" ${state.courseFilter === c ? 'selected' : ''}>${esc(c)}</option>`).join('');
    }
    const clearBtn = document.getElementById('clear-search-btn');
    if (clearBtn) clearBtn.style.display = state.search ? 'inline-flex' : 'none';
    const resetBtn = document.getElementById('reset-filters-btn');
    if (resetBtn) resetBtn.style.display = hasFilters ? 'inline-flex' : 'none';

    if (total === 0) {
      return `
        <div class="empty-state">
          <h3>${hasFilters ? 'No matching student records' : 'No student records yet'}</h3>
          <p>${hasFilters ? 'Try adjusting or clearing your search keywords and filters.' : 'Add your first student record, load the sample cohort, or let students self-register.'}</p>
          <div style="display:flex;gap:10px;flex-wrap:wrap;justify-content:center">
            ${!hasFilters && totalAll === 0 ? '<button type="button" class="btn btn-secondary btn-sm" data-action="seed-sample-cohort">Load Sample Cohort</button>' : ''}
            ${hasFilters ? '<button type="button" class="btn btn-secondary btn-sm" data-action="reset-filters">Reset Filters</button>' : '<button type="button" class="btn btn-primary btn-sm" data-action="open-add-student">+ Add Student</button>'}
          </div>
        </div>
      `;
    }

    const startItem = startIdx + 1;
    const endItem = Math.min(total, startIdx + state.limit);
    const pageNums = [];
    for (let p = Math.max(1, state.page - 2); p <= Math.min(totalPages, state.page + 2); p++) pageNums.push(p);
    const allPagedSelected = paged.length > 0 && paged.every((s) => state.selectedIds.has(s.id));

    return `
      ${state.selectedIds.size > 0 ? `
        <div class="bulk-bar" style="margin:14px 16px 0">
          <span class="tabular-nums" style="font-weight:600;font-size:0.9rem">${state.selectedIds.size} student${state.selectedIds.size === 1 ? '' : 's'} selected</span>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            <button type="button" class="btn btn-secondary btn-sm" data-action="bulk-export-csv">Export Selected CSV</button>
            <button type="button" class="btn btn-danger btn-sm" data-action="bulk-delete">Delete Selected</button>
            <button type="button" class="btn btn-ghost btn-sm" data-action="clear-selection">Clear</button>
          </div>
        </div>
      ` : ''}
      <div class="table-wrapper desktop-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th style="width:40px"><input type="checkbox" aria-label="Select all on page" data-action="toggle-select-all" ${allPagedSelected ? 'checked' : ''} /></th>
              <th>Student ID</th>
              <th>Student</th>
              <th>Course &amp; Year</th>
              <th>CGPA</th>
              <th>Status</th>
              <th style="text-align:right">Actions</th>
            </tr>
          </thead>
          <tbody>
            ${paged
              .map((s) => {
                const m = computeStudentMetrics(s);
                return `
                <tr>
                  <td><input type="checkbox" aria-label="Select ${esc(s.name)}" data-action="toggle-select-student" data-id="${s.id}" ${state.selectedIds.has(s.id) ? 'checked' : ''} /></td>
                  <td class="font-mono">${s.student_id ? esc(s.student_id) : '<span class="table-sub-text">Pending</span>'}</td>
                  <td><div class="table-primary-text">${esc(s.name)}</div><div class="table-sub-text">${esc(s.email)}</div></td>
                  <td>${s.course ? `${esc(s.course)}${s.year_of_study ? `<div class="table-sub-text">Year ${s.year_of_study}</div>` : ''}` : '<span class="table-sub-text">Not specified</span>'}</td>
                  <td class="font-mono">${m.gpa !== null ? m.gpa.toFixed(2) : '<span class="table-sub-text">—</span>'}</td>
                  <td><span class="badge ${s.profile_completed ? 'badge-success' : 'badge-warning'}">${s.profile_completed ? 'Complete' : 'Pending'}</span></td>
                  <td style="text-align:right">
                    <div class="row-actions">
                      <button type="button" class="btn btn-ghost btn-sm" data-action="view-student" data-id="${s.id}">View</button>
                      <button type="button" class="btn btn-ghost btn-sm" data-action="edit-student" data-id="${s.id}">Edit</button>
                      <button type="button" class="btn btn-ghost btn-sm" style="color:var(--danger)" data-action="delete-student" data-id="${s.id}">Delete</button>
                    </div>
                  </td>
                </tr>`;
              })
              .join('')}
          </tbody>
        </table>
      </div>
      <div class="mobile-cards-list">
        ${paged
          .map(
            (s) => `
            <article class="mobile-student-card">
              <div class="mobile-student-card-top">
                <div><div class="table-primary-text">${esc(s.name)}</div><div class="table-sub-text">${esc(s.email)}</div></div>
                <span class="badge ${s.profile_completed ? 'badge-success' : 'badge-warning'}">${s.profile_completed ? 'Complete' : 'Pending'}</span>
              </div>
              <div class="mobile-student-meta">
                <div><span class="table-sub-text">ID: </span><span class="font-mono">${esc(s.student_id || 'Pending')}</span></div>
                <div><span class="table-sub-text">Year: </span><span class="tabular-nums">${s.year_of_study ? `Year ${s.year_of_study}` : '-'}</span></div>
                <div style="grid-column:1 / -1"><span class="table-sub-text">Course: </span><span>${esc(s.course || 'Not specified')}</span></div>
              </div>
              <div style="display:flex;justify-content:flex-end;gap:8px">
                <button type="button" class="btn btn-secondary btn-sm" data-action="view-student" data-id="${s.id}">View</button>
                <button type="button" class="btn btn-secondary btn-sm" data-action="edit-student" data-id="${s.id}">Edit</button>
                <button type="button" class="btn btn-danger btn-sm" data-action="delete-student" data-id="${s.id}">Delete</button>
              </div>
            </article>`
          )
          .join('')}
      </div>
      <div class="pagination-bar">
        <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
          <span class="tabular-nums">Showing ${startItem}-${endItem} of ${total} students</span>
          <select id="rows-per-page" class="form-select" style="width:auto;padding:5px 10px;font-size:0.84rem">
            <option value="10" ${state.limit === 10 ? 'selected' : ''}>10 / page</option>
            <option value="25" ${state.limit === 25 ? 'selected' : ''}>25 / page</option>
            <option value="50" ${state.limit === 50 ? 'selected' : ''}>50 / page</option>
          </select>
        </div>
        <div class="pagination-controls">
          <button type="button" class="page-btn" data-action="page-to" data-page="${state.page - 1}" ${state.page <= 1 ? 'disabled' : ''}>Prev</button>
          ${pageNums.map((n) => `<button type="button" class="page-btn tabular-nums ${n === state.page ? 'active' : ''}" data-action="page-to" data-page="${n}">${n}</button>`).join('')}
          <button type="button" class="page-btn" data-action="page-to" data-page="${state.page + 1}" ${state.page >= totalPages ? 'disabled' : ''}>Next</button>
        </div>
      </div>
    `;
  }

  function renderAdminStudentsView(user) {
    const { courses } = getFilteredStudents();
    const hasFilters = Boolean(state.search || state.courseFilter || state.yearFilter || state.statusFilter);
    const inner = `
      <div class="page-header">
        <div><h1>Student Records</h1><p>Search, filter, multi-select, and export the latest student data as PDF or CSV.</p></div>
        <div class="page-actions">
          <button type="button" class="btn btn-secondary" data-action="export-csv">Export CSV</button>
          <button type="button" class="btn btn-secondary" data-action="export-pdf">Download Latest PDF</button>
          <button type="button" class="btn btn-primary" data-action="open-add-student">+ Add Student</button>
        </div>
      </div>
      ${renderBanner(state.banner)}
      <div class="card toolbar-card">
        <div class="search-box">
          <span class="search-icon">&#128269;</span>
          <input id="student-search-input" type="search" class="form-input search-input" placeholder="Search by name, email, course, or student ID..." value="${esc(state.search)}" />
          <button id="clear-search-btn" type="button" class="search-clear-btn" data-action="clear-search" aria-label="Clear search" style="display:${state.search ? 'inline-flex' : 'none'}">&times;</button>
        </div>
        <select id="filter-course" class="form-select filter-select" aria-label="Filter by course">
          <option value="">All Courses</option>
          ${courses.map((c) => `<option value="${esc(c)}" ${state.courseFilter === c ? 'selected' : ''}>${esc(c)}</option>`).join('')}
        </select>
        <select id="filter-year" class="form-select filter-select" aria-label="Filter by year">
          <option value="">All Years</option>
          ${yearSelectOptions().filter((o) => o.value).map((o) => `<option value="${o.value}" ${state.yearFilter === o.value ? 'selected' : ''}>${o.label}</option>`).join('')}
        </select>
        <select id="filter-status" class="form-select filter-select" aria-label="Filter by status">
          <option value="">All Statuses</option>
          <option value="complete" ${state.statusFilter === 'complete' ? 'selected' : ''}>Profile Complete</option>
          <option value="incomplete" ${state.statusFilter === 'incomplete' ? 'selected' : ''}>Profile Pending</option>
        </select>
        <select id="sort-students" class="form-select filter-select" aria-label="Sort students">
          <option value="created_at_desc" ${state.sortBy === 'created_at_desc' ? 'selected' : ''}>Newest First</option>
          <option value="created_at_asc" ${state.sortBy === 'created_at_asc' ? 'selected' : ''}>Oldest First</option>
          <option value="name_asc" ${state.sortBy === 'name_asc' ? 'selected' : ''}>Name (A-Z)</option>
          <option value="name_desc" ${state.sortBy === 'name_desc' ? 'selected' : ''}>Name (Z-A)</option>
          <option value="id_asc" ${state.sortBy === 'id_asc' ? 'selected' : ''}>Student ID (Asc)</option>
          <option value="year_asc" ${state.sortBy === 'year_asc' ? 'selected' : ''}>Year (1-8)</option>
          <option value="gpa_desc" ${state.sortBy === 'gpa_desc' ? 'selected' : ''}>Highest GPA</option>
        </select>
        <button id="reset-filters-btn" type="button" class="btn btn-ghost btn-sm" data-action="reset-filters" style="display:${hasFilters ? 'inline-flex' : 'none'}">Reset</button>
      </div>
      <div id="students-table-region" class="card">${renderStudentsDirectoryContent()}</div>
    `;
    return renderAdminShell(user, '/admin/students', inner);
  }

  // ==========================================================================
  // Modals (Add/Edit Student, View Student, Delete Confirm, Admin Credentials)
  // ==========================================================================

  function closeModal() {
    document.getElementById('modal-root').innerHTML = '';
  }

  function openModal(title, bodyHtml, footerHtml, small) {
    const root = document.getElementById('modal-root');
    root.innerHTML = `
      <div class="modal-backdrop" role="dialog" aria-modal="true" data-action="backdrop-close">
        <div class="modal-panel ${small ? 'modal-panel-sm' : ''}">
          <div class="modal-header">
            <h2>${esc(title)}</h2>
            <button type="button" class="btn btn-ghost btn-icon" data-action="close-modal" aria-label="Close">&times;</button>
          </div>
          <div class="modal-body">${bodyHtml}</div>
          <div class="modal-footer">${footerHtml}</div>
        </div>
      </div>
    `;
  }

  function openStudentFormModal(student, values = null, errors = {}, modalError = '') {
    const isEdit = Boolean(student);
    const v = values || student || {};
    const body = `
      <form id="modal-student-form" novalidate>
        ${modalError ? renderBanner({ type: 'error', message: modalError }) : ''}
        <div class="form-grid">
          ${renderFormField({ id: 'm-name', name: 'name', label: 'Full Name', value: v.name || '', error: errors.name, required: true, placeholder: 'e.g. Jordan Rivera' })}
          ${renderFormField({ id: 'm-email', name: 'email', label: 'Email Address', type: 'email', value: v.email || '', error: errors.email, required: true, placeholder: 'student@university.edu' })}
          ${renderFormField({
            id: 'm-password',
            name: 'password',
            label: isEdit ? 'Reset Password (Optional)' : 'Account Password',
            type: 'password',
            value: values ? values.password || '' : '',
            error: errors.password,
            required: !isEdit,
            fullWidth: true,
            labelAction: '<button type="button" class="btn btn-ghost btn-sm" style="padding:2px 8px;font-size:0.78rem" data-action="gen-modal-pw">Generate Strong Password</button>',
            hint: isEdit ? 'Leave blank to keep existing password.' : '8+ chars with uppercase, lowercase, and a number.'
          })}
          ${renderFormField({ id: 'm-student_id', name: 'student_id', label: 'Student ID', value: v.student_id || '', error: errors.student_id, placeholder: 'e.g. STU-2026-001' })}
          ${renderFormField({ id: 'm-dob', name: 'date_of_birth', label: 'Date of Birth', type: 'date', value: v.date_of_birth || '', error: errors.date_of_birth })}
          ${renderFormField({ id: 'm-course', name: 'course', label: 'Course / Program', value: v.course || '', error: errors.course, placeholder: 'e.g. Computer Science' })}
          ${renderFormField({ id: 'm-year', name: 'year_of_study', label: 'Year of Study', type: 'select', value: v.year_of_study ? String(v.year_of_study) : '', error: errors.year_of_study, options: yearSelectOptions() })}
          ${renderFormField({ id: 'm-phone', name: 'phone', label: 'Phone Number', type: 'tel', value: v.phone || '', error: errors.phone, placeholder: '+1 (555) 234-5678' })}
          ${renderFormField({ id: 'm-address', name: 'address', label: 'Residential Address', type: 'textarea', rows: 2, value: v.address || '', error: errors.address, fullWidth: true, placeholder: 'Street address, city, postal code' })}
        </div>
      </form>
    `;
    const footer = `
      <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
      <button type="submit" form="modal-student-form" class="btn btn-primary">${isEdit ? 'Save Changes' : 'Create Student'}</button>
    `;
    openModal(isEdit ? `Edit Student: ${student.name}` : 'Add New Student', body, footer, false);
    const form = document.getElementById('modal-student-form');
    form.dataset.studentId = isEdit ? String(student.id) : '';
  }

  function openStudentDetailModal(student) {
    const metrics = computeStudentMetrics(student);
    const body = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:18px;gap:12px;flex-wrap:wrap">
        <div>
          <h3 style="font-size:1.2rem">${esc(student.name)}</h3>
          <div class="meta-line">
            <span>${esc(student.email)}</span>
            <span aria-hidden="true">&middot;</span>
            <span class="font-mono">${metrics.gpa !== null ? `CGPA ${metrics.gpa.toFixed(2)}` : 'No GPA'}</span>
            <span aria-hidden="true">&middot;</span>
            <span>${esc(metrics.standing)}</span>
          </div>
        </div>
        <span class="badge ${student.profile_completed ? 'badge-success' : 'badge-warning'}">${student.profile_completed ? 'Profile Complete' : 'Profile Pending'}</span>
      </div>
      <div class="detail-grid" style="margin-bottom:22px">
        <div class="detail-item"><span class="detail-label">Student ID</span><span class="detail-value font-mono ${!student.student_id ? 'detail-empty' : ''}">${esc(student.student_id || 'Not assigned yet')}</span></div>
        <div class="detail-item"><span class="detail-label">Course</span><span class="detail-value ${!student.course ? 'detail-empty' : ''}">${esc(student.course || 'Not specified')}</span></div>
        <div class="detail-item"><span class="detail-label">Year of Study</span><span class="detail-value tabular-nums ${!student.year_of_study ? 'detail-empty' : ''}">${student.year_of_study ? `Year ${esc(student.year_of_study)}` : 'Not specified'}</span></div>
        <div class="detail-item"><span class="detail-label">Date of Birth</span><span class="detail-value tabular-nums ${!student.date_of_birth ? 'detail-empty' : ''}">${esc(student.date_of_birth || 'Not provided')}</span></div>
        <div class="detail-item"><span class="detail-label">Phone</span><span class="detail-value tabular-nums ${!student.phone ? 'detail-empty' : ''}">${esc(student.phone || 'Not provided')}</span></div>
        <div class="detail-item"><span class="detail-label">Registered On</span><span class="detail-value tabular-nums">${esc(formatDisplayDate(student.created_at))}</span></div>
        <div class="detail-item detail-item-full"><span class="detail-label">Address</span><span class="detail-value ${!student.address ? 'detail-empty' : ''}">${esc(student.address || 'Not provided')}</span></div>
      </div>
      <div style="border-top:1px solid var(--border-color);padding-top:18px">
        <h4 style="font-size:0.95rem;margin-bottom:10px;color:var(--text-secondary)">Digital Campus ID Pass</h4>
        ${renderDigitalIdCard(student)}
      </div>
    `;
    const footer = `
      <button type="button" class="btn btn-secondary" data-action="close-modal">Close</button>
      <button type="button" class="btn btn-primary" data-action="edit-student" data-id="${student.id}">Edit Record</button>
    `;
    openModal('Student Record Details', body, footer, false);
  }

  // ==========================================================================
  // Command Palette (Admin Quick Jump)
  // ==========================================================================

  function getCommandItems(query) {
    const q = (query || '').trim().toLowerCase();
    const actions = [
      { id: 'cmd-dash', type: 'action', title: 'Go to Admin Dashboard', sub: 'Analytics & cohort summary', cmd: 'nav:/admin/dashboard' },
      { id: 'cmd-students', type: 'action', title: 'Go to Student Records', sub: 'Search, filter & bulk edit', cmd: 'nav:/admin/students' },
      { id: 'cmd-add', type: 'action', title: 'Add New Student', sub: 'Open student creation form', cmd: 'add-student' },
      { id: 'cmd-pdf', type: 'action', title: 'Download PDF Report', sub: 'Generate formatted A4 roster PDF', cmd: 'export-pdf' },
      { id: 'cmd-csv', type: 'action', title: 'Export Roster CSV', sub: 'Download spreadsheet-ready CSV', cmd: 'export-csv' },
      { id: 'cmd-theme', type: 'action', title: `Switch to ${state.theme === 'dark' ? 'Light' : 'Dark'} Mode`, sub: 'Toggle appearance theme', cmd: 'toggle-theme' }
    ];

    const students = getStudentsList().map((s) => ({
      id: `stu-${s.id}`,
      type: 'student',
      studentId: s.id,
      title: s.name,
      sub: `${s.student_id || 'Pending ID'} · ${s.course || 'Undeclared'} · ${s.email}`,
      cmd: `view:${s.id}`
    }));

    const all = [...actions, ...students];
    if (!q) return all.slice(0, 10);
    return all.filter((item) => item.title.toLowerCase().includes(q) || item.sub.toLowerCase().includes(q)).slice(0, 12);
  }

  function renderCommandPalette() {
    const root = document.getElementById('modal-root');
    if (!state.cmdOpen) return;
    const items = getCommandItems(state.cmdQuery);
    if (state.cmdActiveIdx >= items.length) state.cmdActiveIdx = 0;

    root.innerHTML = `
      <div class="cmd-backdrop" role="dialog" aria-modal="true" data-action="close-cmd-backdrop">
        <div class="cmd-panel">
          <div class="cmd-input-wrap">
            <span style="color:var(--text-muted)">&#128269;</span>
            <input id="cmd-palette-input" type="text" class="cmd-input" placeholder="Search students by name/ID or type a command..." value="${esc(state.cmdQuery)}" autocomplete="off" />
            <button type="button" class="btn btn-ghost btn-sm" data-action="close-cmd">Esc</button>
          </div>
          <div class="cmd-list" id="cmd-palette-list">
            ${items.length === 0 ? '<div style="padding:24px;text-align:center;color:var(--text-muted);font-size:0.9rem">No matching commands or students.</div>' : items.map((item, idx) => `
              <button type="button" class="cmd-item ${idx === state.cmdActiveIdx ? 'active' : ''}" data-action="run-cmd" data-cmd="${esc(item.cmd)}">
                <span>
                  <div style="font-weight:600">${esc(item.title)}</div>
                  <div class="cmd-item-sub">${esc(item.sub)}</div>
                </span>
                <span class="cmd-item-sub font-mono">${item.type === 'student' ? 'RECORD' : 'ACTION'}</span>
              </button>
            `).join('')}
          </div>
        </div>
      </div>
    `;
    const input = document.getElementById('cmd-palette-input');
    if (input) {
      input.focus();
      input.setSelectionRange(input.value.length, input.value.length);
    }
  }

  function executeCommandPaletteCmd(cmd) {
    state.cmdOpen = false;
    state.cmdQuery = '';
    closeModal();
    if (cmd.startsWith('nav:')) {
      navigate(cmd.slice(4));
    } else if (cmd === 'add-student') {
      openStudentFormModal(null);
    } else if (cmd === 'export-pdf') {
      const admin = getSessionUser();
      if (admin && admin.role === 'admin') {
        const filename = downloadLatestStudentsPdf(admin);
        state.banner = { type: 'success', message: `Downloaded latest student records PDF (${filename}).` };
        render();
      }
    } else if (cmd === 'export-csv') {
      const filename = downloadStudentsCsv(getStudentsList());
      state.banner = { type: 'success', message: `Exported student directory CSV (${filename}).` };
      render();
    } else if (cmd === 'toggle-theme') {
      toggleTheme();
      render();
    } else if (cmd.startsWith('view:')) {
      const sid = Number(cmd.slice(5));
      const student = getStudentsList().find((s) => s.id === sid);
      if (student) openStudentDetailModal(student);
    }
  }

  function openDeleteConfirmModal(student) {
    const body = `<p style="color:var(--text-secondary);font-size:0.95rem">Are you sure you want to permanently delete <strong style="color:var(--text-primary)">${esc(student.name)}</strong> (${esc(student.email)})? This action cannot be undone.</p>`;
    const footer = `
      <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
      <button type="button" class="btn btn-danger" data-action="confirm-delete" data-id="${student.id}">Delete Permanently</button>
    `;
    openModal('Delete Student Record', body, footer, true);
  }

  function openAdminSettingsModal(adminUser, values = null, errors = {}, modalError = '') {
    const v = values || adminUser;
    const body = `
      <form id="modal-admin-settings-form" novalidate>
        ${modalError ? renderBanner({ type: 'error', message: modalError }) : ''}
        <div style="display:flex;flex-direction:column;gap:14px">
          ${renderFormField({ id: 'adm-name', name: 'name', label: 'Admin Full Name', value: v.name || '', error: errors.name, required: true })}
          ${renderFormField({ id: 'adm-email', name: 'email', label: 'Admin Email', type: 'email', value: v.email || '', error: errors.email, required: true })}
          ${renderFormField({ id: 'adm-password', name: 'password', label: 'New Password (Optional)', type: 'password', value: values ? values.password || '' : '', error: errors.password, hint: 'Leave blank to keep current password. Otherwise 8+ chars with uppercase, lowercase, and a number.' })}
        </div>
      </form>
    `;
    const footer = `
      <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
      <button type="submit" form="modal-admin-settings-form" class="btn btn-dark">Update Credentials</button>
    `;
    openModal('Change Admin Credentials', body, footer, true);
  }

  // ==========================================================================
  // Main Render & Route Guarding
  // ==========================================================================

  function render() {
    const appEl = document.getElementById('app');
    const route = getRoute();
    let user = null;
    try {
      user = getSessionUser();
    } catch (err) {
      appEl.innerHTML = `<div class="auth-page"><div class="card auth-card">${renderBanner({ type: 'error', message: err.message })}</div></div>`;
      return;
    }

    if (route === '/' || route === '') {
      appEl.innerHTML = renderLandingView(user);
      return;
    }

    if (route === '/student/register') {
      if (user) return navigate(user.role === 'admin' ? '/admin/dashboard' : '/student/dashboard');
      appEl.innerHTML = renderStudentRegisterView();
      return;
    }

    if (route === '/student/login') {
      if (user) return navigate(user.role === 'admin' ? '/admin/dashboard' : '/student/dashboard');
      appEl.innerHTML = renderStudentLoginView();
      return;
    }

    if (route === '/admin/login') {
      if (user) return navigate(user.role === 'admin' ? '/admin/dashboard' : '/student/dashboard');
      appEl.innerHTML = renderAdminAuthView();
      return;
    }

    if (route === '/student/dashboard') {
      if (!user) return navigate('/student/login');
      if (user.role !== 'student') return navigate('/admin/dashboard');
      appEl.innerHTML = renderStudentDashboardView(user);
      return;
    }

    if (route === '/student/academics') {
      if (!user) return navigate('/student/login');
      if (user.role !== 'student') return navigate('/admin/dashboard');
      appEl.innerHTML = renderStudentAcademicsView(user);
      return;
    }

    if (route === '/student/profile') {
      if (!user) return navigate('/student/login');
      if (user.role !== 'student') return navigate('/admin/dashboard');
      appEl.innerHTML = renderStudentProfileView(user);
      return;
    }

    if (route === '/admin/dashboard') {
      if (!user) return navigate('/admin/login');
      if (user.role !== 'admin') return navigate('/student/dashboard');
      appEl.innerHTML = renderAdminDashboardView(user);
      return;
    }

    if (route === '/admin/students') {
      if (!user) return navigate('/admin/login');
      if (user.role !== 'admin') return navigate('/student/dashboard');
      appEl.innerHTML = renderAdminStudentsView(user);
      return;
    }

    appEl.innerHTML = `
      <div class="auth-page">
        <div class="card auth-card" style="text-align:center">
          <h1 style="font-size:2.4rem;color:var(--brand-primary)">404</h1>
          <h2 style="margin:8px 0">Page Not Found</h2>
          <p style="color:var(--text-secondary);margin-bottom:20px">The requested page does not exist.</p>
          <a href="#/" class="btn btn-primary btn-full">Return to Home Portal</a>
        </div>
      </div>
    `;
  }

  // ==========================================================================
  // Form Submit & Event Delegation
  // ==========================================================================

  function formToObject(form) {
    const obj = {};
    new FormData(form).forEach((val, key) => {
      obj[key] = typeof val === 'string' ? val : '';
    });
    return obj;
  }

  document.addEventListener('submit', async (e) => {
    const form = e.target;
    if (!form || !form.id) return;
    e.preventDefault();
    const values = formToObject(form);

    if (form.id === 'student-register-form') {
      const errors = {};
      const name = cleanText(values.name);
      const email = normalizeEmail(values.email);
      if (!name || name.length < 2 || name.length > 120) errors.name = 'Full name must be 2 to 120 characters.';
      if (!isValidEmail(email)) errors.email = 'Please enter a valid email address.';
      if (!isStrongPassword(values.password)) errors.password = 'Must be 8+ chars with uppercase, lowercase, and a number.';
      if (values.password !== values.confirmPassword) errors.confirmPassword = 'Passwords do not match.';

      const db = readDb();
      if (!errors.email && db.users.some((u) => u.email === email)) {
        errors.email = 'This email address is already registered.';
      }
      if (Object.keys(errors).length) {
        state.banner = { type: 'error', message: 'Please fix the highlighted errors.' };
        document.getElementById('app').innerHTML = renderStudentRegisterView(values, errors);
        return;
      }

      const now = new Date().toISOString();
      const newUser = {
        id: db.nextId++,
        name,
        email,
        password_hash: await hashPassword(values.password),
        role: 'student',
        student_id: null,
        date_of_birth: null,
        phone: null,
        address: null,
        course: null,
        year_of_study: null,
        created_at: now,
        updated_at: now
      };
      db.users.push(newUser);
      writeDb(db);
      setSessionUser(newUser.id);
      navigate('/student/profile', {
        type: 'info',
        message: 'Account created! Please complete and save your student profile details below.'
      });
      return;
    }

    if (form.id === 'student-login-form' || form.id === 'admin-login-form') {
      const expectedRole = form.id === 'admin-login-form' ? 'admin' : 'student';
      const errors = {};
      const email = normalizeEmail(values.email);
      if (!isValidEmail(email)) errors.email = 'Please enter a valid email address.';
      if (!values.password) errors.password = 'Password is required.';
      if (Object.keys(errors).length) {
        state.banner = null;
        document.getElementById('app').innerHTML =
          expectedRole === 'admin'
            ? renderAdminAuthView(values, errors)
            : renderStudentLoginView(values, errors);
        return;
      }
      const db = readDb();
      const match = db.users.find((u) => u.email === email && u.role === expectedRole);
      if (!match || !(await verifyPassword(values.password, match.password_hash))) {
        state.banner = {
          type: 'error',
          message: expectedRole === 'admin' ? 'Invalid administrator credentials.' : 'Invalid email or password.'
        };
        document.getElementById('app').innerHTML =
          expectedRole === 'admin'
            ? renderAdminAuthView(values, {})
            : renderStudentLoginView(values, {});
        return;
      }
      setSessionUser(match.id);
      navigate(expectedRole === 'admin' ? '/admin/dashboard' : '/student/dashboard', null);
      return;
    }

    if (form.id === 'admin-setup-form') {
      const errors = {};
      const name = cleanText(values.name);
      const email = normalizeEmail(values.email);
      if (!name || name.length < 2 || name.length > 120) errors.name = 'Name must be 2 to 120 characters.';
      if (!isValidEmail(email)) errors.email = 'Please enter a valid admin email address.';
      if (!isStrongPassword(values.password)) errors.password = 'Must be 8+ chars with uppercase, lowercase, and a number.';
      if (values.password !== values.confirmPassword) errors.confirmPassword = 'Passwords do not match.';

      const db = readDb();
      if (!errors.email && db.users.some((u) => u.email === email)) {
        errors.email = 'An account with this email already exists.';
      }
      if (Object.keys(errors).length) {
        state.banner = { type: 'error', message: 'Please fix the highlighted errors.' };
        document.getElementById('app').innerHTML = renderAdminAuthView(values, errors);
        return;
      }
      const now = new Date().toISOString();
      const admin = {
        id: db.nextId++,
        name,
        email,
        password_hash: await hashPassword(values.password),
        role: 'admin',
        created_at: now,
        updated_at: now
      };
      db.users.push(admin);
      writeDb(db);
      setSessionUser(admin.id);
      navigate('/admin/dashboard', { type: 'success', message: `Admin account created (${email}).` });
      return;
    }

    if (form.id === 'student-profile-form') {
      const user = getSessionUser();
      if (!user || user.role !== 'student') return navigate('/student/login');
      const errors = {};
      const name = cleanText(values.name);
      if (!name || name.length < 2 || name.length > 120) errors.name = 'Full name must be 2 to 120 characters.';
      const prof = validateProfileFields(values, true);
      Object.assign(errors, prof.errors);

      const db = readDb();
      if (
        prof.cleaned.student_id &&
        db.users.some(
          (u) =>
            u.id !== user.id &&
            u.student_id &&
            u.student_id.toLowerCase() === prof.cleaned.student_id.toLowerCase()
        )
      ) {
        errors.student_id = 'This Student ID is already assigned to another student.';
      }

      if (Object.keys(errors).length) {
        state.banner = { type: 'error', message: 'Please correct the highlighted required fields.' };
        document.getElementById('app').innerHTML = renderStudentProfileView(user, values, errors);
        return;
      }

      const target = db.users.find((u) => u.id === user.id);
      Object.assign(target, { name, ...prof.cleaned, updated_at: new Date().toISOString() });
      writeDb(db);
      state.banner = { type: 'success', message: 'Your student profile has been saved successfully.' };
      render();
      return;
    }

    if (form.id === 'modal-student-form') {
      const editId = form.dataset.studentId ? Number(form.dataset.studentId) : null;
      const isEdit = Boolean(editId);
      const errors = {};
      const name = cleanText(values.name);
      const email = normalizeEmail(values.email);
      if (!name || name.length < 2 || name.length > 120) errors.name = 'Full name must be 2 to 120 characters.';
      if (!isValidEmail(email)) errors.email = 'Please enter a valid email address.';
      if (!isEdit && !values.password) errors.password = 'Initial password is required.';
      else if (values.password && !isStrongPassword(values.password)) {
        errors.password = 'Must be 8+ chars with uppercase, lowercase, and a number.';
      }
      const prof = validateProfileFields(values, false);
      Object.assign(errors, prof.errors);

      const db = readDb();
      if (!errors.email && db.users.some((u) => u.email === email && u.id !== editId)) {
        errors.email = 'This email address is already registered.';
      }
      if (
        !errors.student_id &&
        prof.cleaned.student_id &&
        db.users.some(
          (u) =>
            u.id !== editId &&
            u.student_id &&
            u.student_id.toLowerCase() === prof.cleaned.student_id.toLowerCase()
        )
      ) {
        errors.student_id = 'This Student ID is already in use.';
      }

      if (Object.keys(errors).length) {
        const currentObj = isEdit ? db.users.find((u) => u.id === editId) : null;
        openStudentFormModal(currentObj, values, errors, 'Please fix the highlighted validation errors.');
        return;
      }

      const now = new Date().toISOString();
      if (isEdit) {
        const target = db.users.find((u) => u.id === editId && u.role === 'student');
        if (target) {
          Object.assign(target, { name, email, ...prof.cleaned, updated_at: now });
          if (values.password) target.password_hash = await hashPassword(values.password);
        }
        state.banner = { type: 'success', message: `Updated record for ${name}.` };
      } else {
        db.users.push({
          id: db.nextId++,
          name,
          email,
          password_hash: await hashPassword(values.password),
          role: 'student',
          ...prof.cleaned,
          enrollments: [],
          created_at: now,
          updated_at: now
        });
        syncStudentToApi('POST', { name, email, ...prof.cleaned });
        state.banner = { type: 'success', message: `Added student record for ${name}.` };
      }
      writeDb(db);
      closeModal();
      render();
      return;
    }

    if (form.id === 'student-course-form') {
      const user = getSessionUser();
      if (!user || user.role !== 'student') return navigate('/student/login');
      const code = cleanText(values.code).toUpperCase();
      const title = cleanText(values.title);
      const credits = Number(values.credits);
      const attendance = Number(values.attendance);
      const grade = values.grade;

      if (!code || code.length < 2 || code.length > 16 || !title || title.length < 2) {
        state.banner = { type: 'error', message: 'Enter a valid course code (e.g. CS-340) and course title.' };
        render();
        return;
      }
      if (!Number.isInteger(credits) || credits < 1 || credits > 6) {
        state.banner = { type: 'error', message: 'Credits must be a whole number between 1 and 6.' };
        render();
        return;
      }
      if (Number.isNaN(attendance) || attendance < 0 || attendance > 100) {
        state.banner = { type: 'error', message: 'Attendance percentage must be between 0 and 100.' };
        render();
        return;
      }
      if (GRADE_POINTS[grade] === undefined) {
        state.banner = { type: 'error', message: 'Select a valid letter grade.' };
        render();
        return;
      }

      const db = readDb();
      const target = db.users.find((u) => u.id === user.id);
      if (target) {
        if (!Array.isArray(target.enrollments)) target.enrollments = [];
        target.enrollments.push({
          id: `c_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
          code,
          title,
          credits,
          grade,
          attendance: Math.round(attendance)
        });
        target.updated_at = new Date().toISOString();
        writeDb(db);
      }
      state.banner = { type: 'success', message: `Added ${code}: ${title} to your transcript.` };
      render();
      return;
    }

    if (form.id === 'modal-admin-settings-form') {
      const admin = getSessionUser();
      if (!admin || admin.role !== 'admin') return;
      const errors = {};
      const name = cleanText(values.name);
      const email = normalizeEmail(values.email);
      if (!name || name.length < 2 || name.length > 120) errors.name = 'Name must be 2 to 120 characters.';
      if (!isValidEmail(email)) errors.email = 'Please enter a valid email address.';
      if (values.password && !isStrongPassword(values.password)) {
        errors.password = 'Must be 8+ chars with uppercase, lowercase, and a number.';
      }
      const db = readDb();
      if (!errors.email && db.users.some((u) => u.email === email && u.id !== admin.id)) {
        errors.email = 'Another account already uses this email.';
      }
      if (Object.keys(errors).length) {
        openAdminSettingsModal(admin, values, errors, 'Please correct the highlighted fields.');
        return;
      }
      const target = db.users.find((u) => u.id === admin.id && u.role === 'admin');
      if (target) {
        target.name = name;
        target.email = email;
        target.updated_at = new Date().toISOString();
        if (values.password) target.password_hash = await hashPassword(values.password);
        writeDb(db);
      }
      closeModal();
      state.banner = { type: 'success', message: `Admin credentials updated (${email}).` };
      render();
    }
  });

  document.addEventListener('click', async (e) => {
    const target = e.target.closest('[data-action]');
    if (!target) return;
    const action = target.dataset.action;

    if (action === 'dismiss-banner') {
      state.banner = null;
      render();
    } else if (action === 'toggle-theme') {
      toggleTheme();
      render();
    } else if (action === 'seed-sample-cohort') {
      const added = await seedSampleCohort();
      state.banner = {
        type: 'success',
        message: added > 0
          ? `Loaded ${added} sample students with course grades & digital IDs.`
          : 'Sample cohort students are already loaded.'
      };
      render();
    } else if (action === 'demo-student-login') {
      await seedSampleCohort();
      const db = readDb();
      const sampleUser = db.users.find((u) => u.role === 'student');
      if (sampleUser) {
        setSessionUser(sampleUser.id);
        navigate('/student/dashboard', {
          type: 'info',
          message: `Signed in to sample student portal (${sampleUser.name}). Explore your Digital ID Pass and Academics & GPA Planner!`
        });
      }
    } else if (action === 'toggle-pw') {
      const input = document.getElementById(target.dataset.target);
      if (input) {
        const show = input.type === 'password';
        input.type = show ? 'text' : 'password';
        target.textContent = show ? 'Hide' : 'Show';
      }
    } else if (action === 'logout') {
      setSessionUser(null);
      const route = getRoute();
      navigate(route.startsWith('/admin') ? '/admin/login' : '/student/login', null);
    } else if (action === 'toggle-student-menu') {
      state.mobileMenuOpen = !state.mobileMenuOpen;
      render();
    } else if (action === 'toggle-admin-sidebar') {
      state.adminSidebarOpen = !state.adminSidebarOpen;
      render();
    } else if (action === 'close-admin-sidebar') {
      state.adminSidebarOpen = false;
      render();
    } else if (action === 'close-modal') {
      closeModal();
    } else if (action === 'backdrop-close' && e.target === target) {
      closeModal();
    } else if (action === 'open-add-student') {
      openStudentFormModal(null);
    } else if (action === 'gen-modal-pw') {
      const pwInput = document.getElementById('m-password');
      if (pwInput) {
        pwInput.value = generateStrongPassword(12);
        pwInput.type = 'text';
      }
    } else if (action === 'view-student' || action === 'edit-student' || action === 'delete-student') {
      const id = Number(target.dataset.id);
      const student = getStudentsList().find((s) => s.id === id);
      if (!student) return;
      if (action === 'view-student') openStudentDetailModal(student);
      else if (action === 'edit-student') {
        closeModal();
        openStudentFormModal(student);
      } else openDeleteConfirmModal(student);
    } else if (action === 'download-id-card') {
      const id = Number(target.dataset.id);
      const db = readDb();
      const raw = db.users.find((u) => u.id === id);
      if (raw) downloadIdCardPng(sanitizeUserOutput(raw));
    } else if (action === 'remove-course') {
      const user = getSessionUser();
      const cid = target.dataset.courseId;
      if (!user || !cid) return;
      const db = readDb();
      const stu = db.users.find((u) => u.id === user.id);
      if (stu && Array.isArray(stu.enrollments)) {
        stu.enrollments = stu.enrollments.filter((c) => c.id !== cid);
        stu.updated_at = new Date().toISOString();
        writeDb(db);
        state.banner = { type: 'info', message: 'Course removed from transcript.' };
        render();
      }
    } else if (action === 'confirm-delete') {
      const id = Number(target.dataset.id);
      const db = readDb();
      const deleted = db.users.find((u) => u.id === id && u.role === 'student');
      db.users = db.users.filter((u) => !(u.id === id && u.role === 'student'));
      state.selectedIds.delete(id);
      writeDb(db);
      closeModal();
      state.banner = { type: 'success', message: deleted ? `Deleted record for ${deleted.name}.` : 'Record deleted.' };
      render();
    } else if (action === 'toggle-select-student') {
      const id = Number(target.dataset.id);
      if (target.checked) state.selectedIds.add(id);
      else state.selectedIds.delete(id);
      const region = document.getElementById('students-table-region');
      if (region) region.innerHTML = renderStudentsDirectoryContent();
    } else if (action === 'toggle-select-all') {
      const { list } = getFilteredStudents();
      const startIdx = (state.page - 1) * state.limit;
      const paged = list.slice(startIdx, startIdx + state.limit);
      paged.forEach((s) => {
        if (target.checked) state.selectedIds.add(s.id);
        else state.selectedIds.delete(s.id);
      });
      const region = document.getElementById('students-table-region');
      if (region) region.innerHTML = renderStudentsDirectoryContent();
    } else if (action === 'clear-selection') {
      state.selectedIds.clear();
      const region = document.getElementById('students-table-region');
      if (region) region.innerHTML = renderStudentsDirectoryContent();
    } else if (action === 'bulk-export-csv') {
      const selected = getStudentsList().filter((s) => state.selectedIds.has(s.id));
      if (selected.length > 0) {
        const filename = downloadStudentsCsv(selected);
        state.banner = { type: 'success', message: `Exported ${selected.length} selected students to ${filename}.` };
        render();
      }
    } else if (action === 'bulk-delete') {
      const count = state.selectedIds.size;
      if (count === 0) return;
      const db = readDb();
      db.users = db.users.filter((u) => !(u.role === 'student' && state.selectedIds.has(u.id)));
      state.selectedIds.clear();
      writeDb(db);
      state.banner = { type: 'success', message: `Deleted ${count} selected student record${count === 1 ? '' : 's'}.` };
      render();
    } else if (action === 'open-admin-settings') {
      const admin = getSessionUser();
      if (admin && admin.role === 'admin') openAdminSettingsModal(admin);
    } else if (action === 'export-pdf') {
      const admin = getSessionUser();
      if (!admin || admin.role !== 'admin') return;
      const filename = downloadLatestStudentsPdf(admin);
      state.banner = { type: 'success', message: `Downloaded latest student records PDF (${filename}).` };
      render();
    } else if (action === 'export-csv') {
      const filename = downloadStudentsCsv(getStudentsList());
      state.banner = { type: 'success', message: `Exported student directory CSV (${filename}).` };
      render();
    } else if (action === 'open-cmd-palette') {
      state.cmdOpen = true;
      state.cmdQuery = '';
      state.cmdActiveIdx = 0;
      renderCommandPalette();
    } else if (action === 'close-cmd') {
      state.cmdOpen = false;
      closeModal();
    } else if (action === 'close-cmd-backdrop' && e.target === target) {
      state.cmdOpen = false;
      closeModal();
    } else if (action === 'run-cmd') {
      executeCommandPaletteCmd(target.dataset.cmd || '');
    } else if (action === 'clear-search') {
      state.search = '';
      state.page = 1;
      render();
    } else if (action === 'reset-filters') {
      state.search = '';
      state.courseFilter = '';
      state.yearFilter = '';
      state.statusFilter = '';
      state.sortBy = 'created_at_desc';
      state.page = 1;
      render();
    } else if (action === 'page-to') {
      const p = Number(target.dataset.page);
      if (p >= 1) {
        state.page = p;
        const region = document.getElementById('students-table-region');
        if (region) region.innerHTML = renderStudentsDirectoryContent();
      }
    }
  });

  document.addEventListener('input', (e) => {
    const id = e.target && e.target.id;
    if (!id) return;
    if (id === 'student-search-input') {
      state.search = e.target.value;
      state.page = 1;
      clearTimeout(state.searchDebounceTimer);
      state.searchDebounceTimer = setTimeout(() => {
        const region = document.getElementById('students-table-region');
        if (region) region.innerHTML = renderStudentsDirectoryContent();
      }, 150);
    } else if (id === 'cmd-palette-input') {
      state.cmdQuery = e.target.value;
      state.cmdActiveIdx = 0;
      renderCommandPalette();
    } else if (id === 'sim-credits-range' || id === 'sim-gpa-range') {
      if (id === 'sim-credits-range') state.simCredits = Number(e.target.value);
      if (id === 'sim-gpa-range') state.simGpa = Number(e.target.value);
      const user = getSessionUser();
      if (user) {
        const metrics = computeStudentMetrics(user);
        const currentPoints = (metrics.gpa || 0) * metrics.totalCredits;
        const projectedGpa =
          metrics.totalCredits + state.simCredits > 0
            ? (currentPoints + state.simGpa * state.simCredits) / (metrics.totalCredits + state.simCredits)
            : state.simGpa;
        const cl = document.getElementById('sim-credits-label');
        const gl = document.getElementById('sim-gpa-label');
        const pg = document.getElementById('sim-projected-gpa');
        const pd = document.getElementById('sim-projected-delta');
        if (cl) cl.textContent = String(state.simCredits);
        if (gl) gl.textContent = state.simGpa.toFixed(2);
        if (pg) pg.textContent = projectedGpa.toFixed(2);
        if (pd) {
          pd.textContent = metrics.gpa !== null
            ? `${projectedGpa >= metrics.gpa ? '+' : ''}${(projectedGpa - metrics.gpa).toFixed(2)} change`
            : 'Target baseline';
        }
      }
    }
  });

  document.addEventListener('change', (e) => {
    const target = e.target;
    if (!target) return;
    if (target.dataset && target.dataset.action === 'change-course-grade') {
      const user = getSessionUser();
      const cid = target.dataset.courseId;
      if (user && cid && GRADE_POINTS[target.value] !== undefined) {
        const db = readDb();
        const stu = db.users.find((u) => u.id === user.id);
        const course = stu && Array.isArray(stu.enrollments) ? stu.enrollments.find((c) => c.id === cid) : null;
        if (course) {
          course.grade = target.value;
          stu.updated_at = new Date().toISOString();
          writeDb(db);
          render();
        }
      }
      return;
    }
    const id = target.id;
    if (!id) return;
    if (id === 'filter-course') {
      state.courseFilter = target.value;
      state.page = 1;
    } else if (id === 'filter-year') {
      state.yearFilter = target.value;
      state.page = 1;
    } else if (id === 'filter-status') {
      state.statusFilter = target.value;
      state.page = 1;
    } else if (id === 'sort-students') {
      state.sortBy = target.value;
      state.page = 1;
    } else if (id === 'rows-per-page') {
      state.limit = Number(target.value) || 10;
      state.page = 1;
    } else {
      return;
    }
    const region = document.getElementById('students-table-region');
    if (region) region.innerHTML = renderStudentsDirectoryContent();
  });

  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      const user = getSessionUser();
      if (user && user.role === 'admin') {
        e.preventDefault();
        state.cmdOpen = !state.cmdOpen;
        state.cmdQuery = '';
        state.cmdActiveIdx = 0;
        if (state.cmdOpen) renderCommandPalette();
        else closeModal();
      }
      return;
    }

    if (state.cmdOpen) {
      const items = getCommandItems(state.cmdQuery);
      if (e.key === 'Escape') {
        state.cmdOpen = false;
        closeModal();
      } else if (e.key === 'ArrowDown' && items.length > 0) {
        e.preventDefault();
        state.cmdActiveIdx = (state.cmdActiveIdx + 1) % items.length;
        renderCommandPalette();
      } else if (e.key === 'ArrowUp' && items.length > 0) {
        e.preventDefault();
        state.cmdActiveIdx = (state.cmdActiveIdx - 1 + items.length) % items.length;
        renderCommandPalette();
      } else if (e.key === 'Enter' && items[state.cmdActiveIdx]) {
        e.preventDefault();
        executeCommandPaletteCmd(items[state.cmdActiveIdx].cmd);
      }
      return;
    }

    if (e.key === 'Escape') closeModal();
  });

  initTheme();
  window.addEventListener('hashchange', render);
  window.addEventListener('DOMContentLoaded', render);
})();
