import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cors from 'cors';
import express from 'express';
import mysql from 'mysql2/promise';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const DB_NAME = process.env.DB_NAME || 'student_management';

function getDbConfig(includeDatabase = true) {
  const config = {
    host: process.env.DB_HOST || '127.0.0.1',
    port: Number(process.env.DB_PORT) || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD ?? '',
    waitForConnections: true,
    connectionLimit: Number(process.env.DB_CONNECTION_LIMIT) || 10,
    queueLimit: 0,
    connectTimeout: 2000,
    dateStrings: ['DATE'],
    multipleStatements: false,
  };
  if (includeDatabase) {
    config.database = DB_NAME;
  }
  return config;
}

let pool = null;
let usingMockDb = false;
let mockNextId = 1;
const mockStudents = [];

/* -------------------------------------------------------------------------- */
/* Database Initialization & Connectivity                                     */
/* -------------------------------------------------------------------------- */

const SEED_STUDENTS = [
  ['Aarav Patel', 'STU-2026-001', 'aarav.patel@campus.edu', '+1 (555) 234-8910', 'Computer Science', '2004-05-14'],
  ['Maya Lin', 'STU-2026-002', 'maya.lin@campus.edu', '+1 (555) 391-4420', 'Data Science & AI', '2003-11-22'],
  ['Liam O’Connor', 'STU-2026-003', 'liam.oconnor@campus.edu', '+1 (555) 608-1174', 'Business Administration', '2005-02-08'],
  ['Sofia Rodriguez', 'STU-2026-004', 'sofia.rodriguez@campus.edu', '+1 (555) 742-9053', 'Graphic Design', '2004-08-30'],
];

function initMockDatabase() {
  usingMockDb = true;
  if (mockStudents.length === 0) {
    const now = new Date().toISOString();
    for (const [fullName, studentId, email, phone, course, dob] of SEED_STUDENTS) {
      mockStudents.push({
        id: mockNextId++,
        fullName,
        studentId,
        email,
        phone,
        course,
        dob,
        createdAt: now,
        updatedAt: now,
      });
    }
  }
}

async function ensureDatabaseSchema() {
  if (!/^[A-Za-z0-9_]+$/.test(DB_NAME)) {
    throw new Error(`Unsafe database identifier: ${DB_NAME}`);
  }

  let connection;
  try {
    connection = await mysql.createConnection(getDbConfig(false));
    await connection.query(
      `CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\`
       CHARACTER SET utf8mb4
       COLLATE utf8mb4_unicode_ci`
    );
    await connection.query(`USE \`${DB_NAME}\``);
    await connection.query(`
      CREATE TABLE IF NOT EXISTS \`students\` (
        \`id\` INT UNSIGNED NOT NULL AUTO_INCREMENT,
        \`full_name\` VARCHAR(80) NOT NULL,
        \`student_id\` VARCHAR(20) NOT NULL,
        \`email\` VARCHAR(255) NOT NULL,
        \`phone\` VARCHAR(30) NOT NULL,
        \`course\` VARCHAR(100) NOT NULL,
        \`dob\` DATE NOT NULL,
        \`created_at\` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        \`updated_at\` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        PRIMARY KEY (\`id\`),
        UNIQUE KEY \`uq_students_student_id\` (\`student_id\`),
        UNIQUE KEY \`uq_students_email\` (\`email\`),
        KEY \`idx_students_full_name\` (\`full_name\`),
        KEY \`idx_students_course\` (\`course\`)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `);

    const [[{ count }]] = await connection.query('SELECT COUNT(*) AS count FROM `students`');
    if (count === 0) {
      await connection.query(
        'INSERT INTO `students` (`full_name`, `student_id`, `email`, `phone`, `course`, `dob`) VALUES ?',
        [SEED_STUDENTS]
      );
    }
    pool = mysql.createPool(getDbConfig(true));
    usingMockDb = false;
  } catch (err) {
    console.warn(`[AI Studio] MySQL not connected (${err.message}) — using in-memory mock database`);
    initMockDatabase();
  } finally {
    if (connection) {
      await connection.end().catch(() => {});
    }
  }
}

async function testConnection() {
  if (usingMockDb || !pool) {
    return {
      connected: 1,
      databaseName: DB_NAME,
      mysqlVersion: 'in-memory-mock',
    };
  }
  const [rows] = await pool.query(
    'SELECT 1 AS connected, DATABASE() AS databaseName, VERSION() AS mysqlVersion'
  );
  return rows[0];
}

/* -------------------------------------------------------------------------- */
/* Validation & Error Helpers                                                 */
/* -------------------------------------------------------------------------- */

class ApiError extends Error {
  constructor(statusCode, message, errors = null) {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.errors = errors;
  }
}

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const PHONE_REGEX = /^\+?[\d\s\-()]{7,18}$/;
const STUDENT_ID_REGEX = /^[A-Za-z0-9_-]{3,20}$/;
const ISO_DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;

const FIELD_DEFINITIONS = [
  { key: 'fullName', column: 'full_name', aliases: ['fullName', 'full_name'], emptyMsg: 'Full name is required.' },
  { key: 'studentId', column: 'student_id', aliases: ['studentId', 'student_id'], emptyMsg: 'Student ID is required.' },
  { key: 'email', column: 'email', aliases: ['email'], emptyMsg: 'Email address is required.' },
  { key: 'phone', column: 'phone', aliases: ['phone'], emptyMsg: 'Phone number is required.' },
  { key: 'course', column: 'course', aliases: ['course'], emptyMsg: 'Course is required.' },
  { key: 'dob', column: 'dob', aliases: ['dob', 'dateOfBirth', 'date_of_birth'], emptyMsg: 'Date of birth is required.' },
];

function isValidCalendarDate(isoDate) {
  if (!ISO_DATE_REGEX.test(isoDate)) return false;
  const [year, month, day] = isoDate.split('-').map(Number);
  const parsed = new Date(Date.UTC(year, month - 1, day));
  return (
    parsed.getUTCFullYear() === year &&
    parsed.getUTCMonth() === month - 1 &&
    parsed.getUTCDate() === day
  );
}

function validateSingleField(field, rawValue) {
  const value = rawValue === undefined || rawValue === null ? '' : String(rawValue).trim();
  if (!value) return field.emptyMsg;

  switch (field.key) {
    case 'fullName':
      if (value.length < 2) return 'Full name must be at least 2 characters.';
      if (value.length > 80) return 'Full name must be 80 characters or fewer.';
      return '';
    case 'studentId':
      return STUDENT_ID_REGEX.test(value)
        ? ''
        : 'Student ID must be 3-20 letters, numbers, hyphens, or underscores.';
    case 'email':
      return value.length <= 255 && EMAIL_REGEX.test(value)
        ? ''
        : 'Enter a valid email address (e.g. name@university.edu).';
    case 'phone': {
      const digitsOnly = value.replace(/\D/g, '');
      return PHONE_REGEX.test(value) && digitsOnly.length >= 7 && digitsOnly.length <= 15
        ? ''
        : 'Enter a valid phone number (7-15 digits).';
    }
    case 'course':
      if (value.length < 2) return 'Course name must be at least 2 characters.';
      if (value.length > 100) return 'Course name must be 100 characters or fewer.';
      return '';
    case 'dob': {
      if (!isValidCalendarDate(value)) return 'Date of birth must be a valid YYYY-MM-DD date.';
      if (value < '1900-01-01') return 'Enter a date of birth on or after 1900-01-01.';
      if (value > new Date().toISOString().split('T')[0]) return 'Date of birth cannot be in the future.';
      return '';
    }
    default:
      return '';
  }
}

function validateStudentPayload(body, { partial = false } = {}) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { errors: { body: 'Request body must be a JSON object.' }, data: {} };
  }

  const errors = {};
  const data = {};

  for (const field of FIELD_DEFINITIONS) {
    const matchedAlias = field.aliases.find((alias) =>
      Object.prototype.hasOwnProperty.call(body, alias)
    );
    if (partial && !matchedAlias) continue;

    const rawValue = matchedAlias ? body[matchedAlias] : undefined;
    const error = validateSingleField(field, rawValue);
    if (error) {
      errors[field.key] = error;
    } else {
      data[field.key] = String(rawValue).trim();
    }
  }

  if (partial && Object.keys(data).length === 0 && Object.keys(errors).length === 0) {
    errors.body = 'Provide at least one student field to update.';
  }

  return { errors, data };
}

function parseValidId(rawId) {
  const str = String(rawId ?? '').trim();
  if (!/^\d+$/.test(str)) {
    throw new ApiError(400, 'Student record id must be a positive integer.');
  }
  const id = Number(str);
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new ApiError(400, 'Student record id must be a positive integer.');
  }
  return id;
}

/* -------------------------------------------------------------------------- */
/* Student Queries & Handlers                                                 */
/* -------------------------------------------------------------------------- */

const STUDENT_COLUMNS = `
  id,
  full_name AS fullName,
  student_id AS studentId,
  email,
  phone,
  course,
  dob,
  created_at AS createdAt,
  updated_at AS updatedAt
`;

async function findStudentById(id) {
  if (usingMockDb || !pool) {
    return mockStudents.find((s) => s.id === id) || null;
  }
  const [rows] = await pool.query(`SELECT ${STUDENT_COLUMNS} FROM students WHERE id = ?`, [id]);
  return rows[0] || null;
}

function mapDuplicateEntryError(err, payload) {
  const msg = String(err?.sqlMessage || '');
  if (msg.includes('uq_students_student_id') || msg.includes('student_id')) {
    const label = payload.studentId ? `"${payload.studentId}" ` : '';
    return new ApiError(409, `Student ID ${label}is already registered.`, {
      studentId: `Student ID ${label}is already registered.`,
    });
  }
  if (msg.includes('uq_students_email') || msg.includes('email')) {
    const label = payload.email ? `"${payload.email}" ` : '';
    return new ApiError(409, `Email ${label}is already registered.`, {
      email: `Email ${label}is already registered.`,
    });
  }
  return new ApiError(409, 'A student with these unique details already exists.');
}

async function listStudents(req, res) {
  const search = String(req.query.search ?? req.query.q ?? '').trim();
  const course = String(req.query.course ?? '').trim();

  if (usingMockDb || !pool) {
    const q = search.toLowerCase();
    const rows = mockStudents
      .filter((s) => {
        if (q) {
          const hit =
            s.fullName.toLowerCase().includes(q) ||
            s.studentId.toLowerCase().includes(q) ||
            s.email.toLowerCase().includes(q) ||
            s.course.toLowerCase().includes(q);
          if (!hit) return false;
        }
        if (course && s.course !== course) return false;
        return true;
      })
      .sort((a, b) => a.id - b.id);
    res.status(200).json({ success: true, count: rows.length, data: rows });
    return;
  }

  const conditions = [];
  const params = [];

  if (search) {
    const pattern = `%${search.replace(/[|%_]/g, '|$&')}%`;
    conditions.push(
      "(full_name LIKE ? ESCAPE '|' OR student_id LIKE ? ESCAPE '|' OR email LIKE ? ESCAPE '|' OR course LIKE ? ESCAPE '|')"
    );
    params.push(pattern, pattern, pattern, pattern);
  }
  if (course) {
    conditions.push('course = ?');
    params.push(course);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const [rows] = await pool.query(
    `SELECT ${STUDENT_COLUMNS} FROM students ${whereClause} ORDER BY id ASC`,
    params
  );

  res.status(200).json({ success: true, count: rows.length, data: rows });
}

async function getStudentById(req, res) {
  const id = parseValidId(req.params.id);
  const student = await findStudentById(id);
  if (!student) {
    throw new ApiError(404, `Student with id ${id} was not found.`);
  }
  res.status(200).json({ success: true, data: student });
}

async function registerStudent(req, res) {
  const { errors, data } = validateStudentPayload(req.body, { partial: false });
  if (Object.keys(errors).length > 0) {
    throw new ApiError(400, 'Validation failed. Please check the submitted fields.', errors);
  }

  if (usingMockDb || !pool) {
    if (mockStudents.some((s) => s.studentId.toLowerCase() === data.studentId.toLowerCase())) {
      throw new ApiError(409, `Student ID "${data.studentId}" is already registered.`, {
        studentId: `Student ID "${data.studentId}" is already registered.`,
      });
    }
    if (mockStudents.some((s) => s.email.toLowerCase() === data.email.toLowerCase())) {
      throw new ApiError(409, `Email "${data.email}" is already registered.`, {
        email: `Email "${data.email}" is already registered.`,
      });
    }
    const now = new Date().toISOString();
    const created = {
      id: mockNextId++,
      fullName: data.fullName,
      studentId: data.studentId,
      email: data.email,
      phone: data.phone,
      course: data.course,
      dob: data.dob,
      createdAt: now,
      updatedAt: now,
    };
    mockStudents.push(created);
    res.status(201).location(`/api/students/${created.id}`).json({
      success: true,
      message: 'Student registered successfully.',
      data: created,
    });
    return;
  }

  try {
    const [result] = await pool.query(
      'INSERT INTO students (full_name, student_id, email, phone, course, dob) VALUES (?, ?, ?, ?, ?, ?)',
      [data.fullName, data.studentId, data.email, data.phone, data.course, data.dob]
    );
    const created = await findStudentById(result.insertId);
    res.status(201).location(`/api/students/${result.insertId}`).json({
      success: true,
      message: 'Student registered successfully.',
      data: created,
    });
  } catch (err) {
    if (err?.code === 'ER_DUP_ENTRY') {
      throw mapDuplicateEntryError(err, data);
    }
    throw err;
  }
}

async function updateStudent(req, res, { partial }) {
  const id = parseValidId(req.params.id);
  const existing = await findStudentById(id);
  if (!existing) {
    throw new ApiError(404, `Student with id ${id} was not found.`);
  }

  const { errors, data } = validateStudentPayload(req.body, { partial });
  if (Object.keys(errors).length > 0) {
    throw new ApiError(400, 'Validation failed. Please check the submitted fields.', errors);
  }

  if (usingMockDb || !pool) {
    if (
      data.studentId &&
      mockStudents.some((s) => s.id !== id && s.studentId.toLowerCase() === data.studentId.toLowerCase())
    ) {
      throw new ApiError(409, `Student ID "${data.studentId}" is already registered.`, {
        studentId: `Student ID "${data.studentId}" is already registered.`,
      });
    }
    if (
      data.email &&
      mockStudents.some((s) => s.id !== id && s.email.toLowerCase() === data.email.toLowerCase())
    ) {
      throw new ApiError(409, `Email "${data.email}" is already registered.`, {
        email: `Email "${data.email}" is already registered.`,
      });
    }
    Object.assign(existing, data, { updatedAt: new Date().toISOString() });
    res.status(200).json({
      success: true,
      message: 'Student updated successfully.',
      data: existing,
    });
    return;
  }

  const columnMap = new Map(FIELD_DEFINITIONS.map((f) => [f.key, f.column]));
  const assignments = [];
  const params = [];
  for (const [key, value] of Object.entries(data)) {
    const column = columnMap.get(key);
    if (column) {
      assignments.push(`${column} = ?`);
      params.push(value);
    }
  }
  params.push(id);

  try {
    await pool.query(`UPDATE students SET ${assignments.join(', ')} WHERE id = ?`, params);
    const updated = await findStudentById(id);
    res.status(200).json({
      success: true,
      message: 'Student updated successfully.',
      data: updated,
    });
  } catch (err) {
    if (err?.code === 'ER_DUP_ENTRY') {
      throw mapDuplicateEntryError(err, data);
    }
    throw err;
  }
}

async function deleteStudent(req, res) {
  const id = parseValidId(req.params.id);
  const existing = await findStudentById(id);
  if (!existing) {
    throw new ApiError(404, `Student with id ${id} was not found.`);
  }
  if (usingMockDb || !pool) {
    const idx = mockStudents.findIndex((s) => s.id === id);
    if (idx !== -1) mockStudents.splice(idx, 1);
    res.status(200).json({
      success: true,
      message: 'Student deleted successfully.',
      data: existing,
    });
    return;
  }
  await pool.query('DELETE FROM students WHERE id = ?', [id]);
  res.status(200).json({
    success: true,
    message: 'Student deleted successfully.',
    data: existing,
  });
}

/* -------------------------------------------------------------------------- */
/* Express App & Startup                                                      */
/* -------------------------------------------------------------------------- */

function createApp() {
  const app = express();
  app.use(cors());
  app.use(express.json({ limit: '100kb' }));

  app.get('/api/health', async (_req, res) => {
    try {
      const dbStatus = await testConnection();
      res.status(200).json({
        success: true,
        status: 'ok',
        database: usingMockDb ? 'mocked' : 'connected',
        databaseName: dbStatus.databaseName,
        mysqlVersion: dbStatus.mysqlVersion,
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      res.status(503).json({
        success: false,
        status: 'error',
        database: 'disconnected',
        message: err.message,
        timestamp: new Date().toISOString(),
      });
    }
  });

  app.get('/api/students', listStudents);
  app.get('/api/students/:id', getStudentById);
  app.post('/api/students', registerStudent);
  app.put('/api/students/:id', (req, res) => updateStudent(req, res, { partial: false }));
  app.patch('/api/students/:id', (req, res) => updateStudent(req, res, { partial: true }));
  app.delete('/api/students/:id', deleteStudent);

  app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
  app.get('/index.html', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
  app.get('/style.css', (_req, res) => res.sendFile(path.join(__dirname, 'style.css')));
  app.get('/app.js', (_req, res) => res.sendFile(path.join(__dirname, 'app.js')));

  app.use((req, res) => {
    res.status(404).json({
      success: false,
      message: `Route ${req.method} ${req.originalUrl} not found.`,
    });
  });

  app.use((err, _req, res, _next) => {
    if (err instanceof ApiError) {
      const body = { success: false, message: err.message };
      if (err.errors) body.errors = err.errors;
      return res.status(err.statusCode).json(body);
    }
    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({ success: false, message: 'Invalid JSON payload in request body.' });
    }
    if (['ECONNREFUSED', 'PROTOCOL_CONNECTION_LOST', 'ETIMEDOUT', 'ENOTFOUND'].includes(err?.code)) {
      return res.status(503).json({
        success: false,
        message: 'Database service is unavailable. Please verify MySQL is running.',
      });
    }
    console.error('[API Error]', err);
    return res.status(500).json({ success: false, message: 'An unexpected server error occurred.' });
  });

  return app;
}

async function runCliOrStart() {
  if (process.argv.includes('--check-db')) {
    try {
      await ensureDatabaseSchema();
      const status = await testConnection();
      const totalStudents = usingMockDb
        ? mockStudents.length
        : (await pool.query('SELECT COUNT(*) AS totalStudents FROM students'))[0][0].totalStudents;
      console.log('[DB Check] Connection OK:', { ...status, totalStudents });
    } finally {
      if (pool) await pool.end();
    }
    return;
  }

  await ensureDatabaseSchema();
  const dbStatus = await testConnection();
  if (usingMockDb) {
    console.log(`[DB] Running with in-memory mock database (${mockStudents.length} seeded students)`);
  } else {
    console.log(`[MySQL] Connected to "${dbStatus.databaseName}" (MySQL ${dbStatus.mysqlVersion})`);
  }

  const app = createApp();
  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`[Server] CampusRoster API listening at http://0.0.0.0:${PORT}`);
  });

  const shutdown = (signal) => {
    console.log(`\n[Server] Received ${signal}. Closing connections...`);
    server.close(async () => {
      if (pool) await pool.end();
      process.exit(0);
    });
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

runCliOrStart().catch(async (err) => {
  console.error('[Startup Error]', err.message);
  if (pool) await pool.end().catch(() => {});
  process.exit(1);
});
