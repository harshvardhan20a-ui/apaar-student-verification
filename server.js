require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const db = require('./db');

const MAX_ATTEMPTS = 5;
const LOCK_MINUTES = 15;

const app = express();
app.use(express.json());
app.use(express.static('public')); // your HTML, CSS and JS go here
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true, // expires after 30 minutes of inactivity
  cookie: { httpOnly: true, sameSite: 'strict', maxAge: 30 * 60 * 1000 }
}));

// Allows only logged-in users with one of the given roles
function requireRole(...roles) {
  return (req, res, next) => {
    const user = req.session.user;
    if (!user) return res.status(401).json({ error: 'Please log in' });
    if (user.mustChangePassword) return res.status(403).json({ error: 'Change your password first' });
    if (!roles.includes(user.role)) return res.status(403).json({ error: 'Not allowed' });
    next();
  };
}

app.post('/api/login', async (req, res) => {
  const { loginId, password } = req.body || {};
  if (typeof loginId !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Login ID and password are required' });
  }
  const [rows] = await db.execute(
    'SELECT *, locked_until > NOW() AS is_locked FROM users WHERE login_id = ?',
    [loginId]
  );
  const user = rows[0];
  if (!user) return res.status(401).json({ error: 'Invalid login ID or password' });
  if (user.is_locked) return res.status(423).json({ error: 'Account locked. Try again later' });

  if (!(await bcrypt.compare(password, user.password_hash))) {
    // MySQL applies SET from left to right, so locked_until sees the new count
    await db.execute(
      `UPDATE users SET failed_attempts = failed_attempts + 1,
         locked_until = IF(failed_attempts >= ?, NOW() + INTERVAL ? MINUTE, NULL)
       WHERE user_id = ?`,
      [MAX_ATTEMPTS, LOCK_MINUTES, user.user_id]
    );
    await db.execute(
      'UPDATE users SET failed_attempts = 0 WHERE user_id = ? AND locked_until IS NOT NULL',
      [user.user_id]
    );
    return res.status(401).json({ error: 'Invalid login ID or password' });
  }

  await db.execute(
    'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE user_id = ?',
    [user.user_id]
  );
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Login failed' });
    req.session.user = {
      id: user.user_id,
      role: user.role,
      mustChangePassword: Boolean(user.must_change_password)
    };
    res.json({ role: user.role, mustChangePassword: req.session.user.mustChangePassword });
  });
});

app.post('/api/change-password', async (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: 'Please log in' });
  const { oldPassword, newPassword } = req.body || {};
  if (typeof oldPassword !== 'string' || typeof newPassword !== 'string' ||
      newPassword.length < 8 || newPassword === oldPassword) {
    return res.status(400).json({ error: 'New password needs 8+ characters and must differ from the old one' });
  }
  const id = req.session.user.id;
  const [rows] = await db.execute('SELECT password_hash FROM users WHERE user_id = ?', [id]);
  if (!(await bcrypt.compare(oldPassword, rows[0].password_hash))) {
    return res.status(401).json({ error: 'Old password is wrong' });
  }
  await db.execute(
    'UPDATE users SET password_hash = ?, must_change_password = FALSE WHERE user_id = ?',
    [await bcrypt.hash(newPassword, 12), id]
  );
  req.session.user.mustChangePassword = false;
  res.json({ message: 'Password changed' });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ message: 'Logged out' }));
});

app.get('/api/admin/ping', requireRole('admin'), (req, res) => {
  res.json({ message: 'Hello admin' });
});

app.get('/api/admin/institutes', requireRole('admin'), async (req, res) => {
  const [rows] = await db.execute(
    'SELECT aicte_code, name, state FROM institutes ORDER BY institute_id DESC'
  );
  res.json(rows);
});

// Creates the institute and its login account together
app.post('/api/admin/institutes', requireRole('admin'), async (req, res) => {
  const [code, name, state] = ['aicteCode', 'name', 'state']
    .map((key) => String((req.body || {})[key] || '').trim());
  if (!code || !name || !state || code.length > 20 || name.length > 150 || state.length > 50) {
    return res.status(400).json({ error: 'Fill all fields (AICTE code: up to 20 characters)' });
  }
  const tempPassword = crypto.randomBytes(9).toString('base64url');
  const hash = await bcrypt.hash(tempPassword, 12);
  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();
    const [user] = await conn.execute(
      "INSERT INTO users (login_id, password_hash, role) VALUES (?, ?, 'institute')",
      [code, hash]
    );
    await conn.execute(
      'INSERT INTO institutes (user_id, aicte_code, name, state) VALUES (?, ?, ?, ?)',
      [user.insertId, code, name, state]
    );
    await conn.commit();
    res.status(201).json({ loginId: code, tempPassword });
  } catch (err) {
    await conn.rollback();
    if (err.code !== 'ER_DUP_ENTRY') throw err;
    res.status(409).json({ error: 'That AICTE code or login ID already exists' });
  } finally {
    conn.release();
  }
});

async function instituteId(userId) {
  const [rows] = await db.execute('SELECT institute_id FROM institutes WHERE user_id = ?', [userId]);
  return rows[0].institute_id;
}

// An institute only ever sees its own students
app.get('/api/institute/students', requireRole('institute'), async (req, res) => {
  const [rows] = await db.execute(
    `SELECT apaar_id, enrollment_no, full_name, course, admission_year
     FROM students WHERE institute_id = ? ORDER BY student_id DESC`,
    [await instituteId(req.session.user.id)]
  );
  res.json(rows);
});

app.post('/api/institute/students', requireRole('institute'), async (req, res) => {
  const [apaarId, enrollmentNo, fullName, dob, course, year] =
    ['apaarId', 'enrollmentNo', 'fullName', 'dob', 'course', 'admissionYear']
      .map((key) => String((req.body || {})[key] || '').trim());
  if (!/^\d{12}$/.test(apaarId)) return res.status(400).json({ error: 'APAAR ID must be 12 digits' });
  if (!enrollmentNo || enrollmentNo.length > 30 || !fullName || fullName.length > 100 ||
      !course || course.length > 100 || !/^\d{4}-\d{2}-\d{2}$/.test(dob) ||
      !/^20\d{2}$/.test(year)) {
    return res.status(400).json({ error: 'Check that every field is filled in correctly' });
  }
  const ownId = await instituteId(req.session.user.id);
  const tempPassword = crypto.randomBytes(9).toString('base64url');
  const hash = await bcrypt.hash(tempPassword, 12);
  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();
    const [user] = await conn.execute(
      "INSERT INTO users (login_id, password_hash, role) VALUES (?, ?, 'student')",
      [apaarId, hash]
    );
    await conn.execute(
      `INSERT INTO students (user_id, institute_id, apaar_id, enrollment_no, full_name, dob, course, admission_year)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [user.insertId, ownId, apaarId, enrollmentNo, fullName, dob, course, year]
    );
    await conn.commit();
    res.status(201).json({ loginId: apaarId, tempPassword });
  } catch (err) {
    await conn.rollback();
    if (err.code !== 'ER_DUP_ENTRY') throw err;
    res.status(409).json({ error: 'That APAAR ID or enrolment number already exists' });
  } finally {
    conn.release();
  }
});

async function studentOf(userId) {
  const [rows] = await db.execute(
    `SELECT s.student_id, s.institute_id, s.apaar_id, s.enrollment_no, s.full_name,
            s.course, s.admission_year, i.name AS institute
     FROM students s JOIN institutes i USING (institute_id) WHERE s.user_id = ?`,
    [userId]
  );
  return rows[0];
}

app.get('/api/student/me', requireRole('student'), async (req, res) => {
  const me = await studentOf(req.session.user.id);
  const [requests] = await db.execute(
    `SELECT record_type, details, status, remarks FROM verification_requests
     WHERE student_id = ? ORDER BY request_id DESC`,
    [me.student_id]
  );
  res.json({ me, requests });
});

app.post('/api/student/requests', requireRole('student'), async (req, res) => {
  const type = String((req.body || {}).recordType || '');
  const details = String((req.body || {}).details || '').trim();
  if (!['enrollment', 'marksheet', 'certificate'].includes(type) || !details || details.length > 500) {
    return res.status(400).json({ error: 'Choose a record type and add details (up to 500 characters)' });
  }
  const me = await studentOf(req.session.user.id);
  await db.execute(
    'INSERT INTO verification_requests (student_id, institute_id, record_type, details) VALUES (?, ?, ?, ?)',
    [me.student_id, me.institute_id, type, details]
  );
  res.status(201).json({ message: 'Request sent' });
});

app.get('/api/institute/requests', requireRole('institute'), async (req, res) => {
  const [rows] = await db.execute(
    `SELECT r.request_id, s.full_name, s.apaar_id, r.record_type, r.details, r.status, r.remarks
     FROM verification_requests r JOIN students s USING (student_id)
     WHERE r.institute_id = ? ORDER BY r.request_id DESC`,
    [await instituteId(req.session.user.id)]
  );
  res.json(rows);
});

app.post('/api/institute/requests/:id', requireRole('institute'), async (req, res) => {
  const status = String((req.body || {}).status || '');
  const remarks = String((req.body || {}).remarks || '').trim();
  if (!['approved', 'rejected'].includes(status) || remarks.length > 255) {
    return res.status(400).json({ error: 'Invalid decision or remark too long' });
  }
  // The institute_id condition stops one institute reviewing another's request
  const [result] = await db.execute(
    `UPDATE verification_requests SET status = ?, remarks = ?, reviewed_at = NOW(), reviewed_by = ?
     WHERE request_id = ? AND institute_id = ? AND status = 'pending'`,
    [status, remarks, req.session.user.id, req.params.id, await instituteId(req.session.user.id)]
  );
  if (!result.affectedRows) return res.status(404).json({ error: 'No pending request found' });
  res.json({ message: 'Request ' + status });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(err.status || 500).json({ error: 'Something went wrong' });
});

app.listen(3000, () => console.log('Running on http://localhost:3000'));
