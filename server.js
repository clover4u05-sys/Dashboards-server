const express = require('express');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

const USERS_FILE = path.join(__dirname, 'users.json');
const DATA_FILE = path.join(__dirname, 'dashboard-data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

app.use(cors());
app.use(express.json({ limit: '10mb' }));

// Map CamelCase / alternate dashboard URLs to actual files in PUBLIC_DIR
const DASHBOARD_ALIASES = {
  '/AdministrationDashboard.html': 'administration-dashboard.html',
  '/administrationDashboard.html': 'administration-dashboard.html',
  '/HRDashboard.html': 'hr-dashboard.html',
  '/hrDashboard.html': 'hr-dashboard.html',
  '/PaymentDashboard.html': 'payment-dashboard.html',
  '/paymentDashboard.html': 'payment-dashboard.html'
};

app.get(Object.keys(DASHBOARD_ALIASES), (req, res, next) => {
  const targetFile = DASHBOARD_ALIASES[req.path];
  if (!targetFile) return next();

  const filePath = path.join(PUBLIC_DIR, targetFile);
  if (fs.existsSync(filePath)) {
    return res.sendFile(filePath);
  }
  return res
    .status(404)
    .send(`Missing ${targetFile}. Expected at: ${filePath}`);
});

app.use(express.static(PUBLIC_DIR));

// Explicit root route so localhost:3000 always loads public/index.html
app.get('/', (req, res) => {
  const indexPath = path.join(PUBLIC_DIR, 'index.html');
  if (fs.existsSync(indexPath)) {
    return res.sendFile(indexPath);
  }
  return res
    .status(404)
    .send(`Missing public/index.html. Expected at: ${indexPath}`);
});

// Active sessions in memory (token -> user)
const sessions = new Map();
// SSE connected clients
const sseClients = new Set();

function readJson(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) {
      fs.writeFileSync(filePath, JSON.stringify(fallback, null, 2), 'utf8');
      return fallback;
    }
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (err) {
    console.error('Read JSON error:', filePath, err);
    return fallback;
  }
}

function writeJson(filePath, data) {
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), 'utf8');
}

function broadcastEvent(eventName, payload) {
  const message = `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const res of sseClients) {
    res.write(message);
  }
}

function getAuthUser(req) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ')
    ? authHeader.slice(7).trim()
    : (req.query.token || '').trim();
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;

  const users = readJson(USERS_FILE, []);
  const latestUser = users.find((u) => u.id === session.userId);
  if (!latestUser || !latestUser.access) return null;
  return { ...latestUser, token };
}

function requireAuth(req, res, next) {
  const user = getAuthUser(req);
  if (!user) {
    return res.status(401).json({ error: 'Unauthorized or account access disabled.' });
  }
  req.user = user;
  next();
}

function canAccessDepartment(user, dept) {
  if (!user || !user.access) return false;
  if (user.role === 'Management') return true;
  return user.department === dept;
}

function canEditDepartment(user, dept) {
  if (!user || !user.access) return false;
  if (user.role === 'Management') return true;
  if (user.role === 'HOD' && user.department === dept) return true;
  return false;
}

// SSE stream for real-time auto-update across browsers
app.get('/api/stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders();

  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true, time: Date.now() })}\n\n`);
  sseClients.add(res);

  req.on('close', () => {
    sseClients.delete(res);
  });
});

// Login
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const users = readJson(USERS_FILE, []);
  const found = users.find(
    (u) =>
      String(u.username).trim().toLowerCase() === String(username || '').trim().toLowerCase() &&
      String(u.password) === String(password || '')
  );

  if (!found) {
    return res.status(401).json({ error: 'Username သို့မဟုတ် Password မှားယွင်းနေပါသည်။' });
  }
  if (!found.access) {
    return res.status(403).json({ error: 'ဤ Account ကို Access ပိတ်ထားပါသည်။' });
  }

  const token = crypto.randomBytes(24).toString('hex');
  sessions.set(token, { userId: found.id, createdAt: Date.now() });

  return res.json({
    token,
    user: found
  });
});

// Current user info
app.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// Logout
app.post('/api/logout', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (token) sessions.delete(token);
  res.json({ ok: true });
});

// Account management: list users
app.get('/api/users', requireAuth, (req, res) => {
  const users = readJson(USERS_FILE, []);
  if (req.user.role === 'Management') {
    return res.json({ users });
  }
  return res.json({ users: users.filter((u) => u.id === req.user.id) });
});

// Register / Create new user (Management only)
app.post('/api/users', requireAuth, (req, res) => {
  if (req.user.role !== 'Management') {
    return res.status(403).json({ error: 'Management သာ Account အသစ် Register သွင်းခွင့်ရှိပါသည်။' });
  }
  const { username, name, role, department, password, access } = req.body || {};
  if (!username || !name || !role || !department || !password) {
    return res.status(400).json({ error: 'လိုအပ်သော အချက်အလက်များ အပြည့်အစုံ ထည့်ပါ။' });
  }

  const users = readJson(USERS_FILE, []);
  const exists = users.some(
    (u) => u.username.toLowerCase() === String(username).trim().toLowerCase()
  );
  if (exists) {
    return res.status(409).json({ error: 'ဤ Username ရှိပြီးသား ဖြစ်နေပါသည်။' });
  }

  const newUser = {
    id: 'u-' + crypto.randomBytes(6).toString('hex'),
    username: String(username).trim(),
    name: String(name).trim(),
    role: ['Management', 'HOD', 'Staff'].includes(role) ? role : 'Staff',
    department: role === 'Management' ? 'ALL' : department,
    password: String(password),
    access: access === undefined ? true : Boolean(access)
  };

  users.push(newUser);
  writeJson(USERS_FILE, users);
  broadcastEvent('users-updated', { action: 'create', userId: newUser.id });
  res.status(201).json({ user: newUser });
});

// Update existing user
app.put('/api/users/:id', requireAuth, (req, res) => {
  const { id } = req.params;
  const users = readJson(USERS_FILE, []);
  const idx = users.findIndex((u) => u.id === id);
  if (idx === -1) {
    return res.status(404).json({ error: 'User မတွေ့ပါ။' });
  }

  const target = users[idx];
  const body = req.body || {};

  if (req.user.role === 'Management') {
    if (body.username !== undefined) target.username = String(body.username).trim();
    if (body.name !== undefined) target.name = String(body.name).trim();
    if (body.role !== undefined && ['Management', 'HOD', 'Staff'].includes(body.role)) {
      target.role = body.role;
    }
    if (body.department !== undefined) {
      target.department = target.role === 'Management' ? 'ALL' : body.department;
    }
    if (body.password !== undefined && String(body.password).length > 0) {
      target.password = String(body.password);
    }
    if (body.access !== undefined) {
      target.access = Boolean(body.access);
    }
  } else if (req.user.id === target.id) {
    if (body.name !== undefined) target.name = String(body.name).trim();
    if (body.password !== undefined && String(body.password).length > 0) {
      target.password = String(body.password);
    }
  } else {
    return res.status(403).json({ error: 'ခွင့်ပြုချက် မရှိပါ။' });
  }

  users[idx] = target;
  writeJson(USERS_FILE, users);
  broadcastEvent('users-updated', { action: 'update', userId: target.id });
  res.json({ user: target });
});

// Delete user (Management only)
app.delete('/api/users/:id', requireAuth, (req, res) => {
  if (req.user.role !== 'Management') {
    return res.status(403).json({ error: 'Management သာ User ဖျက်ခွင့်ရှိပါသည်။' });
  }
  const { id } = req.params;
  const users = readJson(USERS_FILE, []);
  const filtered = users.filter((u) => u.id !== id);
  if (filtered.length === users.length) {
    return res.status(404).json({ error: 'User မတွေ့ပါ။' });
  }
  writeJson(USERS_FILE, filtered);
  broadcastEvent('users-updated', { action: 'delete', userId: id });
  res.json({ ok: true });
});

// Get department data
app.get('/api/data/:department', requireAuth, (req, res) => {
  const dept = req.params.department;
  if (!canAccessDepartment(req.user, dept)) {
    return res.status(403).json({ error: `${dept} Dashboard ကို ဝင်ကြည့်ခွင့် မရှိပါ။` });
  }
  const allData = readJson(DATA_FILE, {
    Administration: { records: [], updatedAt: null, updatedBy: null },
    HR: { records: [], updatedAt: null, updatedBy: null },
    Payment: { records: [], updatedAt: null, updatedBy: null }
  });
  res.json({
    department: dept,
    canEdit: canEditDepartment(req.user, dept),
    data: allData[dept] || { records: [], updatedAt: null, updatedBy: null }
  });
});

// Add / Update / Replace department data (Management & own-department HOD only)
app.post('/api/data/:department', requireAuth, (req, res) => {
  const dept = req.params.department;
  if (!canEditDepartment(req.user, dept)) {
    return res.status(403).json({
      error: `${dept} Data ကို ပြင်ဆင်/ထည့်သွင်းခွင့် မရှိပါ (HOD သို့မဟုတ် Management သာ ရရှိပါသည်)။`
    });
  }

  const allData = readJson(DATA_FILE, {
    Administration: { records: [], updatedAt: null, updatedBy: null },
    HR: { records: [], updatedAt: null, updatedBy: null },
    Payment: { records: [], updatedAt: null, updatedBy: null }
  });

  if (!allData[dept]) {
    allData[dept] = { records: [], updatedAt: null, updatedBy: null };
  }

  const { mode, item, records } = req.body || {};

  if (mode === 'replace' && Array.isArray(records)) {
    allData[dept].records = records;
  } else if (item && typeof item === 'object') {
    if (!item.id) item.id = 'rec-' + Date.now();
    const existingIdx = allData[dept].records.findIndex((r) => r.id === item.id);
    if (existingIdx >= 0) {
      allData[dept].records[existingIdx] = { ...allData[dept].records[existingIdx], ...item };
    } else {
      allData[dept].records.push(item);
    }
  } else {
    return res.status(400).json({ error: 'Invalid payload.' });
  }

  allData[dept].updatedAt = new Date().toISOString();
  allData[dept].updatedBy = req.user.username;

  writeJson(DATA_FILE, allData);

  broadcastEvent('data-updated', {
    department: dept,
    updatedAt: allData[dept].updatedAt,
    updatedBy: allData[dept].updatedBy
  });

  res.json({ ok: true, data: allData[dept] });
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});