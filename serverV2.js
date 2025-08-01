import express from 'express';
import mysql from 'mysql2/promise';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import dotenv from 'dotenv';
import { body, validationResult } from 'express-validator';
import redis from 'redis';
import Queue from 'bull';
import Stripe from 'stripe';
import swaggerJsdoc from 'swagger-jsdoc';
import swaggerUi from 'swagger-ui-express';
import nodemailer from 'nodemailer';
import { createServer } from 'http';
import { Server } from 'socket.io';
import rateLimit from 'express-rate-limit';
import Arena from 'bull-arena';
import helmet from 'helmet';
import cors from 'cors';
import multer from 'multer';
import { v4 as uuidv4 } from 'uuid';
import path from 'path';
import fs from 'fs';

// تهيئة بيئة التطبيق
dotenv.config();
const app = express();
const server = createServer(app);
const io = new Server(server, {
  cors: {
    origin: process.env.CLIENT_URL,
    methods: ['GET', 'POST']
  }
});
const __dirname = path.resolve();
const port = process.env.PORT || 3000;

// إنشاء اتصالات قاعدة البيانات
const pool = mysql.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  waitForConnections: true,
  connectionLimit: 20,
  queueLimit: 0
});

// تكوين Redis
const redisClient = redis.createClient({
  url: process.env.REDIS_URL
});
redisClient.on('error', (err) => console.error('Redis Error:', err));

// تكوين طابور المهام
const notificationQueue = new Queue('notifications', process.env.REDIS_URL);
const emailQueue = new Queue('emails', process.env.REDIS_URL);

// =============================================
// تكوين Arena لوحة مراقبة الطوابير
// =============================================
// تكوين Arena لوحة مراقبة الطوابير
const arenaConfig = Arena({
  Bull: Queue,  // <-- إضافة هذا السطر
  queues: [
    {
      name: 'notifications',
      hostId: 'Notifications Queue',
      redis: { url: process.env.REDIS_URL }
    },
    {
      name: 'emails',
      hostId: 'Email Queue',
      redis: { url: process.env.REDIS_URL }
    }
  ]
}, {
  basePath: '/admin/queues',
  disableListen: true
});
app.use('/admin/queues', arenaConfig);
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
// تكوين Stripe
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

// تكوين nodemailer
const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  }
});

// تكوين Swagger
const swaggerOptions = {
  definition: {
    openapi: '3.0.0',
    info: {
      title: 'Expense Tracker API v4',
      version: '4.0.0',
      description: 'نظام متكامل ومطور لإدارة المصروفات الجماعية مع مميزات متقدمة',
    },
    servers: [{ url: `http://localhost:${port}` }],
    components: {
      securitySchemes: {
        BearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
        }
      }
    },
    security: [{ BearerAuth: [] }]
  },
  apis: ['./server.js'],
};
const swaggerSpec = swaggerJsdoc(swaggerOptions);
app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerSpec));

// Middleware
app.use(express.json());
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'"],
      imgSrc: ["'self'", "data:", "https://*.stripe.com"],
      connectSrc: ["'self'", "https://api.stripe.com"]
    }
  },
  hsts: { maxAge: 31536000, includeSubDomains: true }
}));
app.use(cors({
  origin: process.env.CLIENT_URL,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
}));

// تحديد المعدل للحد من الهجمات
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  message: 'لقد تجاوزت الحد المسموح من الطلبات'
});
app.use(limiter);

// =============================================
// نظام إدارة الملفات
// =============================================
if (!fs.existsSync('uploads')) {
  fs.mkdirSync('uploads');
}

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, 'uploads/');
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, `${uuidv4()}${ext}`);
  }
});

const upload = multer({ 
  storage,
  limits: { fileSize: 10 * 1024 * 1024 }
});

// =============================================
// نظام الصلاحيات المتقدم (RBAC)
// =============================================
const PERMISSIONS = {
  MANAGE_USERS: 'manage_users',
  MANAGE_GROUPS: 'manage_groups',
  DELETE_EXPENSES: 'delete_expenses',
  VIEW_ADMIN_DASHBOARD: 'view_admin_dashboard',
  MANAGE_ROLES: 'manage_roles',
  VIEW_USER_ACTIVITY: 'view_user_activity',
  REVIEW_EXPENSES: 'review_expenses',
  GENERATE_REPORTS: 'generate_reports'
};

const hasPermission = (permission) => async (req, res, next) => {
  const [roles] = await pool.query(`
    SELECT r.permissions 
    FROM user_roles ur
    JOIN roles r ON ur.role_id = r.id
    WHERE ur.user_id = ?
  `, [req.user.id]);
  
  const hasAccess = roles.some(role => 
    role.permissions.includes(permission) || 
    role.permissions.includes('*')
  );
  
  if (!hasAccess) {
    return res.status(403).json({ error: 'غير مصرح بهذا الإجراء' });
  }
  
  next();
};

// =============================================
// وظائف المساعدة
// =============================================
const generateToken = (userId) => {
  return jwt.sign(
    { id: userId },
    process.env.JWT_SECRET,
    { 
      expiresIn: '1d',
      algorithm: 'HS256',
      issuer: 'expense-tracker-api',
      audience: 'expense-tracker-client'
    }
  );
};

const hashPassword = async (password) => {
  const salt = await bcrypt.genSalt(10);
  return await bcrypt.hash(password, salt);
};

const comparePassword = async (password, hash) => {
  return await bcrypt.compare(password, hash);
};

const generateRandomToken = (length = 32) => {
  return crypto.randomBytes(Math.ceil(length / 2))
    .toString('hex')
    .slice(0, length);
};

const verifyToken = async (token) => {
  const isBlacklisted = await redisClient.get(`blacklist:${token}`);
  if (isBlacklisted) throw new Error('Token revoked');
  return jwt.verify(token, process.env.JWT_SECRET);
};

const checkGroupMembership = async (userId, groupId) => {
  const [members] = await pool.query(
    'SELECT 1 FROM group_members WHERE user_id = ? AND group_id = ?',
    [userId, groupId]
  );
  return members.length > 0;
};

const buildNestedComments = (comments, parentId = null) => {
  return comments
    .filter(comment => comment.parent_comment_id === parentId)
    .map(comment => ({
      ...comment,
      replies: buildNestedComments(comments, comment.id)
    }));
};

const optimizeDebts = (debts) => {
  const balances = {};
  debts.forEach(debt => {
    if (!balances[debt.debtor]) balances[debt.debtor] = 0;
    if (!balances[debt.creditor]) balances[debt.creditor] = 0;
    
    balances[debt.debtor] -= debt.amount;
    balances[debt.creditor] += debt.amount;
  });

  const entries = Object.entries(balances)
    .filter(([_, balance]) => Math.abs(balance) > 0.01)
    .map(([userId, balance]) => ({ userId, balance }));

  const transactions = [];
  entries.sort((a, b) => b.balance - a.balance);

  while (entries.length > 1) {
    const debtor = entries.find(u => u.balance < 0);
    const creditor = entries.find(u => u.balance > 0);
    
    if (!debtor || !creditor) break;
    
    const amount = Math.min(-debtor.balance, creditor.balance);
    transactions.push({
      from: debtor.userId,
      to: creditor.userId,
      amount: parseFloat(amount.toFixed(2))
    });

    debtor.balance += amount;
    creditor.balance -= amount;

    if (Math.abs(debtor.balance) < 0.01) {
      entries.splice(entries.indexOf(debtor), 1);
    }
    if (Math.abs(creditor.balance) < 0.01) {
      entries.splice(entries.indexOf(creditor), 1);
    }
  }

  return transactions;
};

// =============================================
// نظام التسجيل والمراقبة
// =============================================
app.use((req, res, next) => {
  req.startTime = Date.now();
  res.on('finish', () => logRequest(req, res));
  next();
});

const logRequest = async (req, res) => {
  const duration = Date.now() - req.startTime;
  try {
    await pool.query(
      `INSERT INTO logs (action, endpoint, user_id, status, metadata, duration) 
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        req.method, 
        req.path, 
        req.user?.id || null, 
        res.statusCode, 
        JSON.stringify({ params: req.params, body: req.body }), 
        duration
      ]
    );
  } catch (error) {
    console.error('فشل في تسجيل الطلب:', error);
  }
};

const logError = async (err, req) => {
  try {
    await pool.query(
      `INSERT INTO logs (action, endpoint, user_id, status, error, stack_trace) 
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        req.method, 
        req.path, 
        req.user?.id || null, 
        500, 
        err.message, 
        err.stack
      ]
    );
  } catch (error) {
    console.error('فشل في تسجيل الخطأ:', error);
  }
};

// =============================================
// نظام الإشعارات في الوقت الحقيقي
// =============================================
io.on('connection', (socket) => {
  socket.on('join-user', (userId) => {
    socket.join(`user-${userId}`);
  });
  
  socket.on('join-group', (groupId) => {
    socket.join(`group-${groupId}`);
  });
});

const sendRealTimeNotification = (userId, notification) => {
  io.to(`user-${userId}`).emit('notification', notification);
};

const createNotification = async (type, message, userId, referenceId = null) => {
  try {
    await pool.query(
      `INSERT INTO notifications 
       (user_id, type, message, reference_id) 
       VALUES (?, ?, ?, ?)`,
      [userId, type, message, referenceId]
    );
    sendRealTimeNotification(userId, { type, message, referenceId });
    await notificationQueue.add({
      type,
      userId,
      message,
      referenceId
    });
  } catch (err) {
    console.error('فشل في إنشاء الإشعار:', err);
  }
};

// =============================================
// نظام الكاشينج
// =============================================
const cacheMiddleware = (key, ttl = 300) => async (req, res, next) => {
  const cacheKey = `cache:${key}:${req.originalUrl}`;
  
  try {
    const cachedData = await redisClient.get(cacheKey);
    if (cachedData) {
      return res.json(JSON.parse(cachedData));
    }
    
    res.sendResponse = res.json;
    res.json = (body) => {
      redisClient.setEx(cacheKey, ttl, JSON.stringify(body));
      res.sendResponse(body);
    };
    next();
  } catch (err) {
    next();
  }
};

// =============================================
// المصادقة والصلاحيات
// =============================================
const authenticate = async (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'يجب تسجيل الدخول أولاً' });

  try {
    const decoded = await verifyToken(token);
    const [users] = await pool.query('SELECT * FROM users WHERE id = ?', [decoded.id]);
    
    if (!users.length) {
      return res.status(401).json({ error: 'المستخدم غير موجود' });
    }
    
    req.user = users[0];
    next();
  } catch (err) {
    res.status(401).json({ error: 'توكن غير صالح أو منتهي الصلاحية' });
  }
};

const adminOnly = (req, res, next) => {
  if (req.user.role !== 'ADMIN') {
    return res.status(403).json({ error: 'يجب أن تكون مديراً للوصول لهذه الصلاحية' });
  }
  next();
};

// =============================================
// مسارات المصادقة
// =============================================
app.post('/auth/register', [
  body('email').isEmail().normalizeEmail(),
  body('password').isLength({ min: 8 }),
  body('name').notEmpty().trim()
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { email, password, name } = req.body;
  
  try {
    const [existing] = await pool.query('SELECT id FROM users WHERE email = ?', [email]);
    if (existing.length) {
      return res.status(400).json({ error: 'البريد الإلكتروني مسجل مسبقاً' });
    }

    const hashedPassword = await hashPassword(password);
    const [result] = await pool.query(
      `INSERT INTO users (email, password, name) 
       VALUES (?, ?, ?)`,
      [email, hashedPassword, name]
    );
    
    const token = generateToken(result.insertId);
    res.status(201).json({ token, userId: result.insertId });
    
    await emailQueue.add({
      type: 'WELCOME',
      to: email,
      userId: result.insertId
    });
  } catch (err) {
    res.status(500).json({ error: 'فشل في التسجيل' });
  }
});

app.post('/auth/login', [
  body('email').isEmail().normalizeEmail(),
  body('password').notEmpty()
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { email, password } = req.body;
  
  try {
    const [users] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
    if (!users.length) {
      return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
    }

    const valid = await comparePassword(password, users[0].password);
    if (!valid) {
      return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
    }

    const token = generateToken(users[0].id);
    res.json({ token, userId: users[0].id });
  } catch (err) {
    res.status(500).json({ error: 'فشل في تسجيل الدخول' });
  }
});

app.post('/auth/logout', authenticate, async (req, res) => {
  const token = req.headers.authorization.split(' ')[1];
  
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET);
    const ttl = Math.floor(decoded.exp - Date.now() / 1000);
    
    if (ttl > 0) {
      await redisClient.set(`blacklist:${token}`, 'revoked', 'EX', ttl);
    }
    
    res.json({ message: 'تم تسجيل الخروج بنجاح' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في تسجيل الخروج' });
  }
});

app.post('/auth/forgot-password', [
  body('email').isEmail().normalizeEmail()
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { email } = req.body;
  
  try {
    const [users] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);
    if (!users.length) {
      return res.status(404).json({ error: 'البريد الإلكتروني غير موجود' });
    }

    const resetToken = generateRandomToken(40);
    const expiresAt = new Date(Date.now() + 3600000);
    
    await pool.query(
      'UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE id = ?',
      [resetToken, expiresAt, users[0].id]
    );
    
    await emailQueue.add({
      type: 'PASSWORD_RESET',
      to: email,
      token: resetToken,
      userId: users[0].id
    });
    
    res.json({ message: 'تم إرسال رابط إعادة تعيين كلمة المرور' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في إرسال رابط الاستعادة' });
  }
});

app.post('/auth/reset-password', [
  body('token').notEmpty(),
  body('newPassword').isLength({ min: 8 })
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { token, newPassword } = req.body;
  
  try {
    const [users] = await pool.query(
      'SELECT * FROM users WHERE reset_token = ? AND reset_token_expires > NOW()',
      [token]
    );
    
    if (!users.length) {
      return res.status(400).json({ error: 'رابط غير صالح أو منتهي الصلاحية' });
    }

    const hashedPassword = await hashPassword(newPassword);
    
    await pool.query(
      'UPDATE users SET password = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?',
      [hashedPassword, users[0].id]
    );
    
    res.json({ message: 'تم تحديث كلمة المرور بنجاح' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في تحديث كلمة المرور' });
  }
});

// =============================================
// مسارات المستخدم
// =============================================
app.get('/user/profile', authenticate, async (req, res) => {
  try {
    const [users] = await pool.query(
      `SELECT id, name, email, created_at, avatar_url 
       FROM users WHERE id = ?`, 
      [req.user.id]
    );
    
    if (!users.length) {
      return res.status(404).json({ error: 'المستخدم غير موجود' });
    }
    
    res.json(users[0]);
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب بيانات المستخدم' });
  }
});

app.put('/user/profile', authenticate, [
  body('name').optional().trim(),
  body('email').optional().isEmail().normalizeEmail()
], async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  const { name, email } = req.body;
  
  try {
    const updateData = {};
    if (name) updateData.name = name;
    if (email) updateData.email = email;
    
    if (Object.keys(updateData).length > 0) {
      await pool.query(
        'UPDATE users SET ? WHERE id = ?',
        [updateData, req.user.id]
      );
    }
    
    res.json({ message: 'تم تحديث الملف الشخصي بنجاح' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في تحديث الملف الشخصي' });
  }
});

app.post('/user/avatar', authenticate, upload.single('avatar'), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'لم يتم تحميل أي ملف' });
  }

  try {
    const avatarUrl = `/uploads/${req.file.filename}`;
    await pool.query(
      'UPDATE users SET avatar_url = ? WHERE id = ?',
      [avatarUrl, req.user.id]
    );
    
    res.json({ avatarUrl });
  } catch (err) {
    res.status(500).json({ error: 'فشل في تحديث صورة المستخدم' });
  }
});

app.get('/user/analytics', authenticate, async (req, res) => {
  try {
    const [result] = await pool.query(
      `SELECT 
         SUM(es.amount) AS total_owed,
         MONTH(e.created_at) AS month,
         YEAR(e.created_at) AS year
       FROM expense_shares es
       JOIN expenses e ON es.expense_id = e.id
       WHERE es.user_id = ? AND es.status = 'UNPAID'
       GROUP BY year, month`,
      [req.user.id]
    );

    res.json(result);
  } catch (err) {
    console.error('Error in /user/analytics:', err);
    res.status(500).json({ error: 'فشل في جلب التحليلات' });
  }
});

app.get('/user/spending-patterns', authenticate, async (req, res) => {
  try {
    const [patterns] = await pool.query(
      `SELECT 
        'General' AS category,
        SUM(total) AS total_amount,
        MONTH(created_at) AS month,
        YEAR(created_at) AS year
      FROM expenses
      WHERE created_by = ?
      GROUP BY year, month
      ORDER BY year, month`,
      [req.user.id]
    );
    
    res.json(patterns);
  } catch (err) {
    console.error('Spending patterns error:', err);
    res.status(500).json({ error: 'فشل في تحليل أنماط الصرف' });
  }
});

app.get('/user/insights', authenticate, cacheMiddleware('user_insights', 300), async (req, res) => {
  try {
    const [totalOwed] = await pool.query(
      `SELECT SUM(amount) AS total 
       FROM expense_shares 
       WHERE user_id = ? AND status = 'UNPAID'`,
      [req.user.id]
    );
    
    const [totalPaid] = await pool.query(
      `SELECT SUM(amount) AS total 
       FROM expense_shares 
       WHERE user_id = ? AND status = 'PAID'`,
      [req.user.id]
    );
    
    const [groups] = await pool.query(
      `SELECT COUNT(*) AS count 
       FROM group_members 
       WHERE user_id = ?`,
      [req.user.id]
    );
    
    res.json({
      total_owed: totalOwed[0].total || 0,
      total_paid: totalPaid[0].total || 0,
      group_count: groups[0].count || 0
    });
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب الإحصائيات الشخصية' });
  }
});

app.post('/user/monthly-report', authenticate, async (req, res) => {
  try {
    const [report] = await pool.query(
      `SELECT 
        e.title, 
        e.total,
        e.created_at,
        g.name AS group_name
      FROM expenses e
      JOIN groups g ON e.group_id = g.id
      WHERE e.created_by = ? 
        AND MONTH(e.created_at) = MONTH(CURRENT_DATE() - INTERVAL 1 MONTH)
        AND YEAR(e.created_at) = YEAR(CURRENT_DATE() - INTERVAL 1 MONTH)`,
      [req.user.id]
    );
    
    const [summary] = await pool.query(
      `SELECT 
        SUM(total) AS total_spent,
        COUNT(id) AS expense_count
      FROM expenses
      WHERE created_by = ? 
        AND MONTH(created_at) = MONTH(CURRENT_DATE() - INTERVAL 1 MONTH)
        AND YEAR(created_at) = YEAR(CURRENT_DATE() - INTERVAL 1 MONTH)`,
      [req.user.id]
    );
    
    await emailQueue.add({
      type: 'MONTHLY_REPORT',
      to: req.user.email,
      userId: req.user.id,
      report: {
        expenses: report,
        summary: summary[0]
      }
    });
    
    res.json({ message: 'سيتم إرسال التقرير الشهري إلى بريدك الإلكتروني' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في إنشاء التقرير الشهري' });
  }
});

// =============================================
// مسارات الإشعارات
// =============================================
app.get('/notifications', authenticate, async (req, res) => {
  try {
    const [notifications] = await pool.query(
      `SELECT * FROM notifications 
       WHERE user_id = ? 
       ORDER BY created_at DESC
       LIMIT 50`,
      [req.user.id]
    );
    
    await pool.query(
      'UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0',
      [req.user.id]
    );

    res.json(notifications);
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب الإشعارات' });
  }
});

// =============================================
// مسارات المجموعات
// =============================================
app.post('/groups', authenticate, async (req, res) => {
  const { name } = req.body;
  
  if (!name) {
    return res.status(400).json({ error: 'اسم المجموعة مطلوب' });
  }

  try {
    const inviteToken = generateRandomToken(20);
    const [result] = await pool.query(
      `INSERT INTO groups (name, owner_id, invite_token) 
       VALUES (?, ?, ?)`,
      [name, req.user.id, inviteToken]
    );
    
    await pool.query(
      `INSERT INTO group_members (group_id, user_id) 
       VALUES (?, ?)`,
      [result.insertId, req.user.id]
    );
    
    res.status(201).json({ 
      groupId: result.insertId, 
      inviteToken: inviteToken 
    });
  } catch (err) {
    res.status(500).json({ error: 'فشل في إنشاء المجموعة' });
  }
});

app.post('/groups/:id/logo', authenticate, upload.single('logo'), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'لم يتم تحميل أي ملف' });
  }

  try {
    const logoUrl = `/uploads/${req.file.filename}`;
    await pool.query(
      'UPDATE groups SET logo_url = ? WHERE id = ?',
      [logoUrl, req.params.id]
    );
    
    res.json({ logoUrl });
  } catch (err) {
    res.status(500).json({ error: 'فشل في تحديث شعار المجموعة' });
  }
});

app.post('/groups/join/:token', authenticate, async (req, res) => {
  try {
    const [groups] = await pool.query(
      'SELECT id FROM groups WHERE invite_token = ?', 
      [req.params.token]
    );
    
    if (!groups.length) {
      return res.status(404).json({ error: 'رابط الدعوة غير صالح' });
    }

    const [existing] = await pool.query(
      `SELECT 1 FROM group_members 
       WHERE group_id = ? AND user_id = ?`,
      [groups[0].id, req.user.id]
    );
    
    if (existing.length) {
      return res.status(400).json({ error: 'أنت عضو بالفعل في هذه المجموعة' });
    }

    await pool.query(
      `INSERT INTO group_members (group_id, user_id) 
       VALUES (?, ?)`,
      [groups[0].id, req.user.id]
    );
    
    res.json({ message: 'تم الانضمام للمجموعة بنجاح' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في الانضمام للمجموعة' });
  }
});

// =============================================
// مسارات المصروفات
// =============================================
app.post('/expenses', authenticate, async (req, res) => {
  const { group_id, title, total, split_type, items } = req.body;
  
  if (!group_id || !title || !total || !split_type) {
    return res.status(400).json({ error: 'الحقول المطلوبة ناقصة' });
  }

  const connection = await pool.getConnection();
  try {
    await connection.beginTransaction();

    const publicToken = generateRandomToken(16);
    const [expenseResult] = await connection.query(
      `INSERT INTO expenses (group_id, title, total, split_type, created_by, public_token) 
       VALUES (?, ?, ?, ?, ?, ?)`,
      [group_id, title, total, split_type, req.user.id, publicToken]
    );
    
    const expenseId = expenseResult.insertId;

    for (const item of items) {
      await connection.query(
        `INSERT INTO expense_items (expense_id, title, amount) 
         VALUES (?, ?, ?)`,
        [expenseId, item.title, item.amount]
      );
    }

    const [members] = await connection.query(
      'SELECT user_id FROM group_members WHERE group_id = ?',
      [group_id]
    );
    
    const shareAmount = total / members.length;

    for (const member of members) {
      await connection.query(
        `INSERT INTO expense_shares (expense_id, user_id, amount, status) 
         VALUES (?, ?, ?, 'UNPAID')`,
        [expenseId, member.user_id, shareAmount]
      );
    }

    await connection.commit();
    
    for (const member of members) {
      if (member.user_id !== req.user.id) {
        await createNotification(
          'EXPENSE', 
          `تم إضافة مصروف جديد: ${title}`, 
          member.user_id, 
          expenseId
        );
      }
    }
    
    res.status(201).json({ expenseId, publicToken });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ error: 'فشل في إنشاء المصروف' });
  } finally {
    connection.release();
  }
});

app.post('/expenses/:id/receipt', authenticate, upload.single('receipt'), async (req, res) => {
  if (!req.file) {
    return res.status(400).json({ error: 'لم يتم تحميل أي ملف' });
  }

  try {
    const receiptUrl = `/uploads/${req.file.filename}`;
    await pool.query(
      'UPDATE expenses SET receipt_url = ? WHERE id = ?',
      [receiptUrl, req.params.id]
    );
    
    res.json({ receiptUrl });
  } catch (err) {
    res.status(500).json({ error: 'فشل في إضافة الإيصال' });
  }
});

app.post('/expenses/:id/respond', authenticate, async (req, res) => {
  const { status } = req.body;
  
  if (!['ACCEPTED', 'REJECTED'].includes(status)) {
    return res.status(400).json({ error: 'حالة غير صالحة' });
  }

  try {
    const [expense] = await pool.query(
      `SELECT g.id AS group_id
       FROM expenses e
       JOIN groups g ON e.group_id = g.id
       JOIN group_members gm ON gm.group_id = g.id
       WHERE e.id = ? AND gm.user_id = ?`,
      [req.params.id, req.user.id]
    );

    if (!expense.length) {
      return res.status(403).json({ error: 'لست عضواً في مجموعة هذا المصروف' });
    }

    await pool.query(
      `INSERT INTO expense_responses 
       (expense_id, user_id, status) 
       VALUES (?, ?, ?)
       ON DUPLICATE KEY UPDATE status = ?`,
      [req.params.id, req.user.id, status, status]
    );

    const [allResponses] = await pool.query(
      `SELECT COUNT(*) AS total_members, 
              SUM(CASE WHEN er.status = 'ACCEPTED' THEN 1 ELSE 0 END) AS accepted_count
       FROM group_members gm
       LEFT JOIN expense_responses er 
         ON er.user_id = gm.user_id AND er.expense_id = ?
       WHERE gm.group_id = ?`,
      [req.params.id, expense[0].group_id]
    );

    const { total_members, accepted_count } = allResponses[0];
    
    if (accepted_count === total_members) {
      await pool.query(
        'UPDATE expenses SET status = "APPROVED" WHERE id = ?',
        [req.params.id]
      );
    }

    res.json({ message: 'تم تسجيل استجابتك' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في تسجيل الاستجابة' });
  }
});

app.get('/public/expense/:token', async (req, res) => {
  try {
    const [expenses] = await pool.query(
      `SELECT e.*, g.name AS group_name 
       FROM expenses e
       JOIN groups g ON e.group_id = g.id
       WHERE public_token = ?`,
      [req.params.token]
    );

    if (!expenses.length) {
      return res.status(404).json({ error: 'المصروف غير موجود' });
    }

    const expense = expenses[0];
    
    const [items] = await pool.query(
      'SELECT * FROM expense_items WHERE expense_id = ?',
      [expense.id]
    );
    
    const [shares] = await pool.query(
      `SELECT es.*, u.name AS user_name 
       FROM expense_shares es
       JOIN users u ON es.user_id = u.id
       WHERE expense_id = ?`,
      [expense.id]
    );

    const [comments] = await pool.query(
      'SELECT COUNT(*) AS count FROM expense_comments WHERE expense_id = ?',
      [expense.id]
    );

    res.json({
      ...expense,
      items,
      shares,
      comment_count: comments[0].count
    });
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب بيانات المصروف' });
  }
});

// =============================================
// مسارات التعليقات
// =============================================
app.post('/expenses/:id/comments', authenticate, async (req, res) => {
  const { comment, parent_comment_id } = req.body;
  
  if (!comment) {
    return res.status(400).json({ error: 'محتوى التعليق مطلوب' });
  }

  try {
    const [expenses] = await pool.query(
      'SELECT 1 FROM expenses WHERE id = ?',
      [req.params.id]
    );
    
    if (!expenses.length) {
      return res.status(404).json({ error: 'المصروف غير موجود' });
    }

    const [result] = await pool.query(
      `INSERT INTO expense_comments 
       (expense_id, user_id, comment, parent_comment_id) 
       VALUES (?, ?, ?, ?)`,
      [req.params.id, req.user.id, comment, parent_comment_id || null]
    );

    await createNotification(
      'COMMENT', 
      `تعليق جديد على المصروف ${req.params.id}`, 
      req.user.id, 
      req.params.id
    );

    res.status(201).json({ commentId: result.insertId });
  } catch (err) {
    res.status(500).json({ error: 'فشل في إنشاء التعليق' });
  }
});

app.post('/comments/:id/attachments', authenticate, upload.array('attachments', 3), async (req, res) => {
  if (!req.files || req.files.length === 0) {
    return res.status(400).json({ error: 'لم يتم تحميل أي ملفات' });
  }

  try {
    const attachments = req.files.map(file => ({
      comment_id: req.params.id,
      file_url: `/uploads/${file.filename}`,
      file_name: file.originalname
    }));

    for (const attachment of attachments) {
      await pool.query(
        `INSERT INTO comment_attachments 
         (comment_id, file_url, file_name) 
         VALUES (?, ?, ?)`,
        [attachment.comment_id, attachment.file_url, attachment.file_name]
      );
    }
    
    res.json({ attachments });
  } catch (err) {
    res.status(500).json({ error: 'فشل في إضافة المرفقات' });
  }
});

app.get('/expenses/:id/comments', authenticate, async (req, res) => {
  try {
    const [comments] = await pool.query(
      `SELECT c.*, u.name AS user_name 
       FROM expense_comments c
       JOIN users u ON c.user_id = u.id
       WHERE expense_id = ? 
       ORDER BY created_at DESC`,
      [req.params.id]
    );
    
    for (const comment of comments) {
      const [attachments] = await pool.query(
        'SELECT * FROM comment_attachments WHERE comment_id = ?',
        [comment.id]
      );
      comment.attachments = attachments;
    }
    
    const nestedComments = buildNestedComments(comments);
    res.json(nestedComments);
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب التعليقات' });
  }
});

app.delete('/comments/:id', authenticate, async (req, res) => {
  try {
    const [comments] = await pool.query(
      'SELECT user_id FROM expense_comments WHERE id = ?',
      [req.params.id]
    );

    if (!comments.length) {
      return res.status(404).json({ error: 'التعليق غير موجود' });
    }
    
    if (comments[0].user_id !== req.user.id && req.user.role !== 'ADMIN') {
      return res.status(403).json({ error: 'غير مصرح لك بهذا الإجراء' });
    }

    await pool.query(
      'DELETE FROM expense_comments WHERE id = ?',
      [req.params.id]
    );

    res.json({ message: 'تم حذف التعليق بنجاح' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في حذف التعليق' });
  }
});

// =============================================
// مسارات التحليلات
// =============================================
app.get('/groups/:id/analytics', authenticate, async (req, res) => {
  try {
    const [membership] = await pool.query(
      'SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?',
      [req.params.id, req.user.id]
    );
    
    if (!membership.length) {
      return res.status(403).json({ error: 'لست عضواً في هذه المجموعة' });
    }

    const [summary] = await pool.query(
      `SELECT 
         SUM(e.total) AS total_spent,
         COUNT(e.id) AS expense_count
       FROM expenses e
       WHERE e.group_id = ? AND e.status = 'APPROVED'`,
      [req.params.id]
    );

    const [breakdown] = await pool.query(
      `SELECT 
         u.id AS user_id,
         u.name AS user_name,
         SUM(es.amount) AS total_owed,
         SUM(es.amount - IFNULL(s.settled_amount, 0)) AS outstanding
       FROM expense_shares es
       JOIN users u ON es.user_id = u.id
       LEFT JOIN (
         SELECT to_user_id, SUM(amount) AS settled_amount
         FROM settlements
         WHERE group_id = ? AND status = 'COMPLETED'
         GROUP BY to_user_id
       ) s ON s.to_user_id = u.id
       WHERE es.expense_id IN (
         SELECT id FROM expenses 
         WHERE group_id = ? AND status = 'APPROVED'
       )
       GROUP BY u.id, u.name`,
      [req.params.id, req.params.id]
    );

    const [topSpender] = await pool.query(
      `SELECT 
         u.id AS user_id,
         u.name AS user_name,
         SUM(e.total) AS total_spent
       FROM expenses e
       JOIN users u ON e.created_by = u.id
       WHERE e.group_id = ? AND e.status = 'APPROVED'
       GROUP BY u.id, u.name
       ORDER BY total_spent DESC
       LIMIT 1`,
      [req.params.id]
    );

    res.json({
      total_spent: summary[0].total_spent || 0,
      expense_count: summary[0].expense_count || 0,
      user_breakdown: breakdown,
      top_spender: topSpender[0] || null
    });
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب تحليلات المجموعة' });
  }
});

app.get('/expenses/:id/summary', authenticate, async (req, res) => {
  try {
    const [access] = await pool.query(
      `SELECT 1 
       FROM expenses e
       JOIN group_members gm ON e.group_id = gm.group_id
       WHERE e.id = ? AND gm.user_id = ?`,
      [req.params.id, req.user.id]
    );
    
    if (!access.length) {
      return res.status(403).json({ error: 'لا تملك صلاحية الوصول لهذا المصروف' });
    }

    const [expenses] = await pool.query(
      'SELECT * FROM expenses WHERE id = ?',
      [req.params.id]
    );

    if (!expenses.length) {
      return res.status(404).json({ error: 'المصروف غير موجود' });
    }

    const [shares] = await pool.query(
      `SELECT 
         es.*, 
         u.name AS user_name,
         (SELECT status FROM expense_responses 
          WHERE expense_id = ? AND user_id = es.user_id) AS approval_status
       FROM expense_shares es
       JOIN users u ON es.user_id = u.id
       WHERE expense_id = ?`,
      [req.params.id, req.params.id]
    );

    const [settlements] = await pool.query(
      `SELECT 
         s.*,
         u1.name AS from_user_name,
         u2.name AS to_user_name
       FROM settlements s
       JOIN users u1 ON s.from_user_id = u1.id
       JOIN users u2 ON s.to_user_id = u2.id
       WHERE expense_id = ?`,
      [req.params.id]
    );

    res.json({
      expense: expenses[0],
      shares,
      settlements
    });
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب ملخص المصروف' });
  }
});

app.get('/groups/:id/optimize', authenticate, async (req, res) => {
  try {
    const [debts] = await pool.query(
      `SELECT 
         es.user_id AS debtor,
         e.created_by AS creditor,
         SUM(es.amount) AS amount
       FROM expense_shares es
       JOIN expenses e ON es.expense_id = e.id
       WHERE e.group_id = ? AND es.status = 'UNPAID'
       GROUP BY es.user_id, e.created_by`,
      [req.params.id]
    );

    const optimized = optimizeDebts(debts);
    res.json(optimized);
  } catch (err) {
    res.status(500).json({ error: 'فشل في تحسين الديون' });
  }
});

// =============================================
// مسارات المدفوعات
// =============================================
app.post('/payments/create-session', authenticate, async (req, res) => {
  const { amount, description, shareId } = req.body;
  
  try {
    const session = await stripe.checkout.sessions.create({
      payment_method_types: ['card'],
      line_items: [{
        price_data: {
          currency: 'usd',
          product_data: {
            name: description || 'تسوية دين',
          },
          unit_amount: Math.round(amount * 100),
        },
        quantity: 1,
      }],
      mode: 'payment',
      success_url: `${process.env.CLIENT_URL}/payment-success`,
      cancel_url: `${process.env.CLIENT_URL}/payment-cancel`,
      metadata: { userId: req.user.id, shareId }
    });

    res.json({ id: session.id });
  } catch (err) {
    res.status(500).json({ error: 'فشل في إنشاء جلسة الدفع' });
  }
});

app.post('/payments/webhook', express.raw({type: 'application/json'}), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;

  try {
    event = stripe.webhooks.constructEvent(
      req.body,
      sig,
      process.env.STRIPE_WEBHOOK_SECRET
    );
  } catch (err) {
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const { userId, shareId } = session.metadata;
    
    try {
      await pool.query(
        `UPDATE expense_shares SET status = 'PAID' 
         WHERE id = ? AND user_id = ?`,
        [shareId, userId]
      );
      
      await createNotification(
        'PAYMENT',
        `تم سداد حصة بقيمة ${session.amount_total / 100} دولار`,
        userId,
        shareId
      );
    } catch (err) {
      console.error('فشل في تحديث حالة الدفع:', err);
    }
  }

  res.json({ received: true });
});

// =============================================
// مسارات المدير
// =============================================
app.get('/admin/dashboard', authenticate, hasPermission(PERMISSIONS.VIEW_ADMIN_DASHBOARD), async (req, res) => {
  try {
    const [users] = await pool.query('SELECT COUNT(*) AS user_count FROM users');
    const [groups] = await pool.query('SELECT COUNT(*) AS group_count FROM groups');
    const [expenses] = await pool.query('SELECT SUM(total) AS total_expense FROM expenses');
    
    res.json({
      user_count: users[0].user_count,
      group_count: groups[0].group_count,
      total_expense: expenses[0].total_expense || 0
    });
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب بيانات لوحة التحكم' });
  }
});

app.put('/admin/users/:id/ban', authenticate, hasPermission(PERMISSIONS.MANAGE_USERS), async (req, res) => {
  try {
    await pool.query(
      'UPDATE users SET status = ? WHERE id = ?', 
      ['BANNED', req.params.id]
    );
    
    await createNotification(
      'ADMIN', 
      'تم حظر حسابك من قبل المدير', 
      req.params.id
    );
    
    res.json({ message: 'تم حظر المستخدم بنجاح' });
  } catch (err) {
    res.status(500).json({ error: 'فشل في حظر المستخدم' });
  }
});

app.delete('/admin/expenses/:id', authenticate, hasPermission(PERMISSIONS.DELETE_EXPENSES), async (req, res) => {
  const expenseId = req.params.id;
  const connection = await pool.getConnection();
  
  try {
    await connection.beginTransaction();

    // 1. حذف مرفقات التعليقات
    await connection.query(`
      DELETE ca FROM comment_attachments ca
      JOIN expense_comments ec ON ca.comment_id = ec.id
      WHERE ec.expense_id = ?
    `, [expenseId]);

    // 2. حذف التعليقات
    await connection.query(
      'DELETE FROM expense_comments WHERE expense_id = ?',
      [expenseId]
    );

    // 3. حذف الردود على المصروف
    await connection.query(
      'DELETE FROM expense_responses WHERE expense_id = ?',
      [expenseId]
    );

    // 4. حذف الحصص
    await connection.query(
      'DELETE FROM expense_shares WHERE expense_id = ?',
      [expenseId]
    );

    // 5. حذف العناصر
    await connection.query(
      'DELETE FROM expense_items WHERE expense_id = ?',
      [expenseId]
    );

    // 6. حذف المصروف الرئيسي
    await connection.query(
      'DELETE FROM expenses WHERE id = ?',
      [expenseId]
    );

    await connection.commit();
    res.json({ message: 'تم حذف المصروف بنجاح' });
  } catch (err) {
    await connection.rollback();
    console.error('Delete expense error:', err);
    res.status(500).json({ error: 'فشل في حذف المصروف' });
  } finally {
    connection.release();
  }
});

app.get('/admin/expenses/review', authenticate, hasPermission(PERMISSIONS.REVIEW_EXPENSES), async (req, res) => {
  try {
    const [flags] = await pool.query(
      `SELECT 
         f.*, 
         u.name AS reporter_name,
         e.title AS expense_title
       FROM expense_flags f
       JOIN users u ON f.user_id = u.id
       JOIN expenses e ON f.expense_id = e.id
       WHERE f.status = 'PENDING'`
    );
    res.json(flags);
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب المصروفات المبلغ عنها' });
  }
});

app.post('/admin/roles', authenticate, hasPermission(PERMISSIONS.MANAGE_ROLES), async (req, res) => {
  const { name, permissions } = req.body;
  
  try {
    const [result] = await pool.query(
      `INSERT INTO roles (name, permissions) 
       VALUES (?, ?)`,
      [name, JSON.stringify(permissions)]
    );
    
    res.status(201).json({ roleId: result.insertId });
  } catch (err) {
    res.status(500).json({ error: 'فشل في إنشاء الدور' });
  }
});

app.get('/admin/users/:id/activity', authenticate, hasPermission(PERMISSIONS.VIEW_USER_ACTIVITY), async (req, res) => {
  try {
    const [activity] = await pool.query(
      `SELECT * FROM logs 
       WHERE user_id = ? 
       ORDER BY created_at DESC
       LIMIT 100`,
      [req.params.id]
    );
    
    res.json(activity);
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب نشاط المستخدم' });
  }
});

app.get('/admin/health', authenticate, hasPermission(PERMISSIONS.VIEW_ADMIN_DASHBOARD), async (req, res) => {
  const checks = {
    database: { status: 'down', responseTime: 0 },
    redis: { status: 'down', responseTime: 0 },
    stripe: { status: 'down', responseTime: 0 }
  };

  const dbStart = Date.now();
  try {
    await pool.query('SELECT 1');
    checks.database = { 
      status: 'up', 
      responseTime: Date.now() - dbStart 
    };
  } catch (e) {}

  const redisStart = Date.now();
  try {
    await redisClient.ping();
    checks.redis = { 
      status: 'up', 
      responseTime: Date.now() - redisStart 
    };
  } catch (e) {}

  const stripeStart = Date.now();
  try {
    await stripe.customers.list({ limit: 1 });
    checks.stripe = { 
      status: 'up', 
      responseTime: Date.now() - stripeStart 
    };
  } catch (e) {}

  const overallStatus = Object.values(checks).every(c => c.status === 'up') 
    ? 'healthy' 
    : 'degraded';

  res.json({
    status: overallStatus,
    checks,
    version: process.env.APP_VERSION,
    uptime: process.uptime()
  });
});

app.get('/admin/logs', authenticate, hasPermission(PERMISSIONS.VIEW_USER_ACTIVITY), async (req, res) => {
  const { page = 1, limit = 50, action, status } = req.query;
  const offset = (page - 1) * limit;

  try {
    let query = 'SELECT * FROM logs WHERE 1=1';
    const params = [];
    
    if (action) {
      query += ' AND action LIKE ?';
      params.push(`%${action}%`);
    }
    
    if (status) {
      query += ' AND status = ?';
      params.push(status);
    }
    
    query += ' ORDER BY created_at DESC LIMIT ? OFFSET ?';
    params.push(parseInt(limit), parseInt(offset));
    
    const [logs] = await pool.query(query, params);
    
    const [total] = await pool.query(
      'SELECT COUNT(*) AS total FROM logs'
    );
    
    res.json({
      logs,
      total: total[0].total,
      page: parseInt(page),
      limit: parseInt(limit)
    });
  } catch (err) {
    res.status(500).json({ error: 'فشل في جلب سجلات النظام' });
  }
});

// =============================================
// وظائف معالجة الطابور
// =============================================
notificationQueue.process(async (job) => {
  const { type, userId, message, referenceId } = job.data;
  
  try {
    await pool.query(
      `INSERT INTO notifications 
       (user_id, type, message, reference_id) 
       VALUES (?, ?, ?, ?)`,
      [userId, type, message, referenceId]
    );
    sendRealTimeNotification(userId, { type, message, referenceId });
  } catch (err) {
    console.error('فشل في معالجة الإشعار:', err);
  }
});

emailQueue.process(async (job) => {
  const { type, to, token, userId } = job.data;
  
  try {
    let subject, text;
    
    switch (type) {
      case 'PASSWORD_RESET':
        subject = 'إعادة تعيين كلمة المرور';
        text = `لإعادة تعيين كلمة المرور، يرجى استخدام الرابط التالي: 
${process.env.CLIENT_URL}/reset-password?token=${token}`;
        break;
        
      case 'WELCOME':
        subject = 'مرحباً بك في نظام متابعة المصروفات';
        text = `شكراً لتسجيلك في نظامنا!`;
        break;
        
      case 'MONTHLY_REPORT':
        subject = 'تقريرك الشهري للمصروفات';
        text = `تم إنشاء تقريرك الشهري بنجاح. يرجى تسجيل الدخول لعرض التفاصيل.`;
        break;
        
      default:
        return;
    }
    
    await transporter.sendMail({
      from: process.env.EMAIL_FROM,
      to,
      subject,
      text
    });
  } catch (err) {
    console.error('فشل في إرسال البريد الإلكتروني:', err);
  }
});

// =============================================
// معالج الأخطاء
// =============================================
app.use((err, req, res, next) => {
  console.error(err.stack);
  logError(err, req);
  res.status(500).json({ error: 'خطأ في الخادم الداخلي' });
});

// =============================================
// بدء تشغيل الخادم
// =============================================
async function startServer() {
  try {
    const conn = await pool.getConnection();
    console.log('✅ تم الاتصال بقاعدة البيانات بنجاح');
    conn.release();
    
    await redisClient.connect();
    console.log('✅ تم الاتصال بـ Redis بنجاح');

    server.listen(port, () => {
      console.log(`🚀 الخادم يعمل على المنفذ ${port}`);
      console.log(`📊 لوحة مراقبة الطوابير: http://localhost:${port}/admin/queues`);
      console.log(`📚 توثيق API: http://localhost:${port}/api-docs`);
      
      setInterval(async () => {
        try {
          await pool.query('SELECT 1');
          await redisClient.ping();
          console.log('✅ تم التحقق من صحة الخدمات بنجاح');
        } catch (err) {
          console.error('❌ فشل في التحقق من صحة الخدمات:', err);
        }
      }, 300000);
    });
  } catch (err) {
    console.error('❌ فشل في بدء تشغيل الخادم:', err);
    process.exit(1);
  }
}

startServer();