const express = require("express");
const { Pool } = require("pg");
const nodemailer = require("nodemailer");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
app.use(express.json({ limit: "10mb" }));

app.use((req, res, next) => {
  res.header("Access-Control-Allow-Origin", "https://bazarak-k355.onrender.com");
  res.header("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const PORT = process.env.PORT || 3000;
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_APP_PASSWORD
  }
});

const JWT_SECRET = process.env.JWT_SECRET;

async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      verified BOOLEAN DEFAULT FALSE,
      verify_token TEXT,
      verify_expires TIMESTAMP,
      reset_token TEXT,
      reset_expires TIMESTAMP,
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS listings (
      id SERIAL PRIMARY KEY,
      user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      category TEXT,
      price NUMERIC,
      currency TEXT DEFAULT 'IRR',
      country TEXT,
      city TEXT,
      description TEXT,
      image_url TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);
}

function makeToken() {
  return crypto.randomBytes(32).toString("hex");
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!token) return res.status(401).json({ error: "Login required" });

    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired login" });
  }
}

app.get("/", (req, res) => {
  res.send("ALZAHRA ONLINE API is running");
});

app.post("/api/register", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
      return res.status(400).json({ error: "Invalid email" });

    if (password.length < 8)
      return res.status(400).json({ error: "Password must be at least 8 characters" });

    const passwordHash = await bcrypt.hash(password, 12);
    const token = makeToken();

    await pool.query(
      `INSERT INTO users (email, password, verify_token, verify_expires)
       VALUES ($1, $2, $3, NOW() + INTERVAL '24 hours')`,
      [email, passwordHash, hashToken(token)]
    );

    const link = `https://alzahra-online-api.onrender.com/api/verify-email?token=${token}`;

    await transporter.sendMail({
      from: process.env.GMAIL_USER,
      to: email,
      subject: "تأیید ایمیل ALZAHRA ONLINE",
      html: `<div dir="rtl"><h2>به ALZAHRA ONLINE خوش آمدید</h2>
      <p>برای تأیید ایمیل خود روی لینک زیر بزنید:</p>
      <a href="${link}">تأیید ایمیل</a>
      <p>این لینک تا ۲۴ ساعت اعتبار دارد.</p></div>`
    });

    res.json({ message: "ثبت‌نام انجام شد. ایمیل خود را بررسی کنید." });
  } catch (error) {
    if (error.code === "23505")
      return res.status(409).json({ error: "این ایمیل قبلاً ثبت شده است." });

    console.error(error);
    res.status(500).json({ error: "Registration failed" });
  }
});

app.get("/api/verify-email", async (req, res) => {
  try {
    const token = String(req.query.token || "");
    if (!token) return res.status(400).send("لینک نامعتبر است.");

    const result = await pool.query(
      `UPDATE users SET verified = TRUE, verify_token = NULL, verify_expires = NULL
       WHERE verify_token = $1 AND verify_expires > NOW()
       RETURNING id`,
      [hashToken(token)]
    );

    if (!result.rowCount)
      return res.status(400).send("لینک تأیید نامعتبر یا منقضی شده است.");

    res.send("ایمیل شما با موفقیت تأیید شد. اکنون می‌توانید وارد شوید.");
  } catch (error) {
    console.error(error);
    res.status(500).send("خطا در تأیید ایمیل.");
  }
});

app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT id, email, password, verified FROM users WHERE email = $1",
      [email]
    );

    if (!result.rowCount)
      return res.status(401).json({ error: "ایمیل یا رمز عبور اشتباه است." });

    const user = result.rows[0];
    if (!user.verified)
      return res.status(403).json({ error: "ابتدا ایمیل خود را تأیید کنید." });

    if (!(await bcrypt.compare(password, user.password)))
      return res.status(401).json({ error: "ایمیل یا رمز عبور اشتباه است." });

    const token = jwt.sign(
      { id: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      message: "ورود موفق",
      token,
      user: { id: user.id, email: user.email }
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Login failed" });
  }
});

app.post("/api/forgot-password", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().to
