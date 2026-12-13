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
    const token = header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

    if (!token) {
      return res.status(401).json({ error: "Login required" });
    }

    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid or expired login" });
  }
}

app.get("/", (req, res) => {
  res.send("ALZAHRA ONLINE API is running");
});

// REGISTER
app.post("/api/register", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: "Invalid email" });
    }

    if (password.length < 8) {
      return res.status(400).json({
        error: "Password must be at least 8 characters"
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const token = makeToken();

    await pool.query(
      `INSERT INTO users (email, password, verify_token, verify_expires)
       VALUES ($1, $2, $3, NOW() + INTERVAL '24 hours')`,
      [email, passwordHash, hashToken(token)]
    );

    const link =
      `https://alzahra-online-api.onrender.com/api/verify-email?token=${token}`;

    await transporter.sendMail({
      from: process.env.GMAIL_USER,
      to: email,
      subject: "تأیید ایمیل ALZAHRA ONLINE",
      html: `<div dir="rtl">
        <h2>به ALZAHRA ONLINE خوش آمدید</h2>
        <p>برای تأیید ایمیل خود روی لینک زیر بزنید:</p>
        <a href="${link}">تأیید ایمیل</a>
        <p>این لینک تا ۲۴ ساعت اعتبار دارد.</p>
      </div>`
    });

    res.json({
      message: "ثبت‌نام انجام شد. ایمیل خود را بررسی کنید."
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "این ایمیل قبلاً ثبت شده است."
      });
    }

    console.error(error);
    res.status(500).json({ error: "Registration failed" });
  }
});

// VERIFY EMAIL
app.get("/api/verify-email", async (req, res) => {
  try {
    const token = String(req.query.token || "");

    if (!token) {
      return res.status(400).send("لینک نامعتبر است.");
    }

    const result = await pool.query(
      `UPDATE users
       SET verified = TRUE,
           verify_token = NULL,
           verify_expires = NULL
       WHERE verify_token = $1 AND verify_expires > NOW()
       RETURNING id`,
      [hashToken(token)]
    );

    if (!result.rowCount) {
      return res.status(400).send(
        "لینک تأیید نامعتبر یا منقضی شده است."
      );
    }

    res.send(
      "ایمیل شما با موفقیت تأیید شد. اکنون می‌توانید وارد شوید."
    );

  } catch (error) {
    console.error(error);
    res.status(500).send("خطا در تأیید ایمیل.");
  }
});

// LOGIN
app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const result = await pool.query(
      "SELECT id, email, password, verified FROM users WHERE email = $1",
      [email]
    );

    if (!result.rowCount) {
      return res.status(401).json({
        error: "ایمیل یا رمز عبور اشتباه است."
      });
    }

    const user = result.rows[0];

    if (!user.verified) {
      return res.status(403).json({
        error: "ابتدا ایمیل خود را تأیید کنید."
      });
    }

    if (!(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({
        error: "ایمیل یا رمز عبور اشتباه است."
      });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    res.json({
      message: "ورود موفق",
      token,
      user: {
        id: user.id,
        email: user.email
      }
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Login failed" });
  }
});

// FORGOT PASSWORD
app.post("/api/forgot-password", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const token = makeToken();

    const result = await pool.query(
      `UPDATE users
       SET reset_token = $1,
           reset_expires = NOW() + INTERVAL '1 hour'
       WHERE email = $2
       RETURNING id`,
      [hashToken(token), email]
    );

    if (result.rowCount) {
      const link =
        `https://alzahra-online-api.onrender.com/api/reset-password?token=${token}`;

      await transporter.sendMail({
        from: process.env.GMAIL_USER,
        to: email,
        subject: "بازیابی رمز عبور ALZAHRA ONLINE",
        html: `<div dir="rtl">
          <p>برای تغییر رمز عبور روی لینک زیر بزنید:</p>
          <a href="${link}">تغییر رمز عبور</a>
          <p>اعتبار لینک یک ساعت است.</p>
        </div>`
      });
    }

    res.json({
      message: "اگر ایمیل ثبت شده باشد، لینک بازیابی ارسال می‌شود."
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Password recovery failed"
    });
  }
});

// RESET PASSWORD PAGE
app.get("/api/reset-password", (req, res) => {
  const token = String(req.query.token || "")
    .replace(/[^a-f0-9]/g, "");

  res.send(`
    <html lang="fa">
    <meta charset="UTF-8">
    <body dir="rtl" style="font-family:sans-serif;padding:30px">
      <h2>تغییر رمز عبور</h2>
      <form method="POST" action="/api/reset-password">
        <input type="hidden" name="token" value="${token}">
        <input
          type="password"
          name="password"
          placeholder="رمز جدید، حداقل ۸ حرف"
          required
          minlength="8"
        >
        <button type="submit">ذخیره رمز جدید</button>
      </form>
    </body>
    </html>
  `);
});

// RESET PASSWORD
app.post(
  "/api/reset-password",
  express.urlencoded({ extended: false }),
  async (req, res) => {
    try {
      const token = String(req.body.token || "");
      const password = String(req.body.password || "");

      if (password.length < 8) {
        return res.status(400).send(
          "رمز باید حداقل ۸ حرف باشد."
        );
      }

      const passwordHash = await bcrypt.hash(password, 12);

      const result = await pool.query(
        `UPDATE users
         SET password = $1,
             reset_token = NULL,
             reset_expires = NULL
         WHERE reset_token = $2 AND reset_expires > NOW()
         RETURNING id`,
        [passwordHash, hashToken(token)]
      );

      if (!result.rowCount) {
        return res.status(400).send(
          "لینک نامعتبر یا منقضی شده است."
        );
      }

      res.send(
        "رمز عبور با موفقیت تغییر کرد. اکنون می‌توانید وارد شوید."
      );

    } catch (error) {
      console.error(error);
      res.status(500).send("خطا در تغییر رمز.");
    }
  }
);

// CURRENT USER
app.get("/api/me", auth, async (req, res) => {
  res.json({ user: req.user });
});

// GET LISTINGS
app.get("/api/listings", async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM listings ORDER BY created_at DESC"
    );

    res.json(result.rows);

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not load listings"
    });
  }
});

// CREATE LISTING
app.post("/api/listings", auth, async (req, res) => {
  try {
    const {
      title,
      category,
      price,
      currency,
      country,
      city,
      description,
      image_url
    } = req.body;

    if (!title || !String(title).trim()) {
      return res.status(400).json({
        error: "عنوان آگهی الزامی است."
      });
    }

    const result = await pool.query(
      `INSERT INTO listings
       (user_id, title, category, price, currency,
        country, city, description, image_url)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       RETURNING *`,
      [
        req.user.id,
        title,
        category || null,
        price || null,
        currency || "IRR",
        country || null,
        city || null,
        description || null,
        image_url || null
      ]
    );

    res.status(201).json(result.rows[0]);

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not save listing"
    });
  }
});

// START SERVER
async function start() {
  if (!process.env.DATABASE_URL || !JWT_SECRET) {
    throw new Error(
      "DATABASE_URL and JWT_SECRET must be set"
    );
  }

  await setupDatabase();

  app.listen(PORT, () => {
    console.log("ALZAHRA ONLINE API started");
  });
}

start().catch(error => {
  console.error("Server startup failed:", error);
  process.exit(1);
});
