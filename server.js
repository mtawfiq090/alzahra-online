const express = require("express");
const { Pool } = require("pg");
const nodemailer = require("nodemailer");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();

app.use(express.json({ limit: "10mb" }));

// CONFIGURATION
const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;

const API_URL = "https://alzahra-online-api.onrender.com";

const ALLOWED_ORIGINS = [
  "https://alzahra-online.onrender.com"
];

// CORS
app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
  }

  res.header("Vary", "Origin");
  res.header(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization"
  );
  res.header(
    "Access-Control-Allow-Methods",
    "GET, POST, OPTIONS"
  );

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});

// DATABASE
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL ? { rejectUnauthorized: false } : false
});

// EMAIL
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.GMAIL_USER,
    pass: process.env.GMAIL_APP_PASSWORD
  }
});

// DATABASE TABLES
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

// HELPERS
function makeToken() {
  return crypto.randomBytes(32).toString("hex");
}

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

// AUTHENTICATION
function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";

    if (!token) {
      return res.status(401).json({ error: "Login required" });
    }

    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({
      error: "Invalid or expired login"
    });
  }
}

// HOME
app.get("/", (req, res) => {
  res.send("ALZAHRA ONLINE API is running");
});

// REGISTER + RESEND VERIFICATION
app.post("/api/register", async (req, res) => {
  let userId = null;
  let isNewUser = false;

  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: "Invalid email" });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "Password must be 8 to 128 characters"
      });
    }

    const existing = await pool.query(
      `SELECT id, verified, verify_expires
       FROM users
       WHERE email = $1`,
      [email]
    );

    if (existing.rowCount > 0) {
      const user = existing.rows[0];

      if (user.verified) {
        return res.status(409).json({
          error: "این ایمیل قبلاً تأیید شده است. وارد شوید."
        });
      }

      // 30-minute cooldown
      const recent = await pool.query(
        `SELECT id
         FROM users
         WHERE id = $1
         AND verify_expires > NOW() + INTERVAL '23 hours 30 minutes'`,
        [user.id]
      );

      if (recent.rowCount > 0) {
        return res.status(429).json({
          error: "لینک تأیید اخیراً ارسال شده است. لطفاً ایمیل خود را بررسی کنید و ۳۰ دقیقه بعد دوباره تلاش کنید."
        });
      }

      // Keep the existing password.
      userId = user.id;

    } else {
      const passwordHash = await bcrypt.hash(password, 12);

      const inserted = await pool.query(
        `INSERT INTO users (email, password, verified)
         VALUES ($1, $2, FALSE)
         RETURNING id`,
        [email, passwordHash]
      );

      userId = inserted.rows[0].id;
      isNewUser = true;
    }

    const token = makeToken();
    const tokenHash = hashToken(token);

    await pool.query(
      `UPDATE users
       SET verify_token = $1,
           verify_expires = NOW() + INTERVAL '24 hours'
       WHERE id = $2 AND verified = FALSE`,
      [tokenHash, userId]
    );

    const link = `${API_URL}/api/verify-email?token=${token}`;

    try {
      await transporter.sendMail({
        from: process.env.GMAIL_USER,
        to: email,
        subject: "تأیید ایمیل ALZAHRA ONLINE",
        html: `
          <div dir="rtl" style="font-family:Arial,sans-serif">
            <h2>به ALZAHRA ONLINE خوش آمدید</h2>
            <p>برای تأیید ایمیل خود روی لینک زیر بزنید:</p>
            <p><a href="${link}">تأیید ایمیل</a></p>
            <p>این لینک تا ۲۴ ساعت اعتبار دارد.</p>
          </div>
        `
      });

    } catch (mailError) {
      console.error("Email sending failed:", mailError);

      // Keep account but invalidate unsent token.
      await pool.query(
        `UPDATE users
         SET verify_token = NULL,
             verify_expires = NULL
         WHERE id = $1 AND verified = FALSE`,
        [userId]
      );

      return res.status(503).json({
        error: "ارسال ایمیل انجام نشد. تنظیمات ایمیل را بررسی کنید و دوباره تلاش کنید."
      });
    }

    return res.status(isNewUser ? 201 : 200).json({
      message: "لینک تأیید ایمیل ارسال شد. صندوق ورودی و پوشه Spam را بررسی کنید."
    });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "این ایمیل قبلاً ثبت شده است. اگر هنوز تأیید نشده، کمی بعد دوباره تلاش کنید."
      });
    }

    console.error("Registration error:", error);

    return res.status(500).json({
      error: "Registration failed"
    });
  }
});

// VERIFY EMAIL
app.get("/api/verify-email", async (req, res) => {
  try {
    const token = String(req.query.token || "");

    if (!/^[a-f0-9]{64}$/.test(token)) {
      return res.status(400).send("لینک نامعتبر است.");
    }

    const result = await pool.query(
      `UPDATE users
       SET verified = TRUE,
           verify_token = NULL,
           verify_expires = NULL
       WHERE verify_token = $1
       AND verify_expires > NOW()
       RETURNING id`,
      [hashToken(token)]
    );

    if (!result.rowCount) {
      return res.status(400).send(
        "لینک تأیید نامعتبر یا منقضی شده است."
      );
    }

    return res.send(
      "ایمیل شما با موفقیت تأیید شد. اکنون می‌توانید وارد شوید."
    );

  } catch (error) {
    console.error("Verification error:", error);
    return res.status(500).send("خطا در تأیید ایمیل.");
  }
});

// LOGIN
app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");

    const result = await pool.query(
      `SELECT id, email, password, verified
       FROM users
       WHERE email = $1`,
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

    const passwordCorrect = await bcrypt.compare(password, user.password);

    if (!passwordCorrect) {
      return res.status(401).json({
        error: "ایمیل یا رمز عبور اشتباه است."
      });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      JWT_SECRET,
      { expiresIn: "7d" }
    );

    return res.json({
      message: "ورود موفق",
      token,
      user: {
        id: user.id,
        email: user.email
      }
    });

  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ error: "Login failed" });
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
       AND verified = TRUE
       RETURNING id`,
      [hashToken(token), email]
    );

    if (result.rowCount) {
      const link = `${API_URL}/api/reset-password?token=${token}`;

      try {
        await transporter.sendMail({
          from: process.env.GMAIL_USER,
          to: email,
          subject: "بازیابی رمز عبور ALZAHRA ONLINE",
          html: `
            <div dir="rtl">
              <h2>بازیابی رمز عبور</h2>
              <p>برای تغییر رمز عبور روی لینک زیر بزنید:</p>
              <a href="${link}">تغییر رمز عبور</a>
              <p>اعتبار لینک یک ساعت است.</p>
            </div>
          `
        });

      } catch (mailError) {
        console.error("Recovery email failed:", mailError);

        await pool.query(
          `UPDATE users
           SET reset_token = NULL,
               reset_expires = NULL
           WHERE id = $1`,
          [result.rows[0].id]
        );

        return res.status(503).json({
          error: "ارسال ایمیل انجام نشد."
        });
      }
    }

    return res.json({
      message: "اگر ایمیل ثبت شده باشد، لینک بازیابی ارسال می‌شود."
    });

  } catch (error) {
    console.error("Forgot password error:", error);
    return res.status(500).json({
      error: "Password recovery failed"
    });
  }
});

// RESET PASSWORD PAGE
app.get("/api/reset-password", (req, res) => {
  const token = String(req.query.token || "");

  if (!/^[a-f0-9]{64}$/.test(token)) {
    return res.status(400).send("لینک نامعتبر است.");
  }

  res.send(`
    <!DOCTYPE html>
    <html lang="fa">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <title>تغییر رمز عبور</title>
    </head>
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
          maxlength="128"
        >

        <br><br>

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

      if (!/^[a-f0-9]{64}$/.test(token)) {
        return res.status(400).send("لینک نامعتبر است.");
      }

      if (password.length < 8 || password.length > 128) {
        return res.status(400).send(
          "رمز باید بین ۸ تا ۱۲۸ حرف باشد."
        );
      }

      const passwordHash = await bcrypt.hash(password, 12);

      const result = await pool.query(
        `UPDATE users
         SET password = $1,
             reset_token = NULL,
             reset_expires = NULL
         WHERE reset_token = $2
         AND reset_expires > NOW()
         RETURNING id`,
        [passwordHash, hashToken(token)]
      );

      if (!result.rowCount) {
        return res.status(400).send(
          "لینک نامعتبر یا منقضی شده است."
        );
      }

      return res.send(
        "رمز عبور با موفقیت تغییر کرد. اکنون می‌توانید وارد شوید."
      );

    } catch (error) {
      console.error("Reset password error:", error);
      return res.status(500).send("خطا در تغییر رمز.");
    }
  }
);

// CURRENT USER
app.get("/api/me", auth, async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, email, verified, created_at
       FROM users
       WHERE id = $1`,
      [req.user.id]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: "User not found" });
    }

    return res.json({ user: result.rows[0] });

  } catch (error) {
    console.error("User error:", error);
    return res.status(500).json({ error: "Could not load user" });
  }
});

// GET LISTINGS
app.get("/api/listings", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT *
       FROM listings
       ORDER BY created_at DESC`
    );

    return res.json(result.rows);

  } catch (error) {
    console.error("Listings error:", error);
    return res.status(500).json({ error: "Could not load listings" });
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

    const cleanTitle = String(title || "").trim();

    if (!cleanTitle || cleanTitle.length > 150) {
      return res.status(400).json({
        error: "عنوان آگهی الزامی است و نباید بیشتر از ۱۵۰ حرف باشد."
      });
    }

    let cleanPrice = null;

    if (price !== undefined && price !== null && price !== "") {
      cleanPrice = Number(price);

      if (!Number.isFinite(cleanPrice) || cleanPrice < 0) {
        return res.status(400).json({ error: "قیمت نامعتبر است." });
      }
    }

    const result = await pool.query(
      `INSERT INTO listings
       (user_id, title, category, price, currency, country, city, description, image_url)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       RETURNING *`,
      [
        req.user.id,
        cleanTitle,
        category || null,
        cleanPrice,
        currency || "IRR",
        country || null,
        city || null,
        description || null,
        image_url || null
      ]
    );

    return res.status(201).json(result.rows[0]);

  } catch (error) {
    console.error("Create listing error:", error);
    return res.status(500).json({ error: "Could not save listing" });
  }
});

// START SERVER
async function start() {
  if (!DATABASE_URL || !JWT_SECRET) {
    throw new Error("DATABASE_URL and JWT_SECRET must be set");
  }

  if (!process.env.GMAIL_USER || !process.env.GMAIL_APP_PASSWORD) {
    throw new Error("GMAIL_USER and GMAIL_APP_PASSWORD must be set");
  }

  await setupDatabase();

  app.listen(PORT, () => {
    console.log("ALZAHRA ONLINE API started on port " + PORT);
  });
}

start().catch(error => {
  console.error("Server startup failed:", error);
  process.exit(1);
});
