const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();
app.use(express.json({ limit: "10mb" }));

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;
const RESEND_API_KEY = process.env.RESEND_API_KEY;
const API_URL = "https://alzahra-online-api.onrender.com";
const RESEND_FROM = "ALZAHRA ONLINE <onboarding@resend.dev>";

const ALLOWED_ORIGINS = [
  "https://alzahra-online.onrender.com",
  "https://admin-alzahra-online.onrender.com"
];

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
  }
  res.header("Vary", "Origin");
  res.header("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL ? { rejectUnauthorized: false } : false
});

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

    ALTER TABLE users
    ADD COLUMN IF NOT EXISTS verify_code_sent_at TIMESTAMP;

    CREATE TABLE IF NOT EXISTS wallet_accounts (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      currency TEXT NOT NULL CHECK (currency IN ('IRT','AFN','EUR','USD')),
      balance NUMERIC(20,2) NOT NULL DEFAULT 0 CHECK (balance >= 0),
      created_at TIMESTAMP DEFAULT NOW(),
      updated_at TIMESTAMP DEFAULT NOW(),
      UNIQUE(user_id, currency)
    );

    CREATE TABLE IF NOT EXISTS wallet_transactions (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      related_user_id INTEGER REFERENCES users(id),
      type TEXT NOT NULL,
      amount NUMERIC(20,2) NOT NULL CHECK (amount > 0),
      currency TEXT NOT NULL CHECK (currency IN ('IRT','AFN','EUR','USD')),
      description TEXT,
      created_at TIMESTAMP DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS wallet_requests (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      type TEXT NOT NULL CHECK (type IN ('deposit','withdrawal')),
      amount NUMERIC(20,2) NOT NULL CHECK (amount > 0),
      currency TEXT NOT NULL CHECK (currency IN ('IRT','AFN','EUR','USD')),
      details TEXT,
      status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','approved','rejected')),
      created_at TIMESTAMP DEFAULT NOW()
    );
  `);
}
function hashValue(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function makeCode() {
  return String(crypto.randomInt(100000, 1000000));
}

function makeToken() {
  return crypto.randomBytes(32).toString("hex");
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

async function sendEmail({ to, subject, html }) {
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      "Authorization": `Bearer ${RESEND_API_KEY}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ from: RESEND_FROM, to: [to], subject, html })
  });

  const result = await response.json().catch(() => ({}));

  if (!response.ok) {
    console.error("Resend API error:", response.status, result);
    throw new Error("Email delivery failed");
  }

  return result;
}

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
    return res.status(401).json({ error: "Invalid or expired login" });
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

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: "ایمیل معتبر وارد کنید." });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "رمز عبور باید بین ۸ تا ۱۲۸ حرف باشد."
      });
    }

    let user;

    const existing = await pool.query(
      "SELECT id, password, verified, verify_code_sent_at FROM users WHERE email = $1",
      [email]
    );

    if (existing.rowCount) {
      user = existing.rows[0];

      if (user.verified) {
        return res.status(409).json({
          error: "این ایمیل قبلاً تأیید شده است. وارد شوید."
        });
      }

      const passwordMatches = await bcrypt.compare(password, user.password);

      if (!passwordMatches) {
        return res.status(409).json({
          error: "برای این ایمیل ثبت‌نام ناتمام وجود دارد؛ با همان رمز قبلی ادامه دهید."
        });
      }

      if (
        user.verify_code_sent_at &&
        Date.now() - new Date(user.verify_code_sent_at).getTime() < 60000
      ) {
        return res.status(429).json({
          error: "کد اخیراً ارسال شده است. یک دقیقه دیگر دوباره تلاش کنید."
        });
      }

    } else {
      const passwordHash = await bcrypt.hash(password, 12);

      const inserted = await pool.query(
        `INSERT INTO users (email, password, verified)
         VALUES ($1, $2, FALSE) RETURNING id`,
        [email, passwordHash]
      );

      user = { id: inserted.rows[0].id };
    }

    const code = makeCode();

    await pool.query(
      `UPDATE users
       SET verify_token = $1,
           verify_expires = NOW() + INTERVAL '10 minutes',
           verify_code_sent_at = NOW()
       WHERE id = $2 AND verified = FALSE`,
      [hashValue(code), user.id]
    );

    try {
      await sendEmail({
        to: email,
        subject: "کد تأیید ALZAHRA ONLINE",
        html: `
          <div dir="rtl" style="font-family:Tahoma,Arial,sans-serif;max-width:520px;margin:auto">
            <h2>به ALZAHRA ONLINE خوش آمدید</h2>
            <p>کد تأیید ایمیل شما:</p>
            <div style="font-size:32px;font-weight:bold;letter-spacing:8px;background:#f3effb;padding:18px;text-align:center;border-radius:10px">
              ${code}
            </div>
            <p>این کد تا ۱۰ دقیقه اعتبار دارد.</p>
            <p>آن را در اختیار دیگران قرار ندهید.</p>
          </div>`
      });

    } catch (mailError) {
      console.error("Registration email failed:", mailError.message);

      await pool.query(
        `UPDATE users
         SET verify_token = NULL,
             verify_expires = NULL,
             verify_code_sent_at = NULL
         WHERE id = $1 AND verified = FALSE`,
        [user.id]
      );

      return res.status(503).json({
        error: "ارسال ایمیل انجام نشد. اگر از onboarding@resend.dev استفاده می‌کنید، فقط ایمیل ثبت‌شده در حساب Resend مجاز است."
      });
    }

    return res.status(existing.rowCount ? 200 : 201).json({
      message: "کد ۶ رقمی به ایمیل شما ارسال شد. پوشه Spam را هم بررسی کنید."
    });

  } catch (error) {
    console.error("Registration error:", error);
    return res.status(500).json({ error: "خطا در ثبت‌نام." });
  }
});

// VERIFY CODE
app.post("/api/verify-code", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const code = String(req.body.code || "").trim();

    if (!isValidEmail(email) || !/^\d{6}$/.test(code)) {
      return res.status(400).json({
        error: "ایمیل و کد ۶ رقمی معتبر وارد کنید."
      });
    }

    const result = await pool.query(
      `UPDATE users
       SET verified = TRUE,
           verify_token = NULL,
           verify_expires = NULL,
           verify_code_sent_at = NULL
       WHERE email = $1
         AND verified = FALSE
         AND verify_token = $2
         AND verify_expires > NOW()
       RETURNING id, email`,
      [email, hashValue(code)]
    );

    if (!result.rowCount) {
      return res.status(400).json({
        error: "کد نادرست یا منقضی شده است. کد تازه درخواست کنید."
      });
    }

    return res.json({
      message: "ایمیل با موفقیت تأیید شد. اکنون وارد حساب شوید."
    });

  } catch (error) {
    console.error("Code verification error:", error);
    return res.status(500).json({ error: "خطا در تأیید کد." });
  }
});

// RESEND CODE
app.post("/api/resend-code", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: "ایمیل معتبر وارد کنید." });
    }

    const found = await pool.query(
      "SELECT id, verified, verify_code_sent_at FROM users WHERE email = $1",
      [email]
    );

    if (!found.rowCount || found.rows[0].verified) {
      return res.status(404).json({
        error: "حساب تأییدنشده‌ای با این ایمیل پیدا نشد."
      });
    }

    const user = found.rows[0];

    if (
      user.verify_code_sent_at &&
      Date.now() - new Date(user.verify_code_sent_at).getTime() < 60000
    ) {
      return res.status(429).json({
        error: "برای ارسال دوباره کد، یک دقیقه صبر کنید."
      });
    }

    const code = makeCode();

    await pool.query(
      `UPDATE users
       SET verify_token = $1,
           verify_expires = NOW() + INTERVAL '10 minutes',
           verify_code_sent_at = NOW()
       WHERE id = $2`,
      [hashValue(code), user.id]
    );

    try {
      await sendEmail({
        to: email,
        subject: "کد جدید تأیید ALZAHRA ONLINE",
        html: `
          <div dir="rtl" style="font-family:Tahoma,Arial,sans-serif">
            <h2>کد تأیید جدید شما</h2>
            <div style="font-size:32px;font-weight:bold;letter-spacing:8px">
              ${code}
            </div>
            <p>این کد تا ۱۰ دقیقه اعتبار دارد.</p>
          </div>`
      });

    } catch (mailError) {
      console.error("Resend verification email failed:", mailError.message);

      await pool.query(
        `UPDATE users
         SET verify_token = NULL,
             verify_expires = NULL,
             verify_code_sent_at = NULL
         WHERE id = $1`,
        [user.id]
      );

      return res.status(503).json({
        error: "ارسال ایمیل انجام نشد. تنظیمات Resend را بررسی کنید."
      });
    }

    return res.json({ message: "کد تأیید جدید ارسال شد." });

  } catch (error) {
    console.error("Resend code error:", error);
    return res.status(500).json({ error: "خطا در ارسال دوباره کد." });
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
        error: "ابتدا ایمیل خود را با کد ۶ رقمی تأیید کنید."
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
      user: { id: user.id, email: user.email }
    });

  } catch (error) {
    console.error("Login error:", error);
    return res.status(500).json({ error: "خطا در ورود." });
  }
});

// FORGOT PASSWORD
app.post("/api/forgot-password", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();

    if (!isValidEmail(email)) {
      return res.status(400).json({ error: "ایمیل معتبر وارد کنید." });
    }

    const token = makeToken();

    const result = await pool.query(
      `UPDATE users
       SET reset_token = $1,
           reset_expires = NOW() + INTERVAL '1 hour'
       WHERE email = $2 AND verified = TRUE
       RETURNING id`,
      [hashValue(token), email]
    );

    if (result.rowCount) {
      const link = `${API_URL}/api/reset-password?token=${token}`;

      try {
        await sendEmail({
          to: email,
          subject: "بازیابی رمز عبور ALZAHRA ONLINE",
          html: `
            <div dir="rtl" style="font-family:Tahoma,Arial,sans-serif">
              <h2>بازیابی رمز عبور</h2>
              <p>برای تغییر رمز عبور روی لینک زیر بزنید:</p>
              <p><a href="${link}">تغییر رمز عبور</a></p>
              <p>اعتبار لینک یک ساعت است.</p>
            </div>`
        });

      } catch (mailError) {
        console.error("Password recovery email failed:", mailError.message);

        await pool.query(
          "UPDATE users SET reset_token = NULL, reset_expires = NULL WHERE id = $1",
          [result.rows[0].id]
        );

        return res.status(503).json({
          error: "ارسال ایمیل بازیابی انجام نشد."
        });
      }
    }

    return res.json({
      message: "اگر ایمیل تأییدشده باشد، لینک بازیابی ارسال می‌شود."
    });

  } catch (error) {
    console.error("Forgot password error:", error);
    return res.status(500).json({ error: "خطا در بازیابی رمز عبور." });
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
    <body dir="rtl" style="font-family:Tahoma,sans-serif;padding:30px">
      <h2>تغییر رمز عبور</h2>
      <form method="POST" action="/api/reset-password">
        <input type="hidden" name="token" value="${token}">
        <input type="password" name="password"
          placeholder="رمز جدید، حداقل ۸ حرف"
          required minlength="8" maxlength="128">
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
        return res.status(400).send("رمز باید بین ۸ تا ۱۲۸ حرف باشد.");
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
        [passwordHash, hashValue(token)]
      );

      if (!result.rowCount) {
        return res.status(400).send("لینک نامعتبر یا منقضی شده است.");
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
      "SELECT id, email, verified, created_at FROM users WHERE id = $1",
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
      "SELECT * FROM listings ORDER BY created_at DESC"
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
// WALLET: GET BALANCES AND HISTORY
app.get("/api/wallet", auth, async (req, res) => {
  try {
    const userId = req.user.id;

    const currencies = ["IRT", "AFN", "EUR", "USD"];

    for (const currency of currencies) {
      await pool.query(
        `INSERT INTO wallet_accounts (user_id, currency)
         VALUES ($1, $2)
         ON CONFLICT (user_id, currency) DO NOTHING`,
        [userId, currency]
      );
    }

    const accounts = await pool.query(
      `SELECT currency, balance, created_at, updated_at
       FROM wallet_accounts
       WHERE user_id = $1
       ORDER BY currency`,
      [userId]
    );

    const transactions = await pool.query(
      `SELECT id, type, amount, currency, description, created_at
       FROM wallet_transactions
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 50`,
      [userId]
    );

    const requests = await pool.query(
      `SELECT id, type, amount, currency, details, status, created_at
       FROM wallet_requests
       WHERE user_id = $1
       ORDER BY created_at DESC
       LIMIT 30`,
      [userId]
    );

    return res.json({
      accounts: accounts.rows,
      transactions: transactions.rows,
      requests: requests.rows
    });

  } catch (error) {
    console.error("Wallet error:", error);
    return res.status(500).json({
      error: "Could not load wallet"
    });
  }
});


// WALLET: DEPOSIT AND WITHDRAWAL REQUESTS
app.post("/api/wallet/transfer", auth, async (req, res) => {
  let client;

  try {
    client = await pool.connect();
    const userId = req.user.id;

    const type = String(req.body.type || "");
    const currency = String(req.body.currency || "");
    const amount = Number(req.body.amount);
    const details = String(req.body.details || "").trim();

    if (!["deposit", "withdrawal"].includes(type)) {
      return res.status(400).json({
        error: "Invalid request type"
      });
    }

    if (!["IRT", "AFN", "EUR", "USD"].includes(currency)) {
      return res.status(400).json({
        error: "Invalid currency"
      });
    }

    if (
      !Number.isFinite(amount) ||
      amount <= 0 ||
      !/^\d+(\.\d{1,2})?$/.test(String(req.body.amount))
    ) {
      return res.status(400).json({
        error: "Invalid amount"
      });
    }

    if (details.length > 500) {
      return res.status(400).json({
        error: "Details are too long"
      });
    }

    const result = await pool.query(
      `INSERT INTO wallet_requests
       (user_id, type, amount, currency, details)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING id, type, amount, currency, details, status, created_at`,
      [userId, type, amount, currency, details || null]
    );

    return res.status(201).json({
      message: "Wallet request submitted. Waiting for administrator approval.",
      request: result.rows[0]
    });

    } catch (error) {
    if (client) {
      await client.query("ROLLBACK").catch(() => {});
    }

    console.error("Wallet transfer error:", error);

    return res.status(500).json({
      error: "انتقال وجه انجام نشد."
    });

  } finally {
    if (client) client.release();
  }
});
// WALLET: TRANSFER BETWEEN USERS
app.post("/api/wallet/transfer", auth, async (req, res) => {
  const client = await pool.connect();

  try {
    const senderId = Number(req.user.id);
    const receiverEmail = String(req.body.receiverEmail || "")
      .trim()
      .toLowerCase();

    const currency = String(req.body.currency || "");
    const amount = String(req.body.amount || "").trim();

    if (!isValidEmail(receiverEmail)) {
      return res.status(400).json({
        error: "ایمیل گیرنده معتبر نیست."
      });
    }

    if (!["IRT", "AFN", "EUR", "USD"].includes(currency)) {
      return res.status(400).json({
        error: "واحد پول معتبر نیست."
      });
    }

    if (!/^\d+(\.\d{1,2})?$/.test(amount) || Number(amount) <= 0) {
      return res.status(400).json({
        error: "مبلغ انتقال معتبر نیست."
      });
    }

    await client.query("BEGIN");

    const receiverResult = await client.query(
      `SELECT id, email
       FROM users
       WHERE email = $1 AND verified = TRUE`,
      [receiverEmail]
    );

    if (!receiverResult.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({
        error: "حساب تأییدشده گیرنده پیدا نشد."
      });
    }

    const receiverId = Number(receiverResult.rows[0].id);

    if (senderId === receiverId) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        error: "نمی‌توانید به خودتان پول انتقال دهید."
      });
    }

    await client.query(
      `INSERT INTO wallet_accounts (user_id, currency)
       VALUES ($1, $3), ($2, $3)
       ON CONFLICT (user_id, currency) DO NOTHING`,
      [senderId, receiverId, currency]
    );

    const accounts = await client.query(
      `SELECT user_id, balance
       FROM wallet_accounts
       WHERE currency = $1
         AND user_id IN ($2, $3)
       ORDER BY user_id
       FOR UPDATE`,
      [currency, senderId, receiverId]
    );

    if (accounts.rowCount !== 2) {
      throw new Error("Wallet accounts not found");
    }

    const senderAccount = accounts.rows.find(
      row => Number(row.user_id) === senderId
    );

    if (!senderAccount ||
        Number(senderAccount.balance) < Number(amount)) {
      await client.query("ROLLBACK");
      return res.status(400).json({
        error: "موجودی کیف پول کافی نیست."
      });
    }

    await client.query(
      `UPDATE wallet_accounts
       SET balance = balance - $1,
           updated_at = NOW()
       WHERE user_id = $2 AND currency = $3`,
      [amount, senderId, currency]
    );

    await client.query(
      `UPDATE wallet_accounts
       SET balance = balance + $1,
           updated_at = NOW()
       WHERE user_id = $2 AND currency = $3`,
      [amount, receiverId, currency]
    );

    await client.query(
      `INSERT INTO wallet_transactions
       (user_id, related_user_id, type, amount, currency, description)
       VALUES
       ($1, $2, 'transfer_out', $3, $4, $5),
       ($2, $1, 'transfer_in', $3, $4, $6)`,
      [
        senderId,
        receiverId,
        amount,
        currency,
        "انتقال وجه به " + receiverEmail,
        "دریافت وجه از " + req.user.email
      ]
    );

    await client.query("COMMIT");

    return res.json({
      message: "انتقال وجه با موفقیت انجام شد."
    });

  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    console.error("Wallet transfer error:", error);

    return res.status(500).json({
      error: "انتقال وجه انجام نشد."
    });

  } finally {
    client.release();
  }
});
// START SERVER
async function start() {
  if (!DATABASE_URL || !JWT_SECRET || !RESEND_API_KEY) {
    throw new Error(
      "DATABASE_URL, JWT_SECRET and RESEND_API_KEY must be set"
    );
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
