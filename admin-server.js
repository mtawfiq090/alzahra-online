const express = require("express");
const { Pool } = require("pg");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");

const app = express();

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;

const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "")
  .trim()
  .toLowerCase();

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";

const ALLOWED_ORIGINS = [
  "https://admin-alzahra-online.onrender.com",
  "https://alzahra-online.onrender.com"
];

app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin && ALLOWED_ORIGINS.includes(origin)) {
    res.header("Access-Control-Allow-Origin", origin);
  }

  res.header("Vary", "Origin");
  res.header("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});

app.use(express.json({ limit: "10mb" }));

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL ? { rejectUnauthorized: false } : false
});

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
    return res.status(401).json({
      error: "Invalid or expired login"
    });
  }
}

function adminOnly(req, res, next) {
  if (
    req.user.role !== "admin" ||
    String(req.user.email || "").toLowerCase() !== ADMIN_EMAIL
  ) {
    return res.status(403).json({
      error: "Admin access denied."
    });
  }

  req.admin = {
    email: ADMIN_EMAIL,
    role: "admin"
  };

  next();
}

app.get("/", (req, res) => {
  res.send("ALZAHRA ADMIN API is running");
});

// ADMIN LOGIN
app.post("/api/admin/login", (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim()
      .toLowerCase();

    const password = String(req.body.password || "");

    const expected = Buffer.from(ADMIN_PASSWORD);
    const received = Buffer.from(password);

    const passwordCorrect =
      expected.length > 0 &&
      expected.length === received.length &&
      crypto.timingSafeEqual(expected, received);

    if (email !== ADMIN_EMAIL || !passwordCorrect) {
      return res.status(401).json({
        error: "ایمیل یا رمز مدیر اشتباه است."
      });
    }

    const token = jwt.sign(
      {
        email: ADMIN_EMAIL,
        role: "admin"
      },
      JWT_SECRET,
      { expiresIn: "12h" }
    );

    return res.json({
      message: "Admin login successful",
      token,
      user: {
        email: ADMIN_EMAIL
      }
    });

  } catch (error) {
    console.error("Admin login error:", error);

    return res.status(500).json({
      error: "Admin login failed."
    });
  }
});

// PROTECT ADMIN ROUTES
app.use("/api/admin", auth, adminOnly);

// ADMIN PROFILE
app.get("/api/admin/me", (req, res) => {
  res.json({ user: req.admin });
});

// DASHBOARD
app.get("/api/admin/stats", async (req, res) => {
  try {
    const [users, listings, todayListings] = await Promise.all([
      pool.query("SELECT COUNT(*)::int AS count FROM users"),
      pool.query("SELECT COUNT(*)::int AS count FROM listings"),
      pool.query(`
        SELECT COUNT(*)::int AS count
        FROM listings
        WHERE created_at >= CURRENT_DATE
      `)
    ]);

    res.json({
      users: users.rows[0].count,
      listings: listings.rows[0].count,
      todayListings: todayListings.rows[0].count
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not load statistics."
    });
  }
});

// USERS
app.get("/api/admin/users", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT id, email, verified, created_at
      FROM users
      ORDER BY created_at DESC
      LIMIT 500
    `);

    res.json(result.rows);

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not load users."
    });
  }
});

// LISTINGS
app.get("/api/admin/listings", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        l.id,
        l.title,
        l.category,
        l.price,
        l.currency,
        l.country,
        l.city,
        l.created_at,
        u.email
      FROM listings l
      LEFT JOIN users u ON u.id = l.user_id
      ORDER BY l.created_at DESC
      LIMIT 500
    `);

    res.json(result.rows);

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Could not load listings."
    });
  }
});

async function start() {
  if (!DATABASE_URL || !JWT_SECRET ||
      !ADMIN_EMAIL || !ADMIN_PASSWORD) {
    throw new Error(
      "DATABASE_URL, JWT_SECRET, ADMIN_EMAIL and ADMIN_PASSWORD must be configured."
    );
  }

  await pool.query("SELECT 1");

  app.listen(PORT, () => {
    console.log("ALZAHRA ADMIN API started on port " + PORT);
  });
}

start().catch(error => {
  console.error("Admin server startup failed:", error);
  process.exit(1);
});
