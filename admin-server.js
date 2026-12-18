const express = require("express");
const { Pool } = require("pg");
const jwt = require("jsonwebtoken");

const app = express();

const PORT = process.env.PORT || 3000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET;

const ADMIN_EMAIL = String(process.env.ADMIN_EMAIL || "")
  .trim()
  .toLowerCase();

// CORS CONFIGURATION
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
  res.header(
    "Access-Control-Allow-Headers",
    "Content-Type, Authorization"
  );
  res.header(
    "Access-Control-Allow-Methods",
    "GET, POST, PATCH, DELETE, OPTIONS"
  );

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});

app.use(express.json({ limit: "10mb" }));

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL
    ? { rejectUnauthorized: false }
    : false
});

// AUTHENTICATION
function auth(req, res, next) {
  try {
    const header = req.headers.authorization || "";

    const token = header.startsWith("Bearer ")
      ? header.slice(7)
      : "";

    if (!token) {
      return res.status(401).json({
        error: "ورود الزامی است"
      });
    }

    req.user = jwt.verify(token, JWT_SECRET);
    next();

  } catch (error) {
    return res.status(401).json({
      error: "توکن نامعتبر یا منقضی شده است"
    });
  }
}

// ADMIN ACCESS
async function adminOnly(req, res, next) {
  try {
    if (!ADMIN_EMAIL) {
      return res.status(503).json({
        error: "Admin email is not configured."
      });
    }

    const result = await pool.query(
      `SELECT id, email, verified
       FROM users
       WHERE id = $1
       LIMIT 1`,
      [req.user.id]
    );

    if (!result.rowCount) {
      return res.status(403).json({
        error: "Admin account not found."
      });
    }

    const user = result.rows[0];

    if (
      String(user.email).toLowerCase() !== ADMIN_EMAIL ||
      user.email.toLowerCase() !==
        String(req.user.email).toLowerCase() ||
      user.verified !== true
    ) {
      return res.status(403).json({
        error: "Admin access denied."
      });
    }

    req.admin = {
      id: user.id,
      email: user.email
    };

    next();

  } catch (error) {
    console.error("Admin security error:", error);

    return res.status(500).json({
      error: "Admin security error."
    });
  }
}

// HOME
app.get("/", (req, res) => {
  res.send("ALZAHRA ADMIN API is running");
});

// ADMIN ROUTES
app.use("/api/admin", auth, adminOnly);

// ADMIN PROFILE
app.get("/api/admin/me", (req, res) => {
  res.json({
    user: req.admin
  });
});

// DASHBOARD STATISTICS
app.get("/api/admin/stats", async (req, res) => {
  try {
    const [users, listings, todayListings] = await Promise.all([
      pool.query("SELECT COUNT(*)::int AS count FROM users"),
      pool.query("SELECT COUNT(*)::int AS count FROM listings"),
      pool.query(
        `SELECT COUNT(*)::int AS count
         FROM listings
         WHERE created_at >= CURRENT_DATE`
      )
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
    const result = await pool.query(
      `SELECT id, email, verified, created_at
       FROM users
       ORDER BY created_at DESC
       LIMIT 500`
    );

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
    const result = await pool.query(
      `SELECT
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
       LIMIT 500`
    );

    res.json(result.rows);

  } catch (error) {
    console.error(error);

    res.status(500).json({
      error: "Could not load listings."
    });
  }
});

// START SERVER
async function start() {
  if (!DATABASE_URL || !JWT_SECRET || !ADMIN_EMAIL) {
    throw new Error(
      "DATABASE_URL, JWT_SECRET and ADMIN_EMAIL must be configured."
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
