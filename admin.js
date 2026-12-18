// ALZAHRA ONLINE - Admin API Module
// Separate admin module - not connected to server.js yet.

// Required environment variable:
// ADMIN_EMAIL=m.tawfiq090@gmail.com

// Later integration in server.js:
// const { createAdminRouter } = require("./admin");
// app.use("/api/admin", createAdminRouter({ pool, auth }));

const express = require("express");

function createAdminRouter({ pool, auth }) {

    if (!pool || typeof pool.query !== "function") {
        throw new Error("PostgreSQL pool is required.");
    }

    if (typeof auth !== "function") {
        throw new Error("Authentication middleware is required.");
    }

    const router = express.Router();

    // ADMIN SECURITY
    async function adminOnly(req, res, next) {

        try {

            const adminEmail = String(
                process.env.ADMIN_EMAIL || ""
            ).trim().toLowerCase();

            if (!adminEmail) {
                return res.status(503).json({
                    error: "Admin email is not configured."
                });
            }

            const userId = req.user && req.user.id;

            const tokenEmail = String(
                (req.user && req.user.email) || ""
            ).trim().toLowerCase();

            if (!userId || tokenEmail !== adminEmail) {
                return res.status(403).json({
                    error: "Admin access denied."
                });
            }

            // Verify admin account directly in database
            const result = await pool.query(
                `SELECT id, email, verified
                 FROM users
                 WHERE id = $1
                 LIMIT 1`,
                [userId]
            );

            if (!result.rowCount) {
                return res.status(403).json({
                    error: "Admin account not found."
                });
            }

            const user = result.rows[0];

            const databaseEmail = String(
                user.email || ""
            ).trim().toLowerCase();

            if (
                databaseEmail !== adminEmail ||
                user.verified !== true
            ) {
                return res.status(403).json({
                    error: "Admin account is not verified."
                });
            }

            req.admin = {
                id: user.id,
                email: user.email
            };

            next();

        } catch (error) {

            console.error("Admin security error:", error);

            res.status(500).json({
                error: "Admin security error."
            });

        }
    }

    // All admin routes require authentication
    router.use(auth, adminOnly);


    // ADMIN PROFILE
    router.get("/me", (req, res) => {

        res.json({
            user: req.admin
        });

    });


    // DASHBOARD STATISTICS
    router.get("/stats", async (req, res) => {

        try {

            const [users, listings, todayListings] =
                await Promise.all([

                    pool.query(
                        "SELECT COUNT(*)::int AS count FROM users"
                    ),

                    pool.query(
                        "SELECT COUNT(*)::int AS count FROM listings"
                    ),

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


    // USERS MANAGEMENT
    router.get("/users", async (req, res) => {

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


    // LISTINGS MANAGEMENT
    router.get("/listings", async (req, res) => {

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

                 LEFT JOIN users u
                 ON u.id = l.user_id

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


    return router;

}


// EXPORT MODULE
module.exports = {
    createAdminRouter
};
