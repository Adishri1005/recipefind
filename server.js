const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const sqlite3 = require("sqlite3").verbose();
const path = require("path");

const app = express();
const PORT = 4000;
const JWT_SECRET = process.env.JWT_SECRET || "recipefind-super-secret-key-change-in-production";
const DEV_MODE = false;
const db = new sqlite3.Database(path.join(__dirname, "recipefind.db"), (err) => {
  if (err) console.error("DB error:", err);
  else console.log("📁 Database connected: recipefind.db");
});

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL DEFAULT 'Chef',
    avatar TEXT NOT NULL DEFAULT 'https://api.dicebear.com/7.x/thumbs/svg?seed=default',
    joined_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS otp_store (
    email TEXT PRIMARY KEY,
    otp TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS favourites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    meal_id TEXT NOT NULL,
    meal_name TEXT NOT NULL,
    meal_thumb TEXT NOT NULL,
    saved_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(user_id, meal_id)
  )`);
});

const dbGet = (sql, params=[]) => new Promise((res,rej) => db.get(sql, params, (e,row) => e?rej(e):res(row)));
const dbAll = (sql, params=[]) => new Promise((res,rej) => db.all(sql, params, (e,rows) => e?rej(e):res(rows)));
const dbRun = (sql, params=[]) => new Promise((res,rej) => db.run(sql, params, function(e){ e?rej(e):res(this); }));

app.use(cors({ origin: "*" }));
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));
app.use(express.static(path.join(__dirname)));
let transporter;
async function getTransporter() {
  if (transporter) return transporter;
  if (DEV_MODE) {
    const testAccount = await nodemailer.createTestAccount();
    transporter = nodemailer.createTransport({
      host: "smtp.ethereal.email", port: 587,
      auth: { user: testAccount.user, pass: testAccount.pass },
    });
    console.log("📧 Dev email:", testAccount.user);
    console.log("📧 View emails: https://ethereal.email");
} else {
    transporter = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 587,
      auth: {
        user: "ashigoyalhnd@gmail.com",
        pass: "bsyw hvtb ufdk vuzg",  // 👈 Gmail App Password yahan
      },
    });
  }
  
  return transporter;
}


function requireAuth(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith("Bearer ")) return res.status(401).json({ error: "Unauthorized" });
  try { req.user = jwt.verify(auth.slice(7), JWT_SECRET); next(); }
  catch { res.status(401).json({ error: "Invalid or expired token" }); }
}

function generateOTP() { return String(Math.floor(100000 + Math.random() * 900000)); }
function avatarUrl(email) { return `https://api.dicebear.com/7.x/thumbs/svg?seed=${encodeURIComponent(email)}`; }

app.post("/api/auth/send-otp", async (req, res) => {
  const { email } = req.body;
  if (!email || !/\S+@\S+\.\S+/.test(email)) return res.status(400).json({ error: "Invalid email address" });
  const otp = generateOTP();
  const expiresAt = Date.now() + 10 * 60 * 1000;
  try {
    await dbRun("INSERT INTO otp_store (email, otp, expires_at) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET otp=excluded.otp, expires_at=excluded.expires_at", [email, otp, expiresAt]);
    const mail = await getTransporter();
    const info = await mail.sendMail({
      from: '"RecipeFind" <noreply@recipefind.app>', to: email, subject: "Your RecipeFind OTP",
      html: `<div style="font-family:sans-serif;padding:2rem;background:#f0f4ff;border-radius:12px"><h2 style="color:#1a3fa0">RecipeFind OTP</h2><p>Your code:</p><div style="font-size:2.5rem;font-weight:bold;letter-spacing:12px;color:#2f5fce">${otp}</div><p style="color:#666;font-size:.85rem">Valid 10 minutes.</p></div>`,
    });
    if (DEV_MODE) {
      console.log(`\n OTP for ${email}: ${otp}`);
      console.log(`Preview: ${nodemailer.getTestMessageUrl(info)}\n`);
      return res.json({ success: true, devOtp: otp });
    }
  } catch (err) {
    console.error("Error:", err.message);
    if (DEV_MODE) return res.json({ success: true, devOtp: otp });
    return res.status(500).json({ error: "Failed to send OTP" });
  }
  res.json({ success: true });
});

app.post("/api/auth/verify-otp", async (req, res) => {
  const { email, otp } = req.body;
  if (!email || !otp) return res.status(400).json({ error: "Email and OTP required" });
  try {
    const record = await dbGet("SELECT * FROM otp_store WHERE email = ?", [email]);
    if (!record) return res.status(400).json({ error: "No OTP found. Request a new one." });
    if (Date.now() > record.expires_at) { await dbRun("DELETE FROM otp_store WHERE email = ?", [email]); return res.status(400).json({ error: "OTP expired." }); }
    if (record.otp !== String(otp)) return res.status(400).json({ error: "Incorrect OTP." });
    await dbRun("DELETE FROM otp_store WHERE email = ?", [email]);
    await dbRun("INSERT INTO users (email, name, avatar) VALUES (?, 'Chef', ?) ON CONFLICT(email) DO NOTHING", [email, avatarUrl(email)]);
    const user = await dbGet("SELECT * FROM users WHERE email = ?", [email]);
    const token = jwt.sign({ id: user.id, email: user.email }, JWT_SECRET, { expiresIn: "30d" });
    res.json({ token, user: { id: user.id, email: user.email, name: user.name, avatar: user.avatar, joinedAt: user.joined_at } });
  } catch (err) { console.error(err); res.status(500).json({ error: "Server error" }); }
});

app.get("/api/profile", requireAuth, async (req, res) => {
  try {
    const user = await dbGet("SELECT * FROM users WHERE id = ?", [req.user.id]);
    if (!user) return res.status(404).json({ error: "User not found" });
    res.json({ id: user.id, email: user.email, name: user.name, avatar: user.avatar, joinedAt: user.joined_at });
  } catch { res.status(500).json({ error: "Server error" }); }
});

app.put("/api/profile", requireAuth, async (req, res) => {
  const { name } = req.body;
  if (!name || !name.trim()) return res.status(400).json({ error: "Name is required" });
  try {
    await dbRun("UPDATE users SET name = ? WHERE id = ?", [name.trim(), req.user.id]);
    const user = await dbGet("SELECT * FROM users WHERE id = ?", [req.user.id]);
    res.json({ id: user.id, email: user.email, name: user.name, avatar: user.avatar, joinedAt: user.joined_at });
  } catch { res.status(500).json({ error: "Server error" }); }
});

app.get("/api/favourites", requireAuth, async (req, res) => {
  try {
    const favs = await dbAll("SELECT meal_id AS mealId, meal_name AS mealName, meal_thumb AS mealThumb, saved_at AS savedAt FROM favourites WHERE user_id = ? ORDER BY saved_at DESC", [req.user.id]);
    res.json(favs);
  } catch { res.status(500).json({ error: "Server error" }); }
});

app.post("/api/favourites/toggle", requireAuth, async (req, res) => {
  const { mealId, mealName, mealThumb } = req.body;
  if (!mealId || !mealName || !mealThumb) return res.status(400).json({ error: "Missing fields" });
  try {
    const existing = await dbGet("SELECT id FROM favourites WHERE user_id = ? AND meal_id = ?", [req.user.id, mealId]);
    if (existing) { await dbRun("DELETE FROM favourites WHERE user_id = ? AND meal_id = ?", [req.user.id, mealId]); res.json({ saved: false }); }
    else { await dbRun("INSERT INTO favourites (user_id, meal_id, meal_name, meal_thumb) VALUES (?, ?, ?, ?)", [req.user.id, mealId, mealName, mealThumb]); res.json({ saved: true }); }
  } catch { res.status(500).json({ error: "Server error" }); }
});

app.get("/api/health", (_, res) => res.json({ status: "ok", time: new Date().toISOString() }));

app.listen(PORT, () => {
  console.log(`\n🚀 RecipeFind backend running at http://localhost:${PORT}`);
  console.log(`🔧 Mode: ${DEV_MODE ? "DEVELOPMENT" : "PRODUCTION"}\n`);
});
