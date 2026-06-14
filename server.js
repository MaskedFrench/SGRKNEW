"use strict";
const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const path = require("path");
const nodemailer = require("nodemailer");
const { pool, init } = require("./db");

const app = express();
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: "8mb" }));

/* ---- CORS: lets the SGRK mobile app (capacitor://, file://, localhost) call this API ---- */
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin || "*");
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

/* ---- real-time event bus (Server-Sent Events) ----
   Every mutation calls emitEvent(); the website and the mobile app keep an
   open /api/events stream and refresh the moment anything changes. */
const SSE_CLIENTS = new Set();
function emitEvent(type, data) {
  const msg = "event: " + type + "\ndata: " + JSON.stringify(data || {}) + "\n\n";
  for (const c of SSE_CLIENTS) { try { c.res.write(msg); } catch (e) { SSE_CLIENTS.delete(c); } }
}
setInterval(() => { // heartbeat keeps proxies (Cloudflare) from closing idle streams
  for (const c of SSE_CLIENTS) { try { c.res.write(": hb\n\n"); } catch (e) { SSE_CLIENTS.delete(c); } }
}, 25000).unref();

/* ===================== rate limiting (brute-force protection) =====================
   Hosted behind a proxy (Railway/Cloudflare), so trust the first hop to read the
   real client IP from X-Forwarded-For. */
app.set("trust proxy", 1);
const rlMsg = (m) => ({ error: m });
const rlOpts = { standardHeaders: true, legacyHeaders: false };

// Generous overall API limiter — stops floods/scraping without affecting normal use.
const apiLimiter = rateLimit({
  ...rlOpts, windowMs: 15 * 60 * 1000, limit: 600,
  message: rlMsg("Too many requests. Please slow down and try again shortly."),
});
app.use("/api/", apiLimiter);

// Strict login limiter — only FAILED attempts count (skipSuccessfulRequests), so a
// legitimate user is never blocked, but password-guessing is throttled hard.
const loginLimiter = rateLimit({
  ...rlOpts, windowMs: 15 * 60 * 1000, limit: 8, skipSuccessfulRequests: true,
  message: rlMsg("Too many failed login attempts. Please wait 15 minutes and try again."),
});

// Account-creation limiter — stops signup spam from a single network.
const signupLimiter = rateLimit({
  ...rlOpts, windowMs: 60 * 60 * 1000, limit: 5,
  message: rlMsg("Too many accounts created from this network. Please try again later."),
});

// Password-change limiter (endpoint is already authenticated, this is defence in depth).
const pwLimiter = rateLimit({
  ...rlOpts, windowMs: 15 * 60 * 1000, limit: 10,
  message: rlMsg("Too many attempts. Please wait a few minutes and try again."),
});

const JWT_SECRET = process.env.JWT_SECRET || "CHANGE-ME-IN-RAILWAY-VARIABLES";
const signToken = (uid) => jwt.sign({ uid }, JWT_SECRET, { expiresIn: "30d" });

// ---- roles & permissions ----
const ROLES = {
  admin:    { label: "Site Administrator",      perms: ["*"] },
  command:  { label: "Command",                 perms: ["operations", "members", "announcements", "documents"] },
  training: { label: "Training Coordinator",    perms: ["trainings", "documents"] },
  hr:       { label: "Personnel / HR",          perms: ["members", "documents"] },
  comms:    { label: "Communications",          perms: ["announcements", "documents"] },
  ops:      { label: "Operations Coordinator",  perms: ["operations"] },
  medical:  { label: "Medical Officer",         perms: ["members"] },
};
function can(row, perm) {
  if (!row || !row.is_staff || !row.active) return false;
  const r = ROLES[row.staff_role];
  const base = r ? r.perms : [];
  if (base.includes("*") || base.includes(perm)) return true;
  const extra = Array.isArray(row.custom_perms) ? row.custom_perms : [];
  return extra.includes("*") || extra.includes(perm);
}
function tempPassword() { return crypto.randomBytes(5).toString("hex"); } // 10 hex chars

/* ===================== EMAIL (applicant notifications) ===================== */
// Configured entirely via environment variables; if SMTP_HOST is absent, email is
// skipped silently so sign-up always succeeds. See .env.example for the full list.
let _mailer; // undefined = not built yet, false = not configured, object = transport
function getMailer() {
  if (_mailer !== undefined) return _mailer;
  const host = process.env.SMTP_HOST;
  if (!host) { _mailer = false; return _mailer; }
  _mailer = nodemailer.createTransport({
    host,
    port: parseInt(process.env.SMTP_PORT || "587", 10),
    secure: String(process.env.SMTP_SECURE || "").toLowerCase() === "true",
    auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS || "" } : undefined,
  });
  return _mailer;
}
function escapeHtml(s) { return String(s == null ? "" : s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }
async function applicantRecipients() {
  let to = [];
  try {
    to = (await pool.query(
      "SELECT email FROM users WHERE is_staff=true AND active=true AND notify_applicants=true AND email IS NOT NULL AND email<>''"
    )).rows.map(r => r.email).filter(Boolean);
  } catch (e) { /* table may be mid-migration */ }
  const extra = (process.env.APPLICANT_NOTIFY_EMAIL || "").split(",").map(s => s.trim()).filter(Boolean);
  return [...new Set([...to, ...extra])];
}
// Fire-and-forget: never throws, never blocks the sign-up response.
async function notifyNewApplicant(a) {
  try {
    const m = getMailer();
    if (!m) return;
    const to = await applicantRecipients();
    if (!to.length) return;
    const from = process.env.MAIL_FROM || process.env.SMTP_USER || "noreply@sgrk.lv";
    const name = (a.firstName + " " + a.lastName).trim();
    const when = new Date().toUTCString();
    const portal = (process.env.SITE_URL || "").replace(/\/$/, "");
    const link = portal ? portal + "/#/portal/staff/personnel" : "the Staff Console → Manage Personnel";
    await m.sendMail({
      from, to,
      subject: "New SGRK applicant: " + name,
      text:
        "A new applicant has registered on the SGRK platform.\n\n" +
        "Name: " + name + "\nEmail: " + a.email + "\nApplying as: " + (a.role || "Volunteer (Candidate)") +
        "\nWhen: " + when + "\n\nReview them in " + link + ".\n\nSo Others May Live.",
      html:
        '<div style="font-family:Georgia,serif;color:#0B1F4B">' +
        '<h2 style="color:#0B1F4B;margin:0 0 12px">New SGRK applicant</h2>' +
        "<p>A new applicant has registered on the SGRK platform.</p>" +
        '<table cellpadding="6" style="border-collapse:collapse;font-size:15px">' +
        "<tr><td><b>Name</b></td><td>" + escapeHtml(name) + "</td></tr>" +
        "<tr><td><b>Email</b></td><td>" + escapeHtml(a.email) + "</td></tr>" +
        "<tr><td><b>Applying as</b></td><td>" + escapeHtml(a.role || "Volunteer (Candidate)") + "</td></tr>" +
        "<tr><td><b>When</b></td><td>" + escapeHtml(when) + "</td></tr></table>" +
        (portal ? '<p style="margin-top:16px"><a href="' + escapeHtml(portal) + '/#/portal/staff/personnel" style="background:#C8A84B;color:#0B1F4B;padding:10px 18px;border-radius:8px;text-decoration:none;font-weight:bold">Review applicant</a></p>'
                : '<p style="margin-top:16px">Review them in the Staff Console → Manage Personnel.</p>') +
        '<p style="color:#7E1A2B;font-weight:bold;margin-top:18px">So Others May Live.</p></div>',
    });
    console.log("Applicant notification emailed to " + to.length + " recipient(s).");
  } catch (e) {
    console.error("Applicant email failed (non-fatal):", e && e.message ? e.message : e);
  }
}

function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const m = h.match(/^Bearer (.+)$/);
  if (!m) return res.status(401).json({ error: "Not authenticated." });
  try { req.uid = jwt.verify(m[1], JWT_SECRET).uid; next(); }
  catch (e) { return res.status(401).json({ error: "Session expired. Please log in again." }); }
}
async function loadRow(uid) {
  return (await pool.query("SELECT * FROM users WHERE id=$1", [uid])).rows[0] || null;
}
function requirePerm(perm) {
  return async (req, res, next) => {
    const row = await loadRow(req.uid);
    if (!can(row, perm)) return res.status(403).json({ error: "You do not have permission for this action." });
    req.userRow = row; next();
  };
}

/* ---- live event stream (website + mobile app) ----
   EventSource cannot set headers, so the token is passed as ?token= */
app.get("/api/events", (req, res) => {
  let uid = null;
  const h = (req.headers.authorization || "").match(/^Bearer (.+)$/);
  const tok = (h && h[1]) || req.query.token;
  try { uid = jwt.verify(String(tok || ""), JWT_SECRET).uid; }
  catch (e) { return res.status(401).json({ error: "Not authenticated." }); }
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache, no-transform",
    "Connection": "keep-alive",
    "X-Accel-Buffering": "no",
  });
  res.write("retry: 4000\n\n");
  res.write("event: hello\ndata: {\"uid\":" + uid + "}\n\n");
  const client = { uid, res };
  SSE_CLIENTS.add(client);
  req.on("close", () => SSE_CLIENTS.delete(client));
});

async function shapeUser(uid) {
  const u = await loadRow(uid);
  if (!u) return null;
  const p = (await pool.query("SELECT * FROM profiles WHERE user_id=$1", [uid])).rows[0] || {};
  const regs = (await pool.query("SELECT training_id FROM registrations WHERE user_id=$1", [uid]))
    .rows.map(r => String(r.training_id));
  return {
    id: String(u.id),
    email: u.email, username: u.username, name: (u.first_name + " " + u.last_name).trim(), role: u.role,
    isStaff: u.is_staff, staffRole: u.staff_role, staffRoleLabel: u.staff_role && ROLES[u.staff_role] ? ROLES[u.staff_role].label : null,
    department: u.department, active: u.active, mustChangePassword: u.must_change_password, joinedAt: u.created_at,
    permissions: Array.isArray(u.custom_perms) ? u.custom_perms : [], notifyApplicants: !!u.notify_applicants,
    profile: {
      phone: p.phone || "", location: p.location || "Riga, Latvia", rank: p.rank || "Kandidāts",
      specialisms: p.specialisms || [], availability: p.availability || "Weekends", bio: p.bio || "",
      emergencyName: p.emergency_name || "", emergencyPhone: p.emergency_phone || "",
      bloodType: p.blood_type || "", readiness: p.readiness || "ready", certifications: []
    },
    trainings: regs
  };
}
const trainingOut = r => ({
  id: String(r.id), title: r.title, date: new Date(r.starts_at).toISOString(),
  cat: r.category, loc: r.location, inst: r.instructor, cap: r.capacity, dur: r.duration, desc: r.description
});

/* ===================== PUBLIC / MEMBER API ===================== */
app.get("/api/health", (req, res) => res.json({ ok: true, service: "sgrk-platform" }));

app.get("/api/trainings", async (req, res) => {
  try {
    const rows = (await pool.query("SELECT * FROM trainings ORDER BY starts_at")).rows;
    res.json(rows.map(trainingOut));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.get("/api/announcements", auth, async (req, res) => {
  try {
    const rows = (await pool.query("SELECT * FROM announcements ORDER BY created_at DESC")).rows;
    res.json(rows.map(a => ({ id: String(a.id), title: a.title, body: a.body, author: a.author, date: new Date(a.created_at).toISOString() })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.post("/api/auth/signup", signupLimiter, async (req, res) => {
  try {
    let { firstName, lastName, email, password, role, consent } = req.body || {};
    if (!firstName || !lastName || !email || !password) return res.status(400).json({ error: "All fields are required." });
    if (!consent) return res.status(400).json({ error: "Consent is required to create an account." });
    if (String(password).length < 6) return res.status(400).json({ error: "Password must be at least 6 characters." });
    email = String(email).trim().toLowerCase();
    if ((await pool.query("SELECT 1 FROM users WHERE email=$1", [email])).rowCount)
      return res.status(409).json({ error: "An account with that email already exists." });
    const hash = await bcrypt.hash(String(password), 10);
    const u = (await pool.query(
      `INSERT INTO users(email,password_hash,first_name,last_name,role,consent_at)
       VALUES($1,$2,$3,$4,$5,NOW()) RETURNING id`,
      [email, hash, String(firstName).trim(), String(lastName).trim(), role || "Volunteer (Candidate)"])).rows[0];
    await pool.query(`INSERT INTO profiles(user_id) VALUES($1)`, [u.id]);
    res.json({ token: signToken(u.id), user: await shapeUser(u.id) });
    // notify opted-in staff/admins (non-blocking; safe no-op if email isn't configured)
    notifyNewApplicant({ firstName: String(firstName).trim(), lastName: String(lastName).trim(), email, role: role || "Volunteer (Candidate)" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.post("/api/auth/login", loginLimiter, async (req, res) => {
  try {
    const b = req.body || {};
    const id = String(b.identifier || b.email || "").trim().toLowerCase();
    const u = (await pool.query("SELECT * FROM users WHERE lower(email)=$1 OR lower(username)=$1", [id])).rows[0];
    if (!u) return res.status(401).json({ error: "Incorrect login or password." });
    if (!u.active) return res.status(403).json({ error: "This account is deactivated. Contact an administrator." });
    const ok = await bcrypt.compare(String(b.password || ""), u.password_hash);
    if (!ok) return res.status(401).json({ error: "Incorrect login or password." });
    res.json({ token: signToken(u.id), user: await shapeUser(u.id) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.post("/api/auth/change-password", pwLimiter, auth, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!newPassword || String(newPassword).length < 6) return res.status(400).json({ error: "New password must be at least 6 characters." });
    const u = await loadRow(req.uid);
    const ok = await bcrypt.compare(String(currentPassword || ""), u.password_hash);
    if (!ok) return res.status(401).json({ error: "Current password is incorrect." });
    const hash = await bcrypt.hash(String(newPassword), 10);
    await pool.query("UPDATE users SET password_hash=$2, must_change_password=false WHERE id=$1", [req.uid, hash]);
    res.json({ ok: true });
    emitEvent("member", { action: "profile", uid: req.uid });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.get("/api/me", auth, async (req, res) => {
  const u = await shapeUser(req.uid);
  if (!u) return res.status(404).json({ error: "Account not found." });
  res.json(u);
});

app.put("/api/profile", auth, async (req, res) => {
  try {
    const b = req.body || {}; const specs = Array.isArray(b.specialisms) ? b.specialisms : [];
    // NOTE: rank is intentionally NOT updatable here — ranks are assigned only by
    // staff (HR / Command / Medical) via /api/admin/members.
    await pool.query(
      `UPDATE profiles SET phone=$2, location=$3, availability=$4, bio=$5,
        emergency_name=$6, emergency_phone=$7, blood_type=$8, specialisms=$9::jsonb WHERE user_id=$1`,
      [req.uid, b.phone || "", b.location || "", b.availability || "",
       b.bio || "", b.emergencyName || "", b.emergencyPhone || "", b.bloodType || "", JSON.stringify(specs)]);
    res.json((await shapeUser(req.uid)).profile);
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.put("/api/me/readiness", auth, async (req, res) => {
  try {
    const v = (req.body || {}).readiness;
    if (!["ready", "oncall", "away"].includes(v)) return res.status(400).json({ error: "Invalid readiness value." });
    await pool.query("UPDATE profiles SET readiness=$2 WHERE user_id=$1", [req.uid, v]);
    res.json({ ok: true, readiness: v });
    emitEvent("member", { action: "readiness", uid: req.uid });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.post("/api/registrations", auth, async (req, res) => {
  try {
    const tid = parseInt((req.body || {}).trainingId, 10);
    if (!tid) return res.status(400).json({ error: "Invalid training." });
    await pool.query("INSERT INTO registrations(user_id,training_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [req.uid, tid]);
    res.json({ ok: true });
    emitEvent("training", { action: "reg" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/registrations/:id", auth, async (req, res) => {
  try { await pool.query("DELETE FROM registrations WHERE user_id=$1 AND training_id=$2", [req.uid, parseInt(req.params.id, 10)]); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: "Server error." }); }
  emitEvent("training", { action: "reg" });
});

app.get("/api/members", auth, async (req, res) => {
  try {
    const rows = (await pool.query(
      `SELECT u.id,u.first_name,u.last_name,u.role,u.is_staff,p.rank,p.availability
       FROM users u LEFT JOIN profiles p ON p.user_id=u.id WHERE u.active=true ORDER BY u.created_at`)).rows;
    res.json(rows.map(r => ({ id: r.id, name: (r.first_name + " " + r.last_name).trim(), role: r.role, rank: r.rank || "Kandidāts", availability: r.availability || "—", staff: r.is_staff })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.get("/api/me/export", auth, async (req, res) => {
  res.setHeader("Content-Disposition", "attachment; filename=sgrk-my-data.json");
  res.json(await shapeUser(req.uid));
});
app.delete("/api/me", auth, async (req, res) => {
  const u = await loadRow(req.uid);
  if (u && u.is_staff) return res.status(400).json({ error: "Staff accounts are removed by an administrator." });
  await pool.query("DELETE FROM users WHERE id=$1", [req.uid]); res.json({ ok: true });
});

/* ===================== STAFF: TRAININGS ===================== */
app.post("/api/admin/trainings", auth, requirePerm("trainings"), async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.title || !b.startsAt) return res.status(400).json({ error: "Title and date are required." });
    const r = (await pool.query(
      `INSERT INTO trainings(title,starts_at,duration,location,category,instructor,capacity,description)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
      [b.title, new Date(b.startsAt), b.duration || "1 day", b.location || "Riga HQ", b.category || "usar",
       b.instructor || "SGRK", parseInt(b.capacity, 10) || 12, b.description || ""])).rows[0];
    res.json(trainingOut(r));
    emitEvent("training", { action: "new" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.put("/api/admin/trainings/:id", auth, requirePerm("trainings"), async (req, res) => {
  try {
    const b = req.body || {};
    const r = (await pool.query(
      `UPDATE trainings SET title=$2,starts_at=$3,duration=$4,location=$5,category=$6,instructor=$7,capacity=$8,description=$9
       WHERE id=$1 RETURNING *`,
      [parseInt(req.params.id, 10), b.title, new Date(b.startsAt), b.duration || "1 day", b.location || "Riga HQ",
       b.category || "usar", b.instructor || "SGRK", parseInt(b.capacity, 10) || 12, b.description || ""])).rows[0];
    if (!r) return res.status(404).json({ error: "Not found." });
    res.json(trainingOut(r));
    emitEvent("training", { action: "save" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/admin/trainings/:id", auth, requirePerm("trainings"), async (req, res) => {
  try { await pool.query("DELETE FROM trainings WHERE id=$1", [parseInt(req.params.id, 10)]); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: "Server error." }); }
  emitEvent("training", { action: "del" });
});
app.get("/api/admin/trainings/:id/roster", auth, requirePerm("trainings"), async (req, res) => {
  try {
    const tid = parseInt(req.params.id, 10);
    const rows = (await pool.query(
      `SELECT u.id, u.first_name, u.last_name, u.email, p.rank, r.attended
       FROM registrations r JOIN users u ON u.id=r.user_id LEFT JOIN profiles p ON p.user_id=u.id
       WHERE r.training_id=$1 ORDER BY u.first_name, u.last_name`, [tid])).rows;
    res.json(rows.map(r => ({ userId: r.id, name: (r.first_name + " " + r.last_name).trim(), email: r.email, rank: r.rank || "Kandidāts", attended: r.attended })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.put("/api/admin/trainings/:id/attendance", auth, requirePerm("trainings"), async (req, res) => {
  try {
    const tid = parseInt(req.params.id, 10);
    const uid = parseInt((req.body || {}).userId, 10);
    const attended = !!(req.body || {}).attended;
    await pool.query("UPDATE registrations SET attended=$3 WHERE training_id=$1 AND user_id=$2", [tid, uid, attended]);
    res.json({ ok: true });
    emitEvent("training", { action: "att" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

/* ===================== STAFF: ANNOUNCEMENTS ===================== */
app.post("/api/admin/announcements", auth, requirePerm("announcements"), async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.title) return res.status(400).json({ error: "Title is required." });
    const author = (req.userRow.first_name + " " + req.userRow.last_name).trim();
    const r = (await pool.query("INSERT INTO announcements(title,body,author) VALUES($1,$2,$3) RETURNING *",
      [b.title, b.body || "", author])).rows[0];
    res.json({ id: String(r.id), title: r.title, body: r.body, author: r.author, date: new Date(r.created_at).toISOString() });
    emitEvent("ann", { action: "new" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.put("/api/admin/announcements/:id", auth, requirePerm("announcements"), async (req, res) => {
  try {
    const b = req.body || {};
    const r = (await pool.query("UPDATE announcements SET title=$2, body=$3 WHERE id=$1 RETURNING *",
      [parseInt(req.params.id, 10), b.title, b.body || ""])).rows[0];
    if (!r) return res.status(404).json({ error: "Not found." });
    res.json({ id: String(r.id), title: r.title, body: r.body, author: r.author, date: new Date(r.created_at).toISOString() });
    emitEvent("ann", { action: "save" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/admin/announcements/:id", auth, requirePerm("announcements"), async (req, res) => {
  try { await pool.query("DELETE FROM announcements WHERE id=$1", [parseInt(req.params.id, 10)]); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: "Server error." }); }
  emitEvent("ann", { action: "del" });
});

/* ===================== STAFF: MEMBERS (HR) ===================== */
app.get("/api/admin/members", auth, requirePerm("members"), async (req, res) => {
  try {
    const rows = (await pool.query(
      `SELECT u.id,u.first_name,u.last_name,u.email,u.role,u.active,u.created_at,p.rank,p.phone,p.availability,p.specialisms,p.readiness
       FROM users u LEFT JOIN profiles p ON p.user_id=u.id WHERE u.is_staff=false ORDER BY u.created_at DESC`)).rows;
    res.json(rows.map(r => ({
      id: r.id, name: (r.first_name + " " + r.last_name).trim(), email: r.email, role: r.role,
      rank: r.rank || "Kandidāts", phone: r.phone || "", availability: r.availability || "—",
      readiness: r.readiness || "ready",
      specialisms: r.specialisms || [], active: r.active, joinedAt: r.created_at
    })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.put("/api/admin/members/:id", auth, requirePerm("members"), async (req, res) => {
  try {
    const b = req.body || {}; const id = parseInt(req.params.id, 10);
    if (b.role !== undefined || b.active !== undefined)
      await pool.query("UPDATE users SET role=COALESCE($2,role), active=COALESCE($3,active) WHERE id=$1 AND is_staff=false",
        [id, b.role ?? null, (b.active === undefined ? null : b.active)]);
    if (b.rank !== undefined)
      await pool.query("UPDATE profiles SET rank=$2 WHERE user_id=$1", [id, b.rank]);
    res.json({ ok: true });
    emitEvent("member", { action: "save" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/admin/members/:id", auth, requirePerm("members"), async (req, res) => {
  try { await pool.query("DELETE FROM users WHERE id=$1 AND is_staff=false", [parseInt(req.params.id, 10)]); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: "Server error." }); }
  emitEvent("member", { action: "del" });
});

/* ===================== ADMIN: STAFF ACCOUNTS ===================== */
app.get("/api/admin/staff", auth, requirePerm("staff"), async (req, res) => {
  try {
    const rows = (await pool.query(
      `SELECT id,username,email,first_name,last_name,staff_role,department,active,must_change_password,custom_perms,notify_applicants,created_at
       FROM users WHERE is_staff=true ORDER BY created_at`)).rows;
    res.json(rows.map(r => ({
      id: r.id, username: r.username, email: r.email, name: (r.first_name + " " + r.last_name).trim(),
      role: r.staff_role, roleLabel: ROLES[r.staff_role] ? ROLES[r.staff_role].label : r.staff_role,
      department: r.department, active: r.active, pendingPassword: r.must_change_password,
      permissions: Array.isArray(r.custom_perms) ? r.custom_perms : [], notifyApplicants: !!r.notify_applicants,
      createdAt: r.created_at
    })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.get("/api/admin/roles", auth, requirePerm("staff"), (req, res) => {
  res.json(Object.entries(ROLES).map(([k, v]) => ({ key: k, label: v.label })));
});
app.post("/api/admin/staff", auth, requirePerm("staff"), async (req, res) => {
  try {
    const b = req.body || {};
    const username = String(b.username || "").trim().toLowerCase();
    if (!b.firstName || !b.lastName || !username) return res.status(400).json({ error: "Name and username are required." });
    if (!ROLES[b.role]) return res.status(400).json({ error: "Unknown role." });
    if (!/^[a-z0-9._-]{3,}$/.test(username)) return res.status(400).json({ error: "Username: 3+ chars, letters/numbers/._- only." });
    if ((await pool.query("SELECT 1 FROM users WHERE lower(username)=$1 OR lower(email)=$1", [username])).rowCount)
      return res.status(409).json({ error: "That username is already taken." });
    const temp = tempPassword();
    const hash = await bcrypt.hash(temp, 10);
    const u = (await pool.query(
      `INSERT INTO users(username,email,password_hash,first_name,last_name,role,is_staff,staff_role,department,active,must_change_password)
       VALUES($1,$2,$3,$4,$5,'Staff',true,$6,$7,true,true) RETURNING id`,
      [username, b.email ? String(b.email).trim().toLowerCase() : null, hash,
       String(b.firstName).trim(), String(b.lastName).trim(), b.role, b.department || ""])).rows[0];
    await pool.query("INSERT INTO profiles(user_id, rank) VALUES($1,'—') ON CONFLICT DO NOTHING", [u.id]);
    res.json({ ok: true, username, tempPassword: temp, role: b.role, roleLabel: ROLES[b.role].label });
    emitEvent("member", { action: "staff" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.put("/api/admin/staff/:id", auth, requirePerm("staff"), async (req, res) => {
  try {
    const b = req.body || {}; const id = parseInt(req.params.id, 10);
    if (b.role && !ROLES[b.role]) return res.status(400).json({ error: "Unknown role." });
    await pool.query(
      "UPDATE users SET staff_role=COALESCE($2,staff_role), department=COALESCE($3,department), active=COALESCE($4,active) WHERE id=$1 AND is_staff=true",
      [id, b.role || null, (b.department === undefined ? null : b.department), (b.active === undefined ? null : b.active)]);
    if (Array.isArray(b.permissions)) {
      const allowed = ["operations", "members", "announcements", "trainings", "documents", "staff"];
      const clean = [...new Set(b.permissions.filter(p => allowed.includes(p)))];
      await pool.query("UPDATE users SET custom_perms=$2 WHERE id=$1 AND is_staff=true", [id, JSON.stringify(clean)]);
    }
    if (b.notifyApplicants !== undefined) {
      await pool.query("UPDATE users SET notify_applicants=$2 WHERE id=$1 AND is_staff=true", [id, !!b.notifyApplicants]);
    }
    let out = { ok: true };
    if (b.resetPassword) {
      const temp = tempPassword();
      await pool.query("UPDATE users SET password_hash=$2, must_change_password=true WHERE id=$1 AND is_staff=true", [id, await bcrypt.hash(temp, 10)]);
      out.tempPassword = temp;
    }
    res.json(out);
    emitEvent("member", { action: "staff" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/admin/staff/:id", auth, requirePerm("staff"), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (id === req.uid) return res.status(400).json({ error: "You cannot delete your own account." });
    emitEvent("member", { action: "staff" });
    await pool.query("DELETE FROM users WHERE id=$1 AND is_staff=true", [id]); res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: "Server error." }); }
});
// Promote an existing member account to a staff role (they keep their email login).
app.post("/api/admin/staff/grant", auth, requirePerm("staff"), async (req, res) => {
  try {
    const b = req.body || {}; const id = parseInt(b.userId, 10);
    if (!ROLES[b.role]) return res.status(400).json({ error: "Unknown role." });
    const u = (await pool.query("SELECT id FROM users WHERE id=$1", [id])).rows[0];
    if (!u) return res.status(404).json({ error: "Member not found." });
    await pool.query("UPDATE users SET is_staff=true, staff_role=$2, department=COALESCE($3,department) WHERE id=$1",
      [id, b.role, b.department || null]);
    await pool.query("INSERT INTO profiles(user_id) VALUES($1) ON CONFLICT DO NOTHING", [id]);
    res.json({ ok: true });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
// Demote a staff account back to a regular member.
app.post("/api/admin/staff/:id/revoke", auth, requirePerm("staff"), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (id === req.uid) return res.status(400).json({ error: "You cannot revoke your own access." });
    await pool.query("UPDATE users SET is_staff=false, staff_role=NULL WHERE id=$1", [id]);
    res.json({ ok: true });
    emitEvent("member", { action: "staff" });
  } catch (e) { res.status(500).json({ error: "Server error." }); }
});

/* ===================== OPERATIONS ===================== */
const OP_STATUS_ORDER = { active: 0, standby: 1, planning: 2, closed: 3 };
const shapeOp = r => ({
  id: String(r.id), code: r.code, title: r.title, type: r.type, status: r.status,
  lat: r.lat, lng: r.lng, radiusKm: r.radius_km, mapLayer: r.map_layer || "standard",
  locationName: r.location_name || "", ic: r.ic_name || "", summary: r.summary || "",
  objectives: r.objectives || "", createdBy: r.created_by || "",
  createdAt: r.created_at, updatedAt: r.updated_at
});

// any authenticated member can view operations
app.get("/api/operations", auth, async (req, res) => {
  try {
    const ops = (await pool.query("SELECT * FROM operations ORDER BY updated_at DESC")).rows;
    const counts = (await pool.query("SELECT operation_id, COUNT(*)::int AS c FROM operation_assignments GROUP BY operation_id")).rows;
    const cmap = {}; for (const r of counts) cmap[r.operation_id] = r.c;
    const mineRows = (await pool.query("SELECT operation_id FROM operation_assignments WHERE user_id=$1", [req.uid])).rows;
    const mine = {}; for (const r of mineRows) mine[r.operation_id] = true;
    const out = ops.map(r => Object.assign(shapeOp(r), { responderCount: cmap[r.id] || 0, mine: !!mine[r.id] }))
      .sort((a, b) => (OP_STATUS_ORDER[a.status] ?? 9) - (OP_STATUS_ORDER[b.status] ?? 9) || new Date(b.updatedAt) - new Date(a.updatedAt));
    res.json(out);
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.get("/api/operations/:id", auth, async (req, res) => {
  try {
    const r = (await pool.query("SELECT * FROM operations WHERE id=$1", [parseInt(req.params.id, 10)])).rows[0];
    if (!r) return res.status(404).json({ error: "Operation not found." });
    const log = (await pool.query("SELECT * FROM operation_log WHERE operation_id=$1 ORDER BY created_at DESC", [r.id])).rows
      .map(l => ({ id: String(l.id), entry: l.entry, author: l.author, date: l.created_at }));
    const responders = (await pool.query(
      `SELECT a.user_id, a.role, u.first_name, u.last_name, p.rank
       FROM operation_assignments a JOIN users u ON u.id=a.user_id LEFT JOIN profiles p ON p.user_id=u.id
       WHERE a.operation_id=$1 ORDER BY a.created_at`, [r.id])).rows
      .map(x => ({ userId: x.user_id, name: (x.first_name + " " + x.last_name).trim(), rank: x.rank || "Kandidāts", role: x.role }));
    res.json(Object.assign(shapeOp(r), { log, responders }));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.post("/api/admin/operations", auth, requirePerm("operations"), async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.title) return res.status(400).json({ error: "Title is required." });
    const r = (await pool.query(
      `INSERT INTO operations(title,type,status,lat,lng,radius_km,map_layer,location_name,ic_name,summary,objectives,created_by)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
      [b.title, b.type || "usar", b.status || "active",
       b.lat != null ? Number(b.lat) : null, b.lng != null ? Number(b.lng) : null,
       b.radiusKm != null ? Number(b.radiusKm) : 5, b.mapLayer || "standard",
       b.locationName || "", b.ic || "", b.summary || "", b.objectives || "",
       (req.userRow.first_name + " " + req.userRow.last_name).trim()])).rows[0];
    const code = "OP-" + new Date(r.created_at).getFullYear() + "-" + String(r.id).padStart(4, "0");
    await pool.query("UPDATE operations SET code=$2 WHERE id=$1", [r.id, code]);
    r.code = code;
    res.json(shapeOp(r));
    emitEvent("op", { action: "new" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.put("/api/admin/operations/:id", auth, requirePerm("operations"), async (req, res) => {
  try {
    const b = req.body || {};
    const r = (await pool.query(
      `UPDATE operations SET title=$2,type=$3,status=$4,lat=$5,lng=$6,radius_km=$7,map_layer=$8,
         location_name=$9,ic_name=$10,summary=$11,objectives=$12,updated_at=NOW() WHERE id=$1 RETURNING *`,
      [parseInt(req.params.id, 10), b.title, b.type || "usar", b.status || "active",
       b.lat != null ? Number(b.lat) : null, b.lng != null ? Number(b.lng) : null,
       b.radiusKm != null ? Number(b.radiusKm) : 5, b.mapLayer || "standard",
       b.locationName || "", b.ic || "", b.summary || "", b.objectives || ""])).rows[0];
    if (!r) return res.status(404).json({ error: "Not found." });
    res.json(shapeOp(r));
    emitEvent("op", { action: "save" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/admin/operations/:id", auth, requirePerm("operations"), async (req, res) => {
  try { await pool.query("DELETE FROM operations WHERE id=$1", [parseInt(req.params.id, 10)]); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: "Server error." }); }
    emitEvent("op", { action: "del" });
});
app.post("/api/admin/operations/:id/log", auth, requirePerm("operations"), async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.entry) return res.status(400).json({ error: "Entry is required." });
    const oid = parseInt(req.params.id, 10);
    const author = (req.userRow.first_name + " " + req.userRow.last_name).trim();
    const l = (await pool.query("INSERT INTO operation_log(operation_id,entry,author) VALUES($1,$2,$3) RETURNING *", [oid, b.entry, author])).rows[0];
    await pool.query("UPDATE operations SET updated_at=NOW() WHERE id=$1", [oid]);
    res.json({ id: String(l.id), entry: l.entry, author: l.author, date: l.created_at });
    emitEvent("op", { action: "log" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.post("/api/admin/operations/:id/responders", auth, requirePerm("operations"), async (req, res) => {
  try {
    const oid = parseInt(req.params.id, 10);
    const uid = parseInt((req.body || {}).userId, 10);
    const role = (req.body || {}).role || "responder";
    if (!uid) return res.status(400).json({ error: "Member is required." });
    await pool.query(
      `INSERT INTO operation_assignments(operation_id,user_id,role) VALUES($1,$2,$3)
       ON CONFLICT (operation_id,user_id) DO UPDATE SET role=EXCLUDED.role`, [oid, uid, role]);
    await pool.query("UPDATE operations SET updated_at=NOW() WHERE id=$1", [oid]);
    res.json({ ok: true });
    emitEvent("op", { action: "resp" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/admin/operations/:id/responders/:userId", auth, requirePerm("operations"), async (req, res) => {
  try {
    await pool.query("DELETE FROM operation_assignments WHERE operation_id=$1 AND user_id=$2",
      [parseInt(req.params.id, 10), parseInt(req.params.userId, 10)]);
    res.json({ ok: true });
    emitEvent("op", { action: "resp" });
  } catch (e) { res.status(500).json({ error: "Server error." }); }
});

/* ===================== DOCUMENTS (department-scoped library) ===================== */
// admin manages any department; other staff with the "documents" perm manage only their own dept.
function docDeptAllowed(row, dept) {
  if (!row) return false;
  if (row.staff_role === "admin") return true;
  return row.staff_role === dept;
}
app.get("/api/documents", auth, async (req, res) => {
  try {
    const rows = (await pool.query(
      "SELECT id,title,description,category,dept,meta,file_name,file_type,file_size,updated_by,updated_at FROM documents ORDER BY updated_at DESC")).rows;
    res.json(rows.map(d => ({
      id: String(d.id), title: d.title, description: d.description || "", category: d.category,
      dept: d.dept, meta: d.meta || "", file_name: d.file_name || "", file_type: d.file_type || "",
      file_size: d.file_size || 0, updated_by: d.updated_by || "SGRK",
      updated_at: new Date(d.updated_at).toISOString()
    })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.get("/api/documents/:id/file", auth, async (req, res) => {
  try {
    const r = (await pool.query("SELECT file_name,file_type,file_data FROM documents WHERE id=$1",
      [parseInt(req.params.id, 10)])).rows[0];
    if (!r || !r.file_data) return res.status(404).json({ error: "No file attached." });
    const buf = Buffer.from(r.file_data, "base64");
    const safe = String(r.file_name || "document").replace(/[^\w.\- ]/g, "_");
    res.setHeader("Content-Type", r.file_type || "application/octet-stream");
    res.setHeader("Content-Disposition", 'attachment; filename="' + safe + '"');
    res.send(buf);
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.post("/api/admin/documents", auth, requirePerm("documents"), async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.title) return res.status(400).json({ error: "Title is required." });
    let dept = b.dept || req.userRow.staff_role || "command";
    if (!docDeptAllowed(req.userRow, dept)) dept = req.userRow.staff_role; // force non-admins into own dept
    const updatedBy = (req.userRow.first_name + " " + req.userRow.last_name).trim();
    const hasFile = !!b.fileData;
    const r = (await pool.query(
      `INSERT INTO documents(title,description,category,dept,meta,file_name,file_type,file_size,file_data,updated_by)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING id`,
      [b.title, b.description || "", b.category || "Doctrine", dept, b.meta || "",
       hasFile ? (b.fileName || "document") : "", hasFile ? (b.fileType || "") : "",
       hasFile ? (b.fileSize || 0) : 0, hasFile ? b.fileData : null, updatedBy])).rows[0];
    res.json({ id: String(r.id) });
    emitEvent("doc", { action: "new" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.put("/api/admin/documents/:id", auth, requirePerm("documents"), async (req, res) => {
  try {
    const b = req.body || {}; const id = parseInt(req.params.id, 10);
    if (!b.title) return res.status(400).json({ error: "Title is required." });
    const cur = (await pool.query("SELECT dept FROM documents WHERE id=$1", [id])).rows[0];
    if (!cur) return res.status(404).json({ error: "Not found." });
    if (!docDeptAllowed(req.userRow, cur.dept))
      return res.status(403).json({ error: "You can only manage your department's documents." });
    let dept = b.dept || cur.dept;
    if (!docDeptAllowed(req.userRow, dept)) dept = cur.dept;
    const updatedBy = (req.userRow.first_name + " " + req.userRow.last_name).trim();
    if (b.fileData) {
      await pool.query(
        `UPDATE documents SET title=$2,description=$3,category=$4,dept=$5,meta=$6,
           file_name=$7,file_type=$8,file_size=$9,file_data=$10,updated_by=$11,updated_at=NOW() WHERE id=$1`,
        [id, b.title, b.description || "", b.category || "Doctrine", dept, b.meta || "",
         b.fileName || "document", b.fileType || "", b.fileSize || 0, b.fileData, updatedBy]);
    } else {
      await pool.query(
        `UPDATE documents SET title=$2,description=$3,category=$4,dept=$5,meta=$6,updated_by=$7,updated_at=NOW() WHERE id=$1`,
        [id, b.title, b.description || "", b.category || "Doctrine", dept, b.meta || "", updatedBy]);
    }
    res.json({ ok: true });
    emitEvent("doc", { action: "save" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.delete("/api/admin/documents/:id", auth, requirePerm("documents"), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const cur = (await pool.query("SELECT dept FROM documents WHERE id=$1", [id])).rows[0];
    if (!cur) return res.json({ ok: true });
    if (!docDeptAllowed(req.userRow, cur.dept))
      return res.status(403).json({ error: "You can only delete your department's documents." });
    await pool.query("DELETE FROM documents WHERE id=$1", [id]);
    res.json({ ok: true });
    emitEvent("doc", { action: "del" });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

/* ===================== CALLOUTS (alert broadcasts) ===================== */
// Urgent callouts are also emailed to every active account with an email address.
async function notifyCallout(c) {
  try {
    const m = getMailer();
    if (!m) return;
    const to = (await pool.query(
      "SELECT email FROM users WHERE active=true AND email IS NOT NULL AND email<>''"
    )).rows.map(r => r.email);
    if (!to.length) return;
    const from = process.env.MAIL_FROM || process.env.SMTP_USER || "noreply@sgrk.lv";
    const portal = (process.env.SITE_URL || "").replace(/\/$/, "");
    const link = portal ? portal + "/#/portal" : "the member portal";
    await m.sendMail({
      from, bcc: to,
      subject: "URGENT SGRK CALLOUT: " + c.title,
      text: "An urgent callout has been issued.\n\n" + c.title + "\n" + (c.message || "") +
            "\n\nOpen " + link + " and respond now.\n\nSo Others May Live.",
      html: '<div style="font-family:Georgia,serif;color:#0B1F4B">' +
            '<h2 style="color:#7E1A2B;margin:0 0 12px">Urgent SGRK callout</h2>' +
            "<p style='font-size:17px'><b>" + escapeHtml(c.title) + "</b></p>" +
            (c.message ? "<p>" + escapeHtml(c.message) + "</p>" : "") +
            (portal ? '<p style="margin-top:16px"><a href="' + escapeHtml(portal) + '/#/portal" style="background:#7E1A2B;color:#fff;padding:11px 20px;border-radius:8px;text-decoration:none;font-weight:bold">Respond now</a></p>'
                    : "<p>Open the member portal and respond now.</p>") +
            '<p style="color:#7E1A2B;font-weight:bold;margin-top:18px">So Others May Live.</p></div>',
    });
    console.log("Urgent callout emailed to " + to.length + " recipient(s).");
  } catch (e) { console.error("Callout email failed (non-fatal):", e && e.message ? e.message : e); }
}
const calloutOut = (r) => ({
  id: String(r.id), title: r.title, message: r.message || "", level: r.level,
  opId: r.op_id ? String(r.op_id) : null, status: r.status, createdBy: r.created_by || "SGRK",
  createdAt: new Date(r.created_at).toISOString(), closedAt: r.closed_at ? new Date(r.closed_at).toISOString() : null,
});
app.get("/api/callouts", auth, async (req, res) => {
  try {
    const rows = (await pool.query(
      `SELECT c.*,
         COALESCE(SUM(CASE WHEN cr.answer='responding' THEN 1 ELSE 0 END),0)::int AS n_resp,
         COALESCE(SUM(CASE WHEN cr.answer IS NOT NULL AND cr.answer<>'responding' THEN 1 ELSE 0 END),0)::int AS n_un,
         MAX(CASE WHEN cr.user_id=$1 THEN cr.answer END) AS my_answer
       FROM callouts c LEFT JOIN callout_responses cr ON cr.callout_id=c.id
       GROUP BY c.id
       ORDER BY (c.status='open') DESC, c.created_at DESC
       LIMIT 40`, [req.uid])).rows;
    res.json(rows.map(r => ({ ...calloutOut(r), counts: { responding: r.n_resp, unavailable: r.n_un }, myAnswer: r.my_answer || null })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.post("/api/callouts/:id/respond", auth, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const answer = (req.body || {}).answer === "responding" ? "responding" : "unavailable";
    const c = (await pool.query("SELECT status FROM callouts WHERE id=$1", [id])).rows[0];
    if (!c) return res.status(404).json({ error: "Callout not found." });
    if (c.status !== "open") return res.status(400).json({ error: "This callout is closed." });
    await pool.query(
      `INSERT INTO callout_responses(callout_id,user_id,answer) VALUES($1,$2,$3)
       ON CONFLICT (callout_id,user_id) DO UPDATE SET answer=$3, responded_at=NOW()`, [id, req.uid, answer]);
    res.json({ ok: true });
    emitEvent("callout", { action: "resp", id: String(id) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.post("/api/admin/callouts", auth, requirePerm("operations"), async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.title) return res.status(400).json({ error: "Title is required." });
    const level = b.level === "urgent" ? "urgent" : "info";
    const createdBy = (req.userRow.first_name + " " + req.userRow.last_name).trim();
    const r = (await pool.query(
      "INSERT INTO callouts(title,message,level,op_id,created_by) VALUES($1,$2,$3,$4,$5) RETURNING *",
      [b.title, b.message || "", level, b.opId ? parseInt(b.opId, 10) : null, createdBy])).rows[0];
    res.json(calloutOut(r));
    emitEvent("callout", { action: "new", id: String(r.id) });
    if (level === "urgent") notifyCallout(r); // fire-and-forget broadcast
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.post("/api/admin/callouts/:id/close", auth, requirePerm("operations"), async (req, res) => {
  try {
    await pool.query("UPDATE callouts SET status='closed', closed_at=NOW() WHERE id=$1", [parseInt(req.params.id, 10)]);
    res.json({ ok: true });
    emitEvent("callout", { action: "close", id: String(req.params.id) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.get("/api/admin/callouts/:id/responses", auth, requirePerm("operations"), async (req, res) => {
  try {
    const rows = (await pool.query(
      `SELECT cr.answer, cr.responded_at, u.first_name, u.last_name, p.rank, p.phone
       FROM callout_responses cr
       JOIN users u ON u.id=cr.user_id
       LEFT JOIN profiles p ON p.user_id=u.id
       WHERE cr.callout_id=$1
       ORDER BY (cr.answer='responding') DESC, cr.responded_at`, [parseInt(req.params.id, 10)])).rows;
    res.json(rows.map(r => ({
      name: (r.first_name + " " + r.last_name).trim(), rank: r.rank || "—",
      phone: r.phone || "", answer: r.answer, at: new Date(r.responded_at).toISOString()
    })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

/* ===================== PAGER / DISPATCH ===================== */
// Mirrors the front-end duty matcher: readiness + structured availability + time.
function onDutyNowSrv(row, when) {
  const d = when || new Date();
  const r = row.readiness || "ready";
  if (r === "away") return false;
  if (r === "oncall") return true;
  const a = String(row.availability || "").toLowerCase();
  const day = d.getDay(), wknd = (day === 0 || day === 6);
  if (a.includes("24/7") || a.includes("always")) return true;
  if (a.includes("weekend")) return wknd;
  if (a.includes("weekday")) return !wknd;
  if (a.includes("evening")) return d.getHours() >= 17;
  if (a.includes("limited")) return false;
  return true;
}
async function notifyPageEmail(p, userIds) {
  try {
    const m = getMailer();
    if (!m || !userIds.length) return;
    const to = (await pool.query(
      "SELECT email FROM users WHERE id = ANY($1) AND email IS NOT NULL AND email<>''", [userIds]
    )).rows.map(r => r.email);
    if (!to.length) return;
    const from = process.env.MAIL_FROM || process.env.SMTP_USER || "noreply@sgrk.lv";
    const portal = (process.env.SITE_URL || "").replace(/\/$/, "");
    await m.sendMail({
      from, bcc: to,
      subject: "SGRK PAGE — " + p.title,
      text: "EMERGENCY PAGE\n\n" + p.title + "\n" + (p.location ? "Location: " + p.location + "\n" : "") +
            (p.message || "") + "\n\nOpen " + (portal ? portal + "/#/portal" : "the member portal") +
            " and acknowledge: RESPONDING or UNAVAILABLE.\n\nSo Others May Live.",
      html: '<div style="font-family:Georgia,serif;color:#0B1F4B">' +
            '<h2 style="color:#7E1A2B;margin:0 0 12px">EMERGENCY PAGE</h2>' +
            "<p style='font-size:17px'><b>" + escapeHtml(p.title) + "</b></p>" +
            (p.location ? "<p><b>Location:</b> " + escapeHtml(p.location) + "</p>" : "") +
            (p.message ? "<p>" + escapeHtml(p.message) + "</p>" : "") +
            (portal ? '<p style="margin-top:16px"><a href="' + escapeHtml(portal) + '/#/portal" style="background:#7E1A2B;color:#fff;padding:11px 20px;border-radius:8px;text-decoration:none;font-weight:bold">Acknowledge now</a></p>' : "") +
            '<p style="color:#7E1A2B;font-weight:bold;margin-top:18px">So Others May Live.</p></div>',
    });
    console.log("Page emailed to " + to.length + " recipient(s).");
  } catch (e) { console.error("Page email failed (non-fatal):", e && e.message ? e.message : e); }
}
const pageOut = (r) => ({
  id: String(r.id), title: r.title, type: r.type, priority: r.priority, location: r.location || "",
  message: r.message || "", opId: r.op_id ? String(r.op_id) : null, status: r.status, nudge: r.nudge || 0,
  createdBy: r.created_by || "SGRK", createdAt: new Date(r.created_at).toISOString(),
  closedAt: r.closed_at ? new Date(r.closed_at).toISOString() : null,
});
app.post("/api/admin/pages", auth, requirePerm("operations"), async (req, res) => {
  try {
    const b = req.body || {};
    if (!b.title) return res.status(400).json({ error: "Title is required." });
    const mode = ["all", "duty", "specialism", "select"].includes(b.mode) ? b.mode : "duty";
    const priority = ["routine", "priority", "emergency"].includes(b.priority) ? b.priority : "priority";
    // candidates: every active account (members and staff are all pageable)
    const cands = (await pool.query(
      `SELECT u.id, p.readiness, p.availability, p.specialisms
       FROM users u LEFT JOIN profiles p ON p.user_id=u.id WHERE u.active=true`)).rows;
    let targets = cands;
    if (mode === "duty") targets = cands.filter(c => onDutyNowSrv(c));
    else if (mode === "specialism") targets = cands.filter(c => Array.isArray(c.specialisms) && c.specialisms.includes(b.spec || ""));
    else if (mode === "select") {
      const ids = (Array.isArray(b.ids) ? b.ids : []).map(x => parseInt(x, 10)).filter(Boolean);
      targets = cands.filter(c => ids.includes(c.id));
    }
    if (!targets.length) return res.status(400).json({ error: "No matching recipients — page not sent." });
    const createdBy = (req.userRow.first_name + " " + req.userRow.last_name).trim();
    const pr = (await pool.query(
      `INSERT INTO pages(title,type,priority,location,message,op_id,target_mode,target_spec,created_by)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [b.title, b.type || "other", priority, b.location || "", b.message || "",
       b.opId ? parseInt(b.opId, 10) : null, mode, b.spec || "", createdBy])).rows[0];
    for (const tg of targets)
      await pool.query("INSERT INTO page_targets(page_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING", [pr.id, tg.id]);
    res.json({ ...pageOut(pr), targets: targets.length });
    emitEvent("page", { action: "new", id: String(pr.id), priority });
    if (priority === "emergency") notifyPageEmail(pr, targets.map(tg => tg.id)); // fire-and-forget
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.get("/api/pages/inbox", auth, async (req, res) => {
  try {
    const rows = (await pool.query(
      `SELECT p.*, t.paged_at AS my_paged, t.nudge AS my_nudge, t.seen_at AS my_seen, t.ack AS my_ack, t.eta AS my_eta
       FROM pages p JOIN page_targets t ON t.page_id=p.id AND t.user_id=$1
       WHERE p.status='open' ORDER BY p.created_at DESC LIMIT 20`, [req.uid])).rows;
    res.json(rows.map(r => ({ ...pageOut(r),
      my: { pagedAt: new Date(r.my_paged).toISOString(), nudge: r.my_nudge || 0,
            seenAt: r.my_seen ? new Date(r.my_seen).toISOString() : null, ack: r.my_ack || null, eta: r.my_eta || "" } })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.post("/api/pages/:id/seen", auth, async (req, res) => {
  try {
    await pool.query("UPDATE page_targets SET seen_at=COALESCE(seen_at,NOW()) WHERE page_id=$1 AND user_id=$2",
      [parseInt(req.params.id, 10), req.uid]);
    res.json({ ok: true });
    emitEvent("page", { action: "seen", id: String(req.params.id) });
  } catch (e) { res.status(500).json({ error: "Server error." }); }
});
app.post("/api/pages/:id/ack", auth, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const ack = (req.body || {}).ack === "responding" ? "responding" : "unavailable";
    const eta = String((req.body || {}).eta || "").slice(0, 10);
    const p = (await pool.query("SELECT status,op_id FROM pages WHERE id=$1", [id])).rows[0];
    if (!p) return res.status(404).json({ error: "Page not found." });
    if (p.status !== "open") return res.status(400).json({ error: "This page has been stood down." });
    const upd = await pool.query(
      `UPDATE page_targets SET ack=$3, ack_at=NOW(), eta=$4, seen_at=COALESCE(seen_at,NOW())
       WHERE page_id=$1 AND user_id=$2`, [id, req.uid, ack, eta]);
    if (!upd.rowCount) return res.status(403).json({ error: "You were not paged for this." });
    if (ack === "responding" && p.op_id) {
      // Best-effort: assignment must never block the acknowledgement
      // (the linked operation may have been closed or deleted meanwhile).
      try {
        const opOk = (await pool.query("SELECT 1 FROM operations WHERE id=$1", [p.op_id])).rowCount;
        if (opOk) {
          await pool.query(
            `INSERT INTO operation_assignments(operation_id,user_id,role) VALUES($1,$2,'responder')
             ON CONFLICT (operation_id,user_id) DO NOTHING`, [p.op_id, req.uid]);
          await pool.query("UPDATE operations SET updated_at=NOW() WHERE id=$1", [p.op_id]);
        }
      } catch (e) { console.error("Auto-assign skipped (non-fatal):", e && e.message ? e.message : e); }
    }
    res.json({ ok: true });
    emitEvent("page", { action: "ack", id: String(id) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.get("/api/admin/pages", auth, requirePerm("operations"), async (req, res) => {
  try {
    const rows = (await pool.query(
      `SELECT p.*,
         COUNT(t.user_id)::int AS n_t,
         COALESCE(SUM(CASE WHEN t.seen_at IS NOT NULL THEN 1 ELSE 0 END),0)::int AS n_s,
         COALESCE(SUM(CASE WHEN t.ack='responding' THEN 1 ELSE 0 END),0)::int AS n_r,
         COALESCE(SUM(CASE WHEN t.ack='unavailable' THEN 1 ELSE 0 END),0)::int AS n_u
       FROM pages p LEFT JOIN page_targets t ON t.page_id=p.id
       GROUP BY p.id ORDER BY p.created_at DESC LIMIT 60`)).rows;
    res.json(rows.map(r => ({ ...pageOut(r), counts: { targets: r.n_t, seen: r.n_s, responding: r.n_r, unavailable: r.n_u } })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.get("/api/admin/pages/:id/board", auth, requirePerm("operations"), async (req, res) => {
  try {
    const rows = (await pool.query(
      `SELECT t.seen_at,t.ack,t.ack_at,t.eta,u.first_name,u.last_name,p.rank,p.phone
       FROM page_targets t JOIN users u ON u.id=t.user_id LEFT JOIN profiles p ON p.user_id=u.id
       WHERE t.page_id=$1
       ORDER BY (t.ack='responding') DESC, t.ack_at NULLS LAST, u.first_name`, [parseInt(req.params.id, 10)])).rows;
    res.json(rows.map(r => ({
      name: (r.first_name + " " + r.last_name).trim(), rank: r.rank || "—", phone: r.phone || "",
      seenAt: r.seen_at ? new Date(r.seen_at).toISOString() : null, ack: r.ack || null,
      ackAt: r.ack_at ? new Date(r.ack_at).toISOString() : null, eta: r.eta || ""
    })));
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.post("/api/admin/pages/:id/repage", auth, requirePerm("operations"), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const p = (await pool.query("UPDATE pages SET nudge=nudge+1 WHERE id=$1 AND status='open' RETURNING nudge", [id])).rows[0];
    if (!p) return res.status(400).json({ error: "Page is not open." });
    const upd = await pool.query(
      "UPDATE page_targets SET nudge=$2, paged_at=NOW() WHERE page_id=$1 AND ack IS NULL", [id, p.nudge]);
    res.json({ ok: true, repaged: upd.rowCount });
    emitEvent("page", { action: "repage", id: String(id) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});
app.post("/api/admin/pages/:id/standdown", auth, requirePerm("operations"), async (req, res) => {
  try {
    await pool.query("UPDATE pages SET status='stood_down', closed_at=NOW() WHERE id=$1", [parseInt(req.params.id, 10)]);
    res.json({ ok: true });
    emitEvent("page", { action: "standdown", id: String(req.params.id) });
  } catch (e) { res.status(500).json({ error: "Server error." }); }
});

/* ===================== TACTICAL MAPPING ===================== */
const featureOut = (r) => ({
  id: String(r.id), kind: r.kind, label: r.label || "", color: r.color || "",
  data: r.data || {}, assigneeId: r.assignee_id ? String(r.assignee_id) : null,
  createdBy: r.created_by || "SGRK", createdAt: new Date(r.created_at).toISOString(),
  updatedAt: new Date(r.updated_at).toISOString(),
});
const posOut = (r) => ({
  actorId: r.actor_id, actorKind: r.actor_kind, name: r.name || "",
  lat: r.lat, lng: r.lng, heading: r.heading, accuracy: r.accuracy,
  track: r.track || [], updatedAt: new Date(r.updated_at).toISOString(),
});

// All tactical data for one operation in a single call (map bootstrap).
app.get("/api/operations/:id/tactical", auth, async (req, res) => {
  try {
    const opId = parseInt(req.params.id, 10);
    const feats = (await pool.query(
      "SELECT * FROM map_features WHERE operation_id=$1 ORDER BY created_at", [opId])).rows.map(featureOut);
    const staleMin = 30;
    const pos = (await pool.query(
      `SELECT * FROM operator_positions WHERE operation_id=$1
       AND updated_at > NOW() - INTERVAL '${staleMin} minutes' ORDER BY updated_at DESC`, [opId])).rows.map(posOut);
    res.json({ features: feats, positions: pos });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.post("/api/operations/:id/features", auth, requirePerm("operations"), async (req, res) => {
  try {
    const opId = parseInt(req.params.id, 10);
    const b = req.body || {};
    if (!["route", "sector", "marker", "dogtrack", "operatortrack"].includes(b.kind))
      return res.status(400).json({ error: "Invalid feature kind." });
    const createdBy = (req.userRow.first_name + " " + req.userRow.last_name).trim();
    const r = (await pool.query(
      `INSERT INTO map_features(operation_id,kind,label,color,data,assignee_id,created_by)
       VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
      [opId, b.kind, b.label || "", b.color || "", JSON.stringify(b.data || {}),
       b.assigneeId ? parseInt(b.assigneeId, 10) : null, createdBy])).rows[0];
    res.json(featureOut(r));
    emitEvent("tactical", { action: "feature", op: String(opId), id: String(r.id) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.put("/api/operations/:id/features/:fid", auth, requirePerm("operations"), async (req, res) => {
  try {
    const opId = parseInt(req.params.id, 10), fid = parseInt(req.params.fid, 10);
    const b = req.body || {};
    const sets = [], vals = [opId, fid]; let i = 3;
    for (const [col, key] of [["label", "label"], ["color", "color"], ["assignee_id", "assigneeId"]]) {
      if (b[key] !== undefined) { sets.push(`${col}=$${i++}`); vals.push(key === "assigneeId" ? (b[key] ? parseInt(b[key], 10) : null) : b[key]); }
    }
    if (b.data !== undefined) { sets.push(`data=$${i++}`); vals.push(JSON.stringify(b.data)); }
    if (!sets.length) return res.json({ ok: true });
    sets.push("updated_at=NOW()");
    const r = (await pool.query(
      `UPDATE map_features SET ${sets.join(",")} WHERE operation_id=$1 AND id=$2 RETURNING *`, vals)).rows[0];
    if (!r) return res.status(404).json({ error: "Feature not found." });
    res.json(featureOut(r));
    emitEvent("tactical", { action: "feature", op: String(opId), id: String(fid) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

app.delete("/api/operations/:id/features/:fid", auth, requirePerm("operations"), async (req, res) => {
  try {
    const opId = parseInt(req.params.id, 10), fid = parseInt(req.params.fid, 10);
    await pool.query("DELETE FROM map_features WHERE operation_id=$1 AND id=$2", [opId, fid]);
    res.json({ ok: true });
    emitEvent("tactical", { action: "feature_del", op: String(opId), id: String(fid) });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

// Live position ping. Any authenticated member may report their own location;
// staff may also push asset (dog/drone) positions. Keeps a capped breadcrumb track.
app.post("/api/operations/:id/positions", auth, async (req, res) => {
  try {
    const opId = parseInt(req.params.id, 10);
    const b = req.body || {};
    const kind = ["operator", "dog", "drone"].includes(b.actorKind) ? b.actorKind : "operator";
    // operators report under their own id; only staff may post named assets
    let actorId, name;
    if (kind === "operator") {
      actorId = "u:" + req.uid;
      name = (req.userRow ? (req.userRow.first_name + " " + req.userRow.last_name) : "").trim();
      if (!name) { const u = await loadRow(req.uid); name = u ? (u.first_name + " " + u.last_name).trim() : "Operator"; }
    } else {
      if (!can(await loadRow(req.uid), "operations")) return res.status(403).json({ error: "Asset tracking needs operations permission." });
      actorId = kind + ":" + (b.assetKey || b.name || "1");
      name = b.name || actorId;
    }
    if (typeof b.lat !== "number" || typeof b.lng !== "number")
      return res.status(400).json({ error: "lat/lng required." });
    const ts = Date.now();
    const prev = (await pool.query(
      "SELECT track FROM operator_positions WHERE operation_id=$1 AND actor_id=$2", [opId, actorId])).rows[0];
    let track = (prev && prev.track) || [];
    const last = track[track.length - 1];
    // append only on meaningful movement to keep payloads sat-link-small; cap at 500 points
    if (!last || Math.abs(last[0] - b.lat) > 1e-4 || Math.abs(last[1] - b.lng) > 1e-4)
      track.push([+b.lat.toFixed(6), +b.lng.toFixed(6), ts]);
    if (track.length > 500) track = track.slice(track.length - 500);
    await pool.query(
      `INSERT INTO operator_positions(operation_id,actor_id,actor_kind,name,lat,lng,heading,accuracy,track,updated_at)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW())
       ON CONFLICT (operation_id,actor_id) DO UPDATE SET
         actor_kind=$3, name=$4, lat=$5, lng=$6, heading=$7, accuracy=$8, track=$9, updated_at=NOW()`,
      [opId, actorId, kind, name, b.lat, b.lng, b.heading ?? null, b.accuracy ?? null, JSON.stringify(track)]);
    res.json({ ok: true, actorId, points: track.length });
    emitEvent("tactical", { action: "position", op: String(opId), actor: actorId });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

// Stop sharing: removes the live position (track is preserved as a feature only if saved explicitly).
app.delete("/api/operations/:id/positions/:actorId", auth, async (req, res) => {
  try {
    const opId = parseInt(req.params.id, 10);
    const actorId = String(req.params.actorId);
    const mine = actorId === "u:" + req.uid;
    if (!mine && !can(await loadRow(req.uid), "operations"))
      return res.status(403).json({ error: "Not allowed." });
    await pool.query("DELETE FROM operator_positions WHERE operation_id=$1 AND actor_id=$2", [opId, actorId]);
    res.json({ ok: true });
    emitEvent("tactical", { action: "position_del", op: String(opId), actor: actorId });
  } catch (e) { console.error(e); res.status(500).json({ error: "Server error." }); }
});

/* ===================== static front-end ===================== */
app.use(express.static(path.join(__dirname, "public"), { extensions: ["html"] }));
app.get("*", (req, res) => {
  if (req.path.startsWith("/api")) return res.status(404).json({ error: "Not found." });
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

const PORT = process.env.PORT || 3000;
init()
  .then(() => app.listen(PORT, () => console.log("SGRK platform listening on port " + PORT)))
  .catch(e => { console.error("Database initialisation failed:", e); process.exit(1); });
