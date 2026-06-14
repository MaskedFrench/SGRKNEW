"use strict";
const { Pool } = require("pg");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");

const useSSL = process.env.PGSSL === "require" || process.env.PGSSL === "true";
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: useSSL ? { rejectUnauthorized: false } : false,
  max: 8,
});

// [day, monthOffset, title, category, location, instructor, capacity, duration, description]
const TRAININGS_SEED = [
  [4, 0, "USAR Foundation — Module 1", "usar", "Riga HQ", "A. Kaissi", 16, "2 days", "Introduction to urban search & rescue doctrine, safety and the INSARAG framework."],
  [6, 0, "Rope Rescue Technician", "academy", "Training Ground, Sigulda", "I. Likhodeevsky", 12, "3 days", "Technical rope systems, anchors, raising and lowering, edge management."],
  [11, 0, "Drone Operator Ground School", "tech", "Riga HQ", "A. Su Dimou", 10, "2 days", "Remote-pilot theory, airspace rules and platform handling toward EASA STS-02."],
  [13, 0, "Swiftwater & Flood Rescue", "academy", "Daugava River", "I. Likhodeevsky", 14, "2 days", "Moving-water hazards, throw-bag, in-water self-rescue and crossing techniques."],
  [18, 0, "K9 Search Handler — Intro", "usar", "Training Ground, Sigulda", "A. Kaissi", 8, "4 days", "Scent theory, obedience, area search and live-find indication for handler teams."],
  [20, 0, "Radar Network Field Trial", "radar", "Coastal site (TBC)", "T. Korenev", 6, "1 day", "Sensor-node deployment, calibration and detection trial — observers welcome."],
  [24, 0, "Incident Command System (ICS)", "academy", "Riga HQ", "V. Iteher", 20, "1 day", "Command structure, multi-agency coordination and incident documentation."],
  [27, 0, "Casualty Care for Rescuers", "academy", "Riga HQ", "Guest instructor", 16, "2 days", "First-responder medical, haemorrhage control and casualty packaging."],
  [3, 1, "USAR Foundation — Module 2", "usar", "Riga HQ", "A. Kaissi", 16, "2 days", "Confined-space entry, shoring fundamentals and victim extraction drills."],
  [8, 1, "Victim-Location Tech Workshop", "tech", "Riga HQ", "A. Su Dimou", 10, "1 day", "Hands-on with acoustic, seismic and life-detection radar equipment."],
  [12, 1, "Monthly Readiness Drill", "drill", "Riga HQ", "Duty crew", 30, "4 hrs", "All-member callout simulation, equipment check and after-action review."],
  [16, 1, "Cold-Weather Operations", "usar", "Northern Vidzeme", "I. Likhodeevsky", 14, "2 days", "Sub-zero search endurance, hypothermia management and equipment readiness."],
];
const ANNOUNCEMENTS_SEED = [
  ["Welcome to the SGRK member platform", "This portal is where members access trainings, resources and team information. Complete your profile to get started."],
  ["Monthly readiness drill scheduled", "The all-member callout simulation is now on the calendar. RSVP from the Training page."],
  ["Rope Rescue Technician course open", "Registration is open for the next rope rescue cohort. Places are limited to twelve."],
];
// [title, description, category, dept, meta] — seeded as metadata only; files are uploaded by staff.
const DOCUMENTS_SEED = [
  ["Internal Service & Disciplinary Code", "The 39-part code governing service, conduct, ranks and discipline.", "Doctrine", "command", "PDF · 39 pp"],
  ["USAR Deployment SOP", "Standard operating procedure for callout, mobilisation and on-scene command.", "SOP", "command", "PDF · draft"],
  ["Fitness-for-Duty & Sobriety Policy", "Article 88 standard — alcohol, controlled substances and honest declaration.", "Safety", "hr", "Reference"],
  ["Incident & After-Action Report", "Template for documenting missions, drills and lessons learned.", "Form", "command", "Template"],
  ["Rank & Specialism Pathway", "How ranks and the five specialist qualifications are earned and maintained.", "Training", "training", "Guide"],
  ["Personnel Briefing Deck", "Onboarding briefing covering standards, ranks and what every member must know.", "Doctrine", "comms", "Slides · 39"],
];

function seedDate(monthOffset, day) {
  const n = new Date();
  return new Date(n.getFullYear(), n.getMonth() + monthOffset, day);
}

async function connectWithRetry(retries = 12, delayMs = 2500) {
  for (let i = 1; i <= retries; i++) {
    try { const c = await pool.connect(); c.release(); console.log("Connected to PostgreSQL."); return; }
    catch (e) {
      console.log(`Waiting for database (attempt ${i}/${retries})… ${e.code || e.message}`);
      if (i === retries) throw e;
      await new Promise(r => setTimeout(r, delayMs));
    }
  }
}

async function columnExists(table, column) {
  const r = await pool.query(
    "SELECT 1 FROM information_schema.columns WHERE table_name=$1 AND column_name=$2", [table, column]);
  return r.rowCount > 0;
}

async function init() {
  if (!process.env.DATABASE_URL) {
    console.error(
      "FATAL: DATABASE_URL is not set.\n" +
      "In Railway, open your APP service (not the database) -> Variables, add a variable\n" +
      "named DATABASE_URL with the value  ${{Postgres.DATABASE_URL}}  (a reference to your\n" +
      "Postgres service), then Apply/Deploy the change. See README.md, step 4."
    );
    process.exit(1);
  }
  await connectWithRetry();

  // ---- users (members + staff) ----
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id            SERIAL PRIMARY KEY,
      email         TEXT UNIQUE,
      username      TEXT UNIQUE,
      password_hash TEXT NOT NULL,
      first_name    TEXT NOT NULL,
      last_name     TEXT NOT NULL,
      role          TEXT NOT NULL DEFAULT 'Volunteer (Candidate)',
      is_staff      BOOLEAN NOT NULL DEFAULT false,
      staff_role    TEXT,
      department    TEXT,
      active        BOOLEAN NOT NULL DEFAULT true,
      must_change_password BOOLEAN NOT NULL DEFAULT false,
      custom_perms  JSONB NOT NULL DEFAULT '[]',
      notify_applicants BOOLEAN NOT NULL DEFAULT false,
      consent_at    TIMESTAMPTZ,
      created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );`);
  // migrations for existing installs
  try { await pool.query("ALTER TABLE users ALTER COLUMN email DROP NOT NULL"); } catch (e) {}
  for (const [col, ddl] of [
    ["username", "ADD COLUMN IF NOT EXISTS username TEXT"],
    ["is_staff", "ADD COLUMN IF NOT EXISTS is_staff BOOLEAN NOT NULL DEFAULT false"],
    ["staff_role", "ADD COLUMN IF NOT EXISTS staff_role TEXT"],
    ["department", "ADD COLUMN IF NOT EXISTS department TEXT"],
    ["active", "ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT true"],
    ["must_change_password", "ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT false"],
    ["custom_perms", "ADD COLUMN IF NOT EXISTS custom_perms JSONB NOT NULL DEFAULT '[]'"],
    ["notify_applicants", "ADD COLUMN IF NOT EXISTS notify_applicants BOOLEAN NOT NULL DEFAULT false"],
  ]) { try { await pool.query("ALTER TABLE users " + ddl); } catch (e) {} }
  try { await pool.query("CREATE UNIQUE INDEX IF NOT EXISTS users_username_key ON users(username)"); } catch (e) {}

  await pool.query(`
    CREATE TABLE IF NOT EXISTS profiles (
      user_id        INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      phone          TEXT DEFAULT '',
      location       TEXT DEFAULT 'Riga, Latvia',
      rank           TEXT DEFAULT 'Kandidāts',
      specialisms    JSONB DEFAULT '[]'::jsonb,
      availability   TEXT DEFAULT 'Weekends',
      bio            TEXT DEFAULT '',
      emergency_name TEXT DEFAULT '',
      emergency_phone TEXT DEFAULT '',
      blood_type     TEXT DEFAULT '',
      readiness      TEXT DEFAULT 'ready'
    );`);
  try { await pool.query("ALTER TABLE profiles ADD COLUMN IF NOT EXISTS readiness TEXT DEFAULT 'ready'"); } catch (e) {}

  // ---- trainings (absolute starts_at; migrate old relative shape) ----
  const trExists = (await pool.query("SELECT to_regclass('public.trainings') AS t")).rows[0].t;
  if (!trExists) {
    await pool.query(`
      CREATE TABLE trainings (
        id          SERIAL PRIMARY KEY,
        title       TEXT NOT NULL,
        starts_at   TIMESTAMPTZ NOT NULL,
        duration    TEXT NOT NULL DEFAULT '1 day',
        location    TEXT NOT NULL DEFAULT 'Riga HQ',
        category    TEXT NOT NULL DEFAULT 'usar',
        instructor  TEXT NOT NULL DEFAULT 'SGRK',
        capacity    INTEGER NOT NULL DEFAULT 12,
        description TEXT NOT NULL DEFAULT '',
        created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );`);
  } else {
    await pool.query("ALTER TABLE trainings ADD COLUMN IF NOT EXISTS starts_at TIMESTAMPTZ");
    await pool.query("ALTER TABLE trainings ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW()");
    if (await columnExists("trainings", "month_offset")) {
      const rows = (await pool.query("SELECT id, day, month_offset FROM trainings WHERE starts_at IS NULL")).rows;
      for (const r of rows) {
        await pool.query("UPDATE trainings SET starts_at=$2 WHERE id=$1", [r.id, seedDate(r.month_offset, r.day)]);
      }
      try { await pool.query("ALTER TABLE trainings ALTER COLUMN day DROP NOT NULL"); } catch (e) {}
      try { await pool.query("ALTER TABLE trainings ALTER COLUMN month_offset DROP NOT NULL"); } catch (e) {}
    }
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS registrations (
      user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      training_id INTEGER NOT NULL REFERENCES trainings(id) ON DELETE CASCADE,
      attended    BOOLEAN NOT NULL DEFAULT false,
      created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (user_id, training_id)
    );`);
  try { await pool.query("ALTER TABLE registrations ADD COLUMN IF NOT EXISTS attended BOOLEAN NOT NULL DEFAULT false"); } catch (e) {}

  await pool.query(`
    CREATE TABLE IF NOT EXISTS announcements (
      id         SERIAL PRIMARY KEY,
      title      TEXT NOT NULL,
      body       TEXT NOT NULL DEFAULT '',
      author     TEXT DEFAULT 'SGRK',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );`);

  // ---- documents (department-scoped resource library) ----
  await pool.query(`
    CREATE TABLE IF NOT EXISTS documents (
      id          SERIAL PRIMARY KEY,
      title       TEXT NOT NULL,
      description TEXT DEFAULT '',
      category    TEXT NOT NULL DEFAULT 'Doctrine',
      dept        TEXT NOT NULL DEFAULT 'command',
      meta        TEXT DEFAULT '',
      file_name   TEXT DEFAULT '',
      file_type   TEXT DEFAULT '',
      file_size   INTEGER DEFAULT 0,
      file_data   TEXT,
      updated_by  TEXT DEFAULT 'SGRK',
      updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );`);

  // ---- callouts (alert broadcasts) + member responses ----
  await pool.query(`
    CREATE TABLE IF NOT EXISTS callouts (
      id         SERIAL PRIMARY KEY,
      title      TEXT NOT NULL,
      message    TEXT DEFAULT '',
      level      TEXT NOT NULL DEFAULT 'info',
      op_id      INTEGER,
      status     TEXT NOT NULL DEFAULT 'open',
      created_by TEXT DEFAULT 'SGRK',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      closed_at  TIMESTAMPTZ
    );`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS callout_responses (
      callout_id   INTEGER NOT NULL REFERENCES callouts(id) ON DELETE CASCADE,
      user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      answer       TEXT NOT NULL,
      responded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (callout_id, user_id)
    );`);

  // ---- pager (tone-out pages) + per-target delivery/ack tracking ----
  await pool.query(`
    CREATE TABLE IF NOT EXISTS pages (
      id          SERIAL PRIMARY KEY,
      title       TEXT NOT NULL,
      type        TEXT NOT NULL DEFAULT 'other',
      priority    TEXT NOT NULL DEFAULT 'priority',
      location    TEXT DEFAULT '',
      message     TEXT DEFAULT '',
      op_id       INTEGER,
      target_mode TEXT NOT NULL DEFAULT 'duty',
      target_spec TEXT DEFAULT '',
      status      TEXT NOT NULL DEFAULT 'open',
      nudge       INTEGER NOT NULL DEFAULT 0,
      created_by  TEXT DEFAULT 'SGRK',
      created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      closed_at   TIMESTAMPTZ
    );`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS page_targets (
      page_id   INTEGER NOT NULL REFERENCES pages(id) ON DELETE CASCADE,
      user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      paged_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      nudge     INTEGER NOT NULL DEFAULT 0,
      seen_at   TIMESTAMPTZ,
      ack       TEXT,
      ack_at    TIMESTAMPTZ,
      eta       TEXT DEFAULT '',
      PRIMARY KEY (page_id, user_id)
    );`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS operations (
      id            SERIAL PRIMARY KEY,
      code          TEXT UNIQUE,
      title         TEXT NOT NULL,
      type          TEXT NOT NULL DEFAULT 'usar',
      status        TEXT NOT NULL DEFAULT 'active',
      lat           DOUBLE PRECISION,
      lng           DOUBLE PRECISION,
      radius_km     DOUBLE PRECISION DEFAULT 5,
      map_layer     TEXT DEFAULT 'standard',
      location_name TEXT DEFAULT '',
      ic_name       TEXT DEFAULT '',
      summary       TEXT DEFAULT '',
      objectives    TEXT DEFAULT '',
      created_by    TEXT DEFAULT '',
      created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS operation_log (
      id           SERIAL PRIMARY KEY,
      operation_id INTEGER NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
      entry        TEXT NOT NULL,
      author       TEXT DEFAULT '',
      created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS operation_assignments (
      operation_id INTEGER NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
      user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role         TEXT NOT NULL DEFAULT 'responder',
      created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (operation_id, user_id)
    );`);

  // ---- tactical mapping: drawn features (routes, sectors, entities) ----
  await pool.query(`
    CREATE TABLE IF NOT EXISTS map_features (
      id           SERIAL PRIMARY KEY,
      operation_id INTEGER NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
      kind         TEXT NOT NULL,                       -- route | sector | marker | dogtrack | operatortrack
      label        TEXT DEFAULT '',
      color        TEXT DEFAULT '',
      data         JSONB NOT NULL DEFAULT '{}'::jsonb,  -- {coords:[[lat,lng],...], meta:{...}}
      assignee_id  INTEGER REFERENCES users(id) ON DELETE SET NULL,
      created_by   TEXT DEFAULT 'SGRK',
      created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );`);
  await pool.query(`CREATE INDEX IF NOT EXISTS idx_map_features_op ON map_features(operation_id)`);

  // ---- tactical mapping: live operator/asset positions (latest per actor) ----
  await pool.query(`
    CREATE TABLE IF NOT EXISTS operator_positions (
      operation_id INTEGER NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
      actor_id     TEXT NOT NULL,                       -- user id, or "dog:Rex" / "drone:1" for assets
      actor_kind   TEXT NOT NULL DEFAULT 'operator',    -- operator | dog | drone
      name         TEXT DEFAULT '',
      lat          DOUBLE PRECISION,
      lng          DOUBLE PRECISION,
      heading      DOUBLE PRECISION,
      accuracy     DOUBLE PRECISION,
      track        JSONB NOT NULL DEFAULT '[]'::jsonb,  -- breadcrumb [[lat,lng,ts],...]
      updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (operation_id, actor_id)
    );`);
  if ((await pool.query("SELECT COUNT(*)::int AS n FROM trainings")).rows[0].n === 0) {
    for (const t of TRAININGS_SEED) {
      await pool.query(
        `INSERT INTO trainings(title,starts_at,duration,location,category,instructor,capacity,description)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
        [t[2], seedDate(t[1], t[0]), t[7], t[4], t[3], t[5], t[6], t[8]]);
    }
    console.log("Seeded " + TRAININGS_SEED.length + " trainings.");
  }
  if ((await pool.query("SELECT COUNT(*)::int AS n FROM announcements")).rows[0].n === 0) {
    for (const a of ANNOUNCEMENTS_SEED) {
      await pool.query("INSERT INTO announcements(title,body,author) VALUES($1,$2,'SGRK')", [a[0], a[1]]);
    }
    console.log("Seeded announcements.");
  }
  if ((await pool.query("SELECT COUNT(*)::int AS n FROM documents")).rows[0].n === 0) {
    for (const d of DOCUMENTS_SEED) {
      await pool.query("INSERT INTO documents(title,description,category,dept,meta,updated_by) VALUES($1,$2,$3,$4,$5,'SGRK')",
        [d[0], d[1], d[2], d[3], d[4]]);
    }
    console.log("Seeded " + DOCUMENTS_SEED.length + " documents.");
  }
  if ((await pool.query("SELECT COUNT(*)::int AS n FROM operations")).rows[0].n === 0) {
    const yr = new Date().getFullYear();
    const op = (await pool.query(
      `INSERT INTO operations(code,title,type,status,lat,lng,radius_km,map_layer,location_name,ic_name,summary,objectives,created_by)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id`,
      ["OP-" + yr + "-0001", "Missing Hiker — Gauja Valley", "wilderness", "active",
       57.1537, 24.8598, 6, "terrain", "Gauja National Park, near Sigulda", "A. Kaissi",
       "Report of a missing hiker last seen near the Gūtmaņala caves trail at 16:40. Weather closing in; light failing. Hasty search teams deploying to high-probability segments along the river gorge.",
       "1) Establish ICP at Sigulda trailhead. 2) Hasty search of main trail and overlooks. 3) K9 team to last-known point. 4) Drone sweep of the gorge before dark.", "SGRK Command"])).rows[0];
    await pool.query("INSERT INTO operation_log(operation_id,entry,author) VALUES($1,$2,'A. Kaissi'),($1,$3,'A. Kaissi')",
      [op.id, "Operation opened. ICP established at Sigulda trailhead. Teams 1 and 2 briefed.",
       "K9 unit en route to last-known point. Drone team prepping for gorge sweep."]);
    console.log("Seeded sample operation.");
  }

  // ---- bootstrap first administrator from env ----
  if (process.env.ADMIN_USERNAME && process.env.ADMIN_PASSWORD) {
    const hasAdmin = (await pool.query("SELECT 1 FROM users WHERE staff_role='admin' LIMIT 1")).rowCount;
    if (!hasAdmin) {
      const uname = String(process.env.ADMIN_USERNAME).trim().toLowerCase();
      const hash = await bcrypt.hash(String(process.env.ADMIN_PASSWORD), 10);
      const u = (await pool.query(
        `INSERT INTO users(username,email,password_hash,first_name,last_name,role,is_staff,staff_role,department,active)
         VALUES($1,$2,$3,'Site','Administrator','Staff',true,'admin','Administration',true) RETURNING id`,
        [uname, process.env.ADMIN_EMAIL || null, hash])).rows[0];
      await pool.query("INSERT INTO profiles(user_id, rank) VALUES($1,'—') ON CONFLICT DO NOTHING", [u.id]);
      console.log("Created site administrator '" + uname + "'.");
    }
  }
  // ---- promote an EXISTING account to administrator by email (idempotent) ----
  // Set ADMIN_EMAIL to your own login email to make your existing member account
  // the Site Administrator on the next deploy.
  if (process.env.ADMIN_EMAIL) {
    const em = String(process.env.ADMIN_EMAIL).trim().toLowerCase();
    const r = (await pool.query("SELECT id, is_staff, staff_role FROM users WHERE lower(email)=$1", [em])).rows[0];
    if (r && (!r.is_staff || r.staff_role !== "admin")) {
      await pool.query("UPDATE users SET is_staff=true, staff_role='admin', active=true WHERE id=$1", [r.id]);
      await pool.query("INSERT INTO profiles(user_id) VALUES($1) ON CONFLICT DO NOTHING", [r.id]);
      console.log("Granted administrator to existing account (" + em + ").");
    }
  }

  console.log("Database ready.");
}

module.exports = { pool, init, crypto };
