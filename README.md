# SGRK Platform — Search & Rescue Member System

A complete, self-contained web platform for SGRK (Speciālā Glābšanas Reakcijas
Komanda): a public website **and** a member portal with automatic sign-ups,
secure logins, volunteer profiles, a training calendar and registrations — all
served by one small Node.js service backed by a PostgreSQL database.

Everything runs online on **Railway**. The only accounts you need are **Railway**
and **GitHub**. No software needs to be installed on your computer.

## What the platform can do

- **Installable mobile app (PWA).** Members can "Add to Home Screen" on any phone;
  the app shell opens instantly and even loads offline. Works on iOS and Android
  with no app store needed.
- **Tactical mapping (ATAK-style).** The toolset now includes lines with bearing, polygon and circle/range-ring areas, text labels, a 13-type SAR entity set (casualty, last-known-position, clue, command post, rally point, vehicle, helicopter LZ, water source and more), live MGRS coordinate readout with bearing/distance from the incident, coordinate entry, a search-pattern generator (parallel sweep / expanding square), drawing colour and style, undo and clear-all, feature search, a coordinate-grid overlay, fullscreen, centre-on-me, and GeoJSON import alongside export. On any operation's live map, command can draw
  routes and search sectors, drop person/K9/drone/hazard markers, and assign operators
  to sectors. Operators share live GPS with breadcrumb trails over the same event
  stream; dog and operator tracks can be saved to the map. One click exports a GeoJSON
  (opens in QGIS, Google Earth, ATAK) plus a statistics report, and the operation area's
  map tiles can be cached for fully offline field use. Every change syncs instantly to
  all connected commanders.
- **Real-time everywhere.** The platform broadcasts every change over a live event
  stream (`/api/events`). The website and the **SGRK Field mobile app** stay open on
  the stream, so a page sent from one device alarms every other device in
  milliseconds — measured at ~12 ms server-side. Falls back to polling automatically.
- **Official mobile app (SGRK Field).** A separate `sgrk-app` package: native-feel
  Android/iOS client (Capacitor) and PC-testable demo that connects to this server,
  with the full pager, dispatch console, callouts, training, documents and profile.
- **Pager / dispatch (tone-out).** Command pages everyone, the computed on-duty roster, a specialism, or hand-picked members. Paged members get a full-screen alarm with a fire-style two-tone, vibration and a browser notification — even on the dashboard of another page — and acknowledge RESPONDING (with ETA) or UNAVAILABLE. Command tracks it all on a live accountability board, re-pages no-answers, stands down, and exports the log. RESPONDING on an operation-linked page auto-assigns the member to that operation; EMERGENCY pages also email everyone paged.
- **Callouts & live readiness.** Operations staff broadcast an alert to every
  member; each member responds with one tap ("I'm responding" / "Unavailable") and
  staff watch the response tally live. **Urgent** callouts are additionally emailed
  to every active account. A readiness board shows who is *Available / On call /
  Unavailable* right now, with phone numbers.
- **Operations command.** Launch operations with live maps, area radius, responder
  assignments and a running operation log.
- **Training calendar** with registrations, attendance tracking and ICS export.
- **Department document library.** Doctrine, SOPs and forms — uploaded, replaced
  and owned per department, downloadable by every member.
- **Role-based staff system** with an Access & Roles panel: promote members, change
  roles inline, grant per-person extra permissions, and a full permission matrix.
- **Email notifications** for new applicants (per-admin opt-in toggle).
- **Reports & statistics** for staff: membership growth, ranks, specialism coverage,
  operations by status — plus one-click **CSV exports** (members, callout responses).
- **Bilingual** end to end (English / Latvian), GDPR data export & account deletion,
  bcrypt-hashed passwords, rate limiting and security headers.

---

## What is in this repository

```
sgrk-platform/
├─ server.js            The web server + JSON API
├─ db.js                Database connection, table creation and seeding
├─ package.json         Dependencies and the start command
├─ .env.example         The environment variables you will set on Railway
├─ .gitignore
└─ public/
   └─ index.html        The entire front end (public site + member portal)
```

When the server starts it **automatically creates the database tables** and
**seeds the training catalogue** — there is no manual database step.

---

## How it works

- A visitor opens the site (served from `public/index.html`).
- When they sign up, the browser sends the details to `POST /api/auth/signup`.
- The server validates consent, securely hashes the password (bcrypt), stores
  the account in PostgreSQL, and returns a login token. The new volunteer now
  exists permanently and appears in the members directory — **fully automatic.**
- Logins, profile edits and training registrations work the same way, all
  reading from and writing to the shared database.

The front end automatically detects whether a backend is present. Served by this
server it runs in full online mode; opened as a standalone file it falls back to
a local demo so it always previews.

---

## Deploy on Railway — step by step

### 1. Put this code on GitHub
1. Create a free account at <https://github.com> if you do not have one.
2. Create a new repository (e.g. `sgrk-platform`), set to Private.
3. Upload these files. The simplest way in the browser: on the new repo page
   choose **uploading an existing file**, then drag in everything from this
   folder **except** the `node_modules` folder (Railway installs that for you).

### 2. Create the Railway project
1. Sign in at <https://railway.app> (you can sign in with GitHub).
2. Click **New Project → Deploy from GitHub repo** and pick `sgrk-platform`.
3. Railway detects Node.js and starts building. Let it finish the first deploy.

### 3. Add the PostgreSQL database
1. Inside the same project, click **New → Database → Add PostgreSQL**.
2. Railway provisions a managed Postgres instance in seconds. Nothing else to do
   here — your app will connect to it next.

### 4. Set the environment variables
Open your **app service** (not the database) → **Variables** tab, and add:

| Variable        | Value                                                        |
|-----------------|--------------------------------------------------------------|
| `DATABASE_URL`  | `${{Postgres.DATABASE_URL}}`  ← type this exactly; it references the database |
| `JWT_SECRET`    | a long random string (e.g. run `openssl rand -base64 48`, or mash 50+ random characters) |
| `ADMIN_USERNAME`| the username for your first Site Administrator (e.g. `admin`) |
| `ADMIN_PASSWORD`| a strong password for that first administrator               |

`ADMIN_USERNAME` and `ADMIN_PASSWORD` create your first staff administrator
automatically on the next deploy (only if no administrator exists yet). `PORT` is
provided by Railway automatically. (Only add `PGSSL=require` if you deliberately
use the public database URL instead of the reference above.)

### 5. Deploy
Railway redeploys automatically when you change variables. On boot the server
creates the tables and seeds the trainings — watch the **Deploy Logs**; you
should see `Seeded 12 trainings.` and `SGRK platform listening on port …`.

### 6. Open your site to the world
In the app service → **Settings → Networking → Generate Domain**. Railway gives
you a public URL like `https://sgrk-platform-production.up.railway.app`.
Visit it: the site is live, and sign-ups now persist in your database.

### 7. (Optional) Use your own domain
In the same Networking section choose **Custom Domain**, enter `sgrk.lv` (or a
subdomain like `app.sgrk.lv`), and add the DNS record Railway shows you at your
domain registrar.

---

## Updating the site later
Edit files in your GitHub repo (including `public/index.html`) and commit. Railway
redeploys automatically within a minute. No downtime steps required.

---

## Data protection (GDPR)

This platform stores personal data of EU residents, so the following must be in
place before real volunteers register:

- **EU hosting** — choose an EU region for your Railway database.
- **Consent** — the sign-up form requires explicit consent and the server records
  the consent timestamp. Do not remove this.
- **Privacy policy** — a template page is built into the site at `/#/privacy`.
  Have it reviewed and finalised, and add SGRK's registered details once
  registered.
- **Access / export / delete** — the API already supports a member exporting their
  own data (`GET /api/me/export`) and deleting their account (`DELETE /api/me`).
- Ideally register the organisation first, so a legal entity owns the data.

---

## Staff accounts & roles

The platform has a role-based staff system. Members sign up themselves with an
email; **staff accounts are created only by a Site Administrator** from inside the
portal.

**Getting your first administrator:** set `ADMIN_USERNAME` and `ADMIN_PASSWORD`
(step 4) and deploy. Log in at `/#/login` using that **username** (not an email).
Open **Staff Console → Staff Accounts** to generate accounts for colleagues.

**Access & Roles panel.** **Staff Console → Access & Roles** is the admin hub for
authorization. From one screen the Site Administrator can:
- **promote any existing member** to a staff role (they keep signing in with their email);
- **change a staff member's role** inline;
- **grant extra permissions** to an individual on top of their role (for example, give
  a Medical Officer the *Operations* permission as well) — these are additive to the
  role's defaults and never remove what the role already allows;
- **choose who receives applicant emails** with a per-person toggle (see below);
- view a **permission matrix** showing exactly what each role can do.

Account lifecycle tasks (creating a brand-new login, resetting a password, deleting an
account) remain on **Staff Accounts**; Access & Roles focuses on roles and permissions.

**New-applicant email notifications.** When the platform is hosted with SMTP settings
configured (see `.env.example`: `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`,
`SMTP_PASS`, `MAIL_FROM`, optional `APPLICANT_NOTIFY_EMAIL` and `SITE_URL`), every staff
member or admin who has switched on **Applicant emails** in Access & Roles is emailed
the moment a new applicant signs up — name, email, the role they applied for, and a link
to review them. If SMTP is not configured, sign-up still works exactly as before; the
email step is simply skipped.

**Roles and what each can edit:**

| Role | Can manage |
|------|-----------|
| **Site Administrator** | Everything, including creating/managing staff accounts |
| **Command** | **Operations** (launch / run / log), personnel (incl. rank), and announcements |
| **Operations Coordinator** | Operations (launch / run / log) |
| **Training Coordinator** | Trainings (add / edit / delete) and attendance |
| **Personnel / HR** | Members: rank, role, active status, removal |
| **Medical Officer** | Members (personnel readiness) |
| **Communications** | Announcements shown on the member dashboard |

**Ranks are assigned by staff only** (HR, Command or Medical) from Manage
Personnel. Members can edit their own contact details and availability but cannot
change their own rank.

**Operations.** Command (or an Operations Coordinator) launches an operation from
the Command panel, entering its type, status, area coordinates (lat/lng), area
radius and an incident commander. The system auto-generates the operation code and
a live operation page: every member can open it to see the situation, objectives,
incident commander, a map (real interactive map with the area radius, plus a
self-drawn tactical fallback if the map library can't load) and a running operation
log that staff append updates to. Command/Ops can also **assign responders** to an
operation (Incident Commander, Safety Officer, Team Leader, Medic, K9 Handler,
Drone Operator, etc.); the operation page lists who is responding and their role,
and the operations board shows a responder count. The **Team Directory** shows all
registered members with their rank (and a Staff tag for staff accounts).

Attendance: on the **Manage Trainings** screen each session has an attendance
button that opens its roster — the registered members — where staff tick who was
present. This is stored per registration.

When you create a staff account the system shows a **one-time temporary password**
— share it with the colleague. They sign in with their username and are prompted
to set a new password on first use. Roles and departments can be changed, and
passwords reset, at any time from the same screen.

Adding more roles later is a one-line change in `server.js` (the `ROLES` map) and
`public/index.html` (the matching `STAFF_PERMS` map).



| Method | Endpoint                      | Auth | Purpose                          |
|--------|-------------------------------|------|----------------------------------|
| GET    | `/api/health`                 | —    | Service check                    |
| GET    | `/api/trainings`              | —    | Training catalogue               |
| POST   | `/api/auth/signup`            | —    | Create account (requires consent)|
| POST   | `/api/auth/login`             | —    | Log in                           |
| GET    | `/api/me`                     | ✓    | Current user + profile           |
| PUT    | `/api/profile`                | ✓    | Update profile                   |
| POST   | `/api/registrations`          | ✓    | Register for a training          |
| DELETE | `/api/registrations/:id`      | ✓    | Cancel a registration            |
| GET    | `/api/members`                | ✓    | Members directory                |
| GET    | `/api/me/export`              | ✓    | Export own data (GDPR)           |
| DELETE | `/api/me`                     | ✓    | Delete own account (GDPR)        |
| GET    | `/api/announcements`          | ✓    | Announcements feed               |
| POST/PUT/DELETE | `/api/admin/trainings[/:id]`     | training | Manage trainings        |
| POST/PUT/DELETE | `/api/admin/announcements[/:id]` | comms    | Manage announcements    |
| GET/PUT/DELETE  | `/api/admin/members[/:id]`       | hr       | Manage members          |
| GET/POST/PUT/DELETE | `/api/admin/staff[/:id]`     | admin    | Manage staff accounts   |
| POST   | `/api/auth/change-password`   | ✓    | Change own password              |
| GET    | `/api/operations[/:id]`       | ✓    | View operations (any member)     |
| POST/PUT/DELETE | `/api/admin/operations[/:id]`    | operations | Launch / edit / close   |
| POST   | `/api/admin/operations/:id/log` | operations | Add an operation-log update    |
| POST/DELETE | `/api/admin/operations/:id/responders[/:userId]` | operations | Assign / remove responders |

Authenticated requests send `Authorization: Bearer <token>`.

---

## Optional enhancements (later)
- **Email confirmation** — add an email provider (e.g. Resend, Postmark) to send a
  verification link on sign-up. Not required for automatic sign-ups; accounts are
  active immediately today.
- **Admin / crew-leader role** — approve members, create trainings, mark attendance.
- **Tighter security headers** — re-enable a Content-Security-Policy once you are
  comfortable adjusting it for the inline front end.

---

*SGRK (in formation) · info@sgrk.lv · So Others May Live.*
