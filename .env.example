# ── SGRK platform — environment variables ───────────────────────────────
# On Railway you set these in your service's "Variables" tab.
# Do NOT commit a real .env file to GitHub (it is git-ignored).

# PostgreSQL connection string.
# On Railway, set this by REFERENCING the Postgres service variable:
#   DATABASE_URL = ${{Postgres.DATABASE_URL}}
DATABASE_URL=postgresql://user:password@host:5432/database

# Secret used to sign login tokens. Use a long random string (40+ chars).
# Generate one, e.g.:  openssl rand -base64 48
JWT_SECRET=replace-with-a-long-random-secret

# Only needed if you connect over Railway's PUBLIC database URL instead of the
# internal reference above. Leave unset when using ${{Postgres.DATABASE_URL}}.
# PGSSL=require

# Railway sets PORT automatically; no need to define it.

# ── Applicant email notifications (optional) ────────────────────────────
# When configured, staff/admins who switch on "Applicant emails" in
# Staff Console → Access & Roles are emailed whenever a new applicant signs up.
# The same settings power URGENT CALLOUT broadcasts and EMERGENCY pager blasts: urgent callouts from
# Staff Console → Callouts & Readiness are emailed to every active account.
# Leave SMTP_HOST unset to disable email entirely (sign-up still works).
#
# Example for a typical SMTP provider:
# SMTP_HOST=smtp.your-provider.com
# SMTP_PORT=587
# SMTP_SECURE=false            # true only for port 465 (implicit TLS)
# SMTP_USER=your-smtp-username
# SMTP_PASS=your-smtp-password
# MAIL_FROM="SGRK Platform <noreply@sgrk.lv>"
#
# Always-notify address(es), independent of the per-staff toggle (comma-separated):
# APPLICANT_NOTIFY_EMAIL=info@sgrk.lv
#
# Public base URL of your site, used to build the "Review applicant" link in emails:
# SITE_URL=https://www.sgrk.lv
