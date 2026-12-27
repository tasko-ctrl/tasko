# Tasko Workspace

Team accountability workspace: assign tasks, run daily routines, chat, and let
Gemini verify photo proof of completion. Built with Flask + SQLite + JWT, with
mandatory e-mail verification (6-digit code via Brevo) and optional Twilio phone verification.

## Features

- Multi-tenant workspaces keyed by a generated Workspace ID
- CEO approval flow with granular permissions per employee
- Tasks with title, instructions, deadline, priority and AI proof verification
- Daily routines that reset at midnight in `APP_TIMEZONE`
- List and Kanban views, filters, search and sorting
- Workspace chat with channels, direct messages, @mentions and channel file sharing (Flow)
- Threaded comments on every task
- People Ops: daily attendance check-in/out and leave requests with manager approval
- Activity log, employee role/permission editing, kick (with re-apply support)
- Sign-up requires a 6-digit code e-mailed through Brevo (no account exists until it is entered)
- Forgot password: e-mailed 6-digit code, then a new password; all old sessions are logged out
- Proof photos are shrunk (max 1600 px) and deleted after `PROOF_RETENTION_DAYS` (default 90)
- Tasks show who assigned them, and each daily routine records the first person who completed it that day
- Daily AI allowance per workspace: Free gets 50 checks up to 50 people and 75 above that; Flow is unlimited; one app-wide cap (`AI_GLOBAL_DAILY_LIMIT` 2000); failed AI calls are refunded
- Optional SMS phone verification through Twilio Verify
- Downloadable product documentation, linked from the app and landing page
- Free vs **Flow** plan: tasks, AI proofs and approvals are always free; Flow unlocks
  daily routines, employee permissions and team chat
- Workspace people limit set by the CEO at sign-up (employees are never asked), editable
  in Settings; new employees are refused with a "workspace is full" message when it is reached
- Teams with a manager; anyone who can assign tasks can send one task to a whole team
  or to a single employee
- Installable PWA: Windows/macOS (Chrome/Edge), Android (Chrome), iOS (Safari Add to Home Screen); includes a service worker, offline page and Settings → Install app

## Install as an app

Tasko is a Progressive Web App. No store download is required.

- **Windows / macOS:** open the site in Chrome or Edge and choose Install app from the address bar or browser menu. On macOS Safari, use File → Add to Dock.
- **Android:** open in Chrome → menu → Install app / Add to Home screen.
- **iOS / iPadOS:** open in Safari → Share → Add to Home Screen.
- Inside the app, **Settings → Appearance → Install Tasko** shows the install button or the right instructions for the current browser.

The service worker caches only the app shell, icons and offline page. It never caches `/api/*` or admin responses, and menus/admin pages stay device-locked.

## Product documentation

The Word document lives at `docs/Tasko-Documentation.docx` and is served as a
download at `/documentation`. It is linked from:

- the workspace sidebar and Settings page,
- the command palette (`Ctrl/Cmd+K`),
- the landing page navigation and footer.

Edit the `.docx` in place and redeploy; no code changes are needed.

## Flow plan

Every new workspace starts on the **Free** plan. Free keeps tasks, AI proof checks,
employee approvals and activity logs fully working. Three features are Flow-only:

- Set daily routines (creating/deleting them; employees can still tick existing ones)
- Employee permissions (changing stances/permissions; approvals still work on Free)
- Team chat

Flow pricing has two payer rules:

| Workspace size | Who pays | Price |
| --- | --- | --- |
| 1-50 people | Each person buys their own Flow | ₹149 / person / month |
| 51-100 people | The CEO buys one company plan for everyone | ₹7,999 / company / month (flat) |
| More than 100 people | Contact us — self-serve checkout is disabled | Custom |

In a 1-50 person workspace, a personal Flow subscription gives Flow features only to the
person who bought it; it does not buy workspace seats or change the people limit. The CEO
sets the workspace people limit separately in Settings. In a 51-100 person workspace, the
₹7,999 company plan is paid once by the CEO and Flow covers every approved employee.
A workspace with more than 100 people is directed to contact support. New employees see
"This workspace is full... Ask your CEO to increase the people limit" once every seat is
taken.

A new payer can activate one 7-day free Flow trial for ₹0 with no card or PayU charge.
In the 1-50 band each employee can claim their own trial; in the 51-100 band only the
CEO can claim a trial for the whole company. The trial does not auto-renew: after 7
days the workspace returns to Free, and the payer can choose a normal 30-day plan.

A confirmed plan runs for 30 days. In the 51-100 person band, employees can still press
**Ask CEO to enable company Flow**; the request appears on the CEO's Flow page and is
closed automatically when the company plan is bought. In the 1-50 band, each employee
upgrades and renews their own Flow directly.

Teams are managed by the CEO on the **Teams** page: create a team, pick a manager and
tick its members. Anyone with the `assign_tasks` permission can then choose a team in
**Assign Task**; the task is created for every approved member at once. Team management
is intentionally CEO-only, but no Flow plan is required to use teams or assign tasks.

Payments use **PayU India's hosted checkout** (form POST to PayU, SHA-512 hashes). Nothing
is simulated: the "mock" provider was removed because it unlocked Flow without money.
The server prices every order from the pricing table above and the workspace's people
limit; browsers never send an amount. Flow activates only after PayU's signed success
reply is verified and the paid amount matches the stored order. A failed, cancelled or
pending payment never activates Flow, and duplicate callbacks (sURL + webhook + retries)
extend the plan at most once per PayU transaction.

PayU configuration (set in Railway, never in source):

| Variable | Purpose |
| --- | --- |
| `PAYU_MERCHANT_KEY` | Merchant Key from the PayU dashboard (test and live differ) |
| `PAYU_MERCHANT_SALT` | Merchant Salt. **Secret** - treat it like a password |
| `PAYU_ENV` | `test` (default, uses `test.payu.in`) or `live` (uses `secure.payu.in`); `PAYU_MODE` works as an alias |
| `BASE_URL` | Canonical public HTTPS origin: `https://taskoworkspace.com` (legacy `PUBLIC_BASE_URL` alias is supported) |
| `FLOW_PAYMENT_PROVIDER` | `payu` (default); set `none` to disable Flow purchases |
| `PAYU_BASE_URL` | Optional override of the gateway origin (local testing/tunnel) |

Setup checklist:

1. In the PayU dashboard, copy the **test** Merchant Key and Salt (live credentials are
   separate and require PayU KYC/activation).
2. Add the variables above to Railway (and locally to `.env`).
3. Optional but recommended: in the PayU dashboard create a webhook pointing at
   `https://<your-domain>/api/payu/webhook`. The per-transaction success/failure URLs are
   generated automatically from `BASE_URL`; the webhook is a second, independent
   confirmation path.
4. Use PayU's sandbox test payment details to run one end-to-end purchase, then flip
   `PAYU_ENV=live` (and the live key/salt) when your account is approved.

If the key, salt or public URL is missing, the API refuses to create a checkout with HTTP
`503` and `{"code": "payu_not_configured", ...}`, and the Flow page disables the button.
PayU's reverse hash is checked with a constant-time comparison, the transaction must be in
the same mode (test/live) as the checkout, and the paid amount must match the server-side
price to the paisa. Gating on the backend returns HTTP `402` with
`{"code": "flow_required", ...}`.

## Admin console (PC-locked)

Set `ADMIN_DEVICE_SECRET` to a long random string in Railway (leaving it empty disables
the whole area). On the one admin PC, open:

```
https://<your-domain>/admin/unlock

Paste `<ADMIN_DEVICE_SECRET>` into the form and submit. The secret is accepted only in a POST body, so it never appears in a URL or server access log.
```

This sets a signed, HttpOnly, SameSite=Strict cookie for 7 days (Secure on HTTPS).
`/admin/analytics` shows online/total users, CEO vs Employee percentages, paid PayU
transactions, active Flow workspaces and INR revenue; `/admin/flow` grants or extends
Flow for one workspace by Workspace ID for 30 days (manual admin grant, no PayU payment);
`/admin/commands` sends a notification to everyone or to CEOs/employees only and can recall it. `/admin/lock`
revokes the cookie on that PC. Every `/admin/*` URL returns 404 without the cookie.

The same broadcasts appear in the app's notification bell for every signed-in user,
with per-user read state and a "Mark all as read" action.

## Run locally

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
copy .env.example .env      # then fill in values (Windows)
cp .env.example .env        # macOS / Linux
python Tasko.py
```

Open http://localhost:5000 for the landing page and http://localhost:5000/app
for the workspace. Only `SECRET_KEY`, `DATA_DIR` and (for AI proof checks)
`GEMINI_API_KEY` are needed to start.

AI proof checks try `GEMINI_MODEL` first (comma-separated), then fall back to
current built-in model names, so a retired model never breaks verification.
If a proof check fails, the toast says whether the key or the model needs fixing.

Environment variables are documented in `.env.example`. Do not commit `.env`.

## Deploy on Railway

1. Push the repository and create a Railway service from it.
2. Add a **Volume** mounted at `/data`.
3. Set `DATA_DIR=/data` (the SQLite database, `secret.key` and `proofs/` live there).
4. Set `SECRET_KEY`, `GEMINI_API_KEY`, `BREVO_API_KEY` and `EMAIL_FROM`, etc.
   Without the two Brevo variables nobody can sign up (the app shows a clear message).
5. For Flow payments set `PAYU_MERCHANT_KEY`, `PAYU_MERCHANT_SALT`, `PAYU_ENV` and
   `PUBLIC_BASE_URL=https://<your-service>.up.railway.app`, then create the PayU webhook
   at `https://<your-service>.up.railway.app/api/payu/webhook`.
6. Health check path: `/healthz`.

`Procfile` runs `gunicorn Tasko:app --workers 2 --threads 4`.

## Data & storage

| Path | Contents |
| --- | --- |
| `$DATA_DIR/tasko.db` | users, teams, tasks, routines, chat, history, Flow plans/requests/checkouts |
| `$DATA_DIR/secret.key` | auto-generated JWT signing key (if `SECRET_KEY` is unset) |
| `$DATA_DIR/proofs/` | proof images kept for human review |
| `$DATA_DIR/backups/` | last 7 atomic SQLite backups (created every 6h) |

The browser uses an HttpOnly, SameSite=Lax session cookie. Bearer tokens are still
accepted for API clients and tests; the browser no longer stores a token in
`localStorage`. Set `BACKUP_UPLOAD_URL` (plus optional method/token) to copy each
new backup offsite, e.g. to an S3 presigned PUT URL. `/admin/backup` downloads the
newest local backup from an authorized admin PC.

Back up the whole `DATA_DIR` volume. SQLite runs in WAL mode; use the built-in
backup routine rather than copying a live `.db` by hand.

## Main API

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/signup` | start a sign-up and e-mail a 6-digit code (no account yet) |
| POST | `/api/email/verify` | check the code, create the account, return the login token |
| POST | `/api/logout` | clear the HttpOnly session cookie |
| GET | `/api/history` | paginated workspace audit log (`before`, `limit`) |
| GET | `/api/history/export` | download the complete audit log as CSV |
| POST | `/api/email/resend` | send a new code (60 s cooldown, 5 per hour per address) |
| POST | `/api/login` | email + password + Workspace ID (also resumes an unfinished verification) |
| POST | `/api/password/forgot` | e-mail a reset code (same answer whether or not the account exists) |
| POST | `/api/password/reset` | code + new password; signs the user in and revokes older sessions |
| GET | `/api/data` | tasks, routines, history for the caller |
| POST | `/api/tasks`, `/api/tasks/update`, `/api/tasks/delete` | manage tasks |
| POST | `/api/tasks/verify-proof` | upload an image for AI verification |
| GET | `/api/tasks/proof/<id>` | fetch a stored proof image |
| POST | `/api/tasks/update-status` | manual Kanban override |
| POST | `/api/routines`, `/api/routines/complete`, `/api/routines/delete` | routines (create/delete need Flow) |
| GET/POST | `/api/chat` | read (`?after=<id>`) or send messages (Flow) |
| POST | `/api/admin/approve-user`, `/api/admin/update-employee`, `/api/admin/kick-employee` | people (permission edits need Flow) |
| POST | `/api/admin/update-company-size` | CEO changes the workspace people limit (402 if a Flow upgrade is needed) |
| GET | `/api/teams` | teams, managers and members for the workspace |
| POST | `/api/teams/save`, `/api/teams/delete` | CEO creates/edits/deletes teams |
| GET | `/api/flow/status` | current plan, pricing, people limit and the caller's request state |
| POST | `/api/flow/request` | employee asks the CEO to buy Flow |
| GET / POST | `/api/flow/requests`, `/api/flow/requests/resolve` | CEO's request inbox |
| POST | `/api/flow/checkout` | server-priced PayU checkout form (CEO) |
| GET | `/api/flow/checkout/<id>` | poll one checkout's status after returning from PayU |
| POST | `/api/payu/success`, `/api/payu/failure` | PayU browser callbacks (hash-verified) |
| POST | `/api/payu/webhook` | PayU dashboard webhook (same verification, idempotent) |
| GET | `/api/notifications`, `/api/notifications/count` | global broadcasts + unread count for the signed-in user |
| POST | `/api/notifications/read`, `/api/notifications/read-all` | per-user read state |
| GET form/POST | `/admin/unlock`, `/admin/lock` | authorize/revoke this admin PC |
| GET | `/admin/analytics`, `/admin/api/analytics` | PC-locked metrics (404 without the device cookie) |
| GET/POST | `/admin/commands`, `/admin/commands/send`, `/admin/commands/recall` | PC-locked broadcasts |
| GET/POST | `/admin/flow` | PC-locked manual Flow grant by Workspace ID (30 days) |
| GET/POST | `/api/phone/*` | Twilio Verify flow (admin endpoints require approval) |

## Tests

```bash
pip install pytest
pytest -q
```

## Known limitations / next steps

- Accounts created before e-mail verification existed were not verified.
- Rate limits are kept in memory per worker; move them to Redis if you scale out.
- Local rolling SQLite backups (last 7) are written to `DATA_DIR/backups`; set
  `BACKUP_UPLOAD_URL` for offsite copies and still keep a Railway volume backup.
- Brevo can only send from an address you verified. Without your own domain, mail from a
  free address (e.g. Gmail) may land in spam; add a custom domain before a public launch.
- SQLite is fine for small teams. The workspace refresh polls `/api/data`; if a
  workspace grows beyond a few dozen active users, move to Postgres and
  WebSockets/SSE for chat.
- The frontend lives in `HTML_TEMPLATE` inside `Tasko.py`. Splitting it into
  `templates/app.html` + `static/` files is the natural next refactor.
- Role changes take effect on the next status poll (about 10 seconds).
