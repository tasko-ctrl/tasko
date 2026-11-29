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
- Workspace chat with incremental polling
- Activity log, employee role/permission editing, kick (with re-apply support)
- Sign-up requires a 6-digit code e-mailed through Brevo (no account exists until it is entered)
- Optional SMS phone verification through Twilio Verify
- Downloadable product documentation, linked from the app and landing page
- Free vs **Flow** plan: tasks, AI proofs and approvals are always free; Flow unlocks
  daily routines, employee permissions and team chat
- Workspace people limit set by the CEO at sign-up (employees are never asked), editable
  in Settings; new employees are refused with a "workspace is full" message when it is reached
- Teams with a manager; anyone who can assign tasks can send one task to a whole team
  or to a single employee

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

Flow is bought by the CEO from the **Flow** page. Pricing:

| Mode | Price |
| --- | --- |
| Per person | ₹199 / person / month (the CEO is counted as a person) |
| Whole company, 2-10 | ₹499 / month |
| Whole company, 10-50 | ₹699 / month |
| Whole company, 50-100 | ₹899 / month |
| Whole company, 100-200 | ₹1,099 / month |
| Whole company, 200+ | ₹1,599 / month |

The selected headcount band is also the workspace's **people limit**. A 500-person
workspace must choose the 200+ band; picking 2-10 is refused, so nobody can pay for 10
people and fill the workspace with 500. The CEO is asked how many people the company has
when creating the workspace (employees are never asked). The limit is editable in
**Settings**, and increasing it past the paid band opens the matching Flow upgrade.
New employees see "This workspace is full... Ask your CEO to increase the people limit"
once every seat is taken.

A confirmed plan runs for 30 days. Employees can press **Request CEO to pay for Flow**;
the request appears on the CEO's Flow page and is closed automatically when Flow is bought.

Teams are managed by the CEO on the **Teams** page: create a team, pick a manager and
tick its members. Anyone with the `assign_tasks` permission can then choose a team in
**Assign Task**; the task is created for every approved member at once. Team management
is intentionally CEO-only, but no Flow plan is required to use teams or assign tasks.

Payments are deliberately provider-agnostic. `FLOW_PAYMENT_PROVIDER=mock` (the default)
uses a local test checkout: no gateway SDK, no credentials and no card is charged. To plug
in a real provider later, create its order inside `create_flow_checkout()`, return its
checkout link to the browser, and have its signed webhook call `activate_flow_plan(...)`.
Gating on the backend returns HTTP `402` with `{"code": "flow_required", ...}`.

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
5. Health check path: `/healthz`.

`Procfile` runs `gunicorn Tasko:app --workers 2 --threads 4`.

## Data & storage

| Path | Contents |
| --- | --- |
| `$DATA_DIR/tasko.db` | users, teams, tasks, routines, chat, history, Flow plans/requests/checkouts |
| `$DATA_DIR/secret.key` | auto-generated JWT signing key (if `SECRET_KEY` is unset) |
| `$DATA_DIR/proofs/` | proof images kept for human review |

Back up the whole `DATA_DIR` volume. SQLite runs in WAL mode; copy the `.db`,
`-wal` and `-shm` files together (or stop the service first).

## Main API

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/signup` | start a sign-up and e-mail a 6-digit code (no account yet) |
| POST | `/api/email/verify` | check the code, create the account, return the login token |
| POST | `/api/email/resend` | send a new code (60 s cooldown, 5 per hour per address) |
| POST | `/api/login` | email + password + Workspace ID (also resumes an unfinished verification) |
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
| POST | `/api/flow/checkout` | create a provider-agnostic checkout (CEO) |
| POST | `/api/flow/confirm` | mock confirmation; activates Flow (CEO) |
| GET/POST | `/api/phone/*` | Twilio Verify flow (admin endpoints require approval) |

## Tests

```bash
pip install pytest
pytest -q
```

## Known limitations / next steps

- Accounts created before e-mail verification existed were not verified. There is no
  password reset yet; it can reuse the same code flow.
- Brevo can only send from an address you verified. Without your own domain, mail from a
  free address (e.g. Gmail) may land in spam; add a custom domain before a public launch.
- SQLite is fine for small teams. The workspace refresh polls `/api/data`; if a
  workspace grows beyond a few dozen active users, move to Postgres and
  WebSockets/SSE for chat.
- The frontend lives in `HTML_TEMPLATE` inside `Tasko.py`. Splitting it into
  `templates/app.html` + `static/` files is the natural next refactor.
- Role changes take effect on the next status poll (about 10 seconds).
