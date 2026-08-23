# CODE RED — Self-Hosting Guide

This is the CODE RED vulnerability-triage game with a real authenticated
backend (Flask + PostgreSQL) underneath the original frontend. This guide
walks through hosting it entirely on your own machine, step 0 to a working
login, including how to pick your own admin path, how `TRUSTED_ORIGINS`
works and how to fix it, and the errors people actually hit while setting
this up.

---

## Step 0 — What you need installed first

- **Python 3.11, 3.12, or 3.13** (not 3.14 yet — `psycopg2-binary` doesn't
  have a compiled wheel for it as of this writing, and building it from
  source fails on 3.14 due to a removed CPython internal symbol). Check
  what you have:
  ```bash
  python3 --version
  ls /usr/bin/python3*
  ```
  If your system defaults to 3.14 (common on rolling-release distros like
  Kali after an `apt upgrade`), use an explicit older version when creating
  the venv in Step 2, e.g. `python3.13 -m venv venv`.

- **PostgreSQL development headers**, needed to build `psycopg2-binary`:
  ```bash
  sudo apt update && sudo apt install -y libpq-dev python3-dev build-essential
  ```

- **Docker + the Compose plugin**, to run PostgreSQL locally without
  installing it system-wide:
  ```bash
  sudo apt install -y docker.io docker-compose-plugin
  ```
  If `docker compose up -d` later fails with `unknown shorthand flag: 'd'`,
  it means the Compose *plugin* specifically is missing — installing just
  `docker.io` isn't enough, you need `docker-compose-plugin` too.

---

## Step 1 — Get the project files

Unzip the project and `cd` into it:
```bash
cd ~/Desktop
unzip code_red_secure.zip
cd code_red
```

---

## Step 2 — Create the virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

Verify you're actually inside the venv before continuing:
```bash
which python   # should print .../code_red/venv/bin/python
which flask    # should print .../code_red/venv/bin/flask, NOT /usr/bin/flask
```

If `which flask` still points at `/usr/bin/flask`, deactivate and
reactivate the venv (`deactivate` then `source venv/bin/activate`) before
going further — otherwise later steps will silently use the wrong,
system-wide Flask install instead of the one in your venv.

---

## Step 3 — Install dependencies

```bash
pip install -r requirements.txt
```

If this fails building `psycopg2-binary` with an error like
`fatal error: libpq-fe.h: No such file or directory`, you skipped the
`libpq-dev` install in Step 0 — go back and install it, then re-run this
command.

---

## Step 4 — Configure your `.env`

```bash
cp .env.example .env
```

### Generate your session secret (required — the app refuses to start without it)
```bash
sed -i "s|^SESSION_SECRET=.*|SESSION_SECRET=$(python -c 'import secrets; print(secrets.token_urlsafe(48))')|" .env
```

### Pick your own admin panel path

`ADMIN_PANEL_PATH` is a random URL segment (e.g. `/adminkingha`) used as
the entry door to the admin panel. **This is obscurity only — real
protection is the session + role check on the server, which applies no
matter what the path is.** You can set it to anything you'll remember:

```bash
sed -i "s|^ADMIN_PANEL_PATH=.*|ADMIN_PANEL_PATH=adminkingha|" .env
```

Replace `adminkingha` with whatever you want. Avoid anything too guessable
(`admin`, `panel`, `dashboard`) if you're exposing this beyond localhost —
if you'd rather have a random one, generate it instead:
```bash
sed -i "s|^ADMIN_PANEL_PATH=.*|ADMIN_PANEL_PATH=$(python -c 'import secrets; print(secrets.token_hex(16))')|" .env
```

### Fix `TRUSTED_ORIGINS`

This is the setting behind the `untrusted_origin` error people hit most
often. Every state-changing request (sign up, login, submitting an answer,
etc.) is only accepted if the browser's `Origin` header **exactly**
matches one of the origins listed here — scheme, host, and port all have
to match character-for-character. `http://localhost:5000` and
`http://127.0.0.1:5000` are two different origins to a browser even though
they point at the same machine.

Set it to match **exactly** how you'll access the app in your browser:

**Local access only (covers both `localhost` and `127.0.0.1`):**
```bash
sed -i "s|^TRUSTED_ORIGINS=.*|TRUSTED_ORIGINS=http://localhost:5000,http://127.0.0.1:5000|" .env
```

**Also accessing from another device on your LAN** (after doing the
`host="0.0.0.0"` change in Step 8 below) — add your machine's LAN IP,
find it with `ip addr`:
```bash
sed -i "s|^TRUSTED_ORIGINS=.*|TRUSTED_ORIGINS=http://localhost:5000,http://127.0.0.1:5000,http://192.168.1.42:5000|" .env
```

**Also using a Cloudflare tunnel** (Step 9 below) for a public URL — add
that too, once you have the tunnel's generated address:
```bash
sed -i "s|^TRUSTED_ORIGINS=.*|TRUSTED_ORIGINS=http://localhost:5000,http://127.0.0.1:5000,https://your-tunnel-name.trycloudflare.com|" .env
```

Comma-separated, no spaces between entries. You can always check what's
currently set:
```bash
grep TRUSTED_ORIGINS .env
```

**Any time you change `.env`, you must restart `python run.py`** for the
new values to take effect — environment variables are only read once, at
startup.

### If you're serving over plain HTTP (no HTTPS) locally

Leave this as-is in `.env`:
```
SESSION_COOKIE_SECURE=false
```
Secure cookies are only ever set by the browser over `https://`. If this
is `true` while you're on `http://`, the browser silently refuses to set
the login/CSRF cookies at all, and every request will fail. Only set this
to `true` once you're actually behind HTTPS (e.g. via the Cloudflare
tunnel in Step 9, or a real domain with a certificate).

---

## Step 5 — Start PostgreSQL

```bash
docker compose up -d
docker compose ps    # confirm the "db" service shows healthy
```

If it doesn't come up healthy within a few seconds, check the logs:
```bash
docker compose logs db
```

---

## Step 6 — Initialize the database

```bash
export FLASK_APP=app
flask init-db
flask seed-challenges
```

`init-db` creates all tables (users, sessions, challenges, attempts,
completions, Hall of Fame settings, admin audit log). `seed-challenges` is
idempotent — safe to re-run any time, it upserts by challenge ID rather
than duplicating.

---

## Step 7 — Create your admin account

There is no admin username/password in any config file — admin accounts
can only be created through this CLI command (registration through the
website can never create one, by design). Run this once:

```bash
printf 'sudais\nsudais@example.com\nSudaisKing2026!\nSudaisKing2026!\n' | flask create-admin
```

This creates username `sudais` with password `SudaisKing2026!`. To use
your own values instead, change the four lines in the `printf` (in order:
username, email, password, confirm-password). The password must be at
least 12 characters and mix 3 of: lowercase, uppercase, digits, symbols.

**Forgot the password later and need to reset it** (keeps the same
username):
```bash
export FLASK_APP=app && echo "
from app import db
from app.models import User
from app.security import hash_password
u = User.query.filter_by(username='sudais').first()
if u:
    u.password_hash = hash_password('YourNewPassword123!')
    db.session.commit()
    print('password reset for', u.username)
else:
    print('no user with that username')
" | flask shell
```

**Check which accounts are admins** at any point:
```bash
export FLASK_APP=app && echo "
from app.models import User
for u in User.query.filter_by(role='ADMIN').all():
    print(u.username, u.email, 'disabled' if u.is_disabled else 'active')
" | flask shell
```

---

## Step 8 — Run it

```bash
python run.py
```

Visit **http://localhost:5000** (or `http://127.0.0.1:5000` — whichever
you put in `TRUSTED_ORIGINS`). Sign up as a normal user to play, or log in
with your admin account and open the Dashboard — an "Admin panel" button
appears there for admins only, or go directly to
`http://localhost:5000/<your ADMIN_PANEL_PATH>` (redirects to `/admin-panel`
after confirming your session + role server-side).

The server runs in the foreground — closing the terminal stops it. To keep
it running in the background instead: `python run.py &`, or use `screen`/
`tmux`.

### Exposing it to other devices on your network

By default the server only listens on `127.0.0.1` (this machine only). To
let your phone or another computer on the same WiFi reach it, edit the
last line of `run.py`:
```python
app.run(host="0.0.0.0", port=port, debug=debug)
```
Then find your LAN IP (`ip addr`) and visit `http://<that-ip>:5000` from
the other device. Don't forget to add that IP to `TRUSTED_ORIGINS` too
(see Step 4).

---

## Step 9 — (Optional) Get a public URL without deploying anywhere

A tunnel gets you a real `https://` URL pointing at your local machine,
with zero hosting setup:

```bash
curl -Lo cloudflared.deb https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb
sudo dpkg -i cloudflared.deb
```

With `python run.py` already running in one terminal, open a second
terminal and run:
```bash
cloudflared tunnel --url http://localhost:5000
```
It prints a `https://something-random.trycloudflare.com` URL. Add that
exact URL to `TRUSTED_ORIGINS` in `.env` (see Step 4) and restart
`python run.py` for it to actually accept requests through the tunnel.
This URL changes every time you restart the tunnel unless you set up a
named tunnel with a free Cloudflare account.

---

## Running the security test suite

```bash
pytest -v
```
Runs against an in-memory SQLite database for speed. Point `DATABASE_URL`
at your real Postgres and re-run before trusting this in anything beyond
local testing — a couple of behaviors (case-insensitive unique indexes,
transaction/locking semantics) differ slightly between SQLite and
Postgres.

---

## Troubleshooting — errors you might actually hit

**`RuntimeError: SESSION_SECRET is not set`**
`.env` either doesn't have `SESSION_SECRET` set to a real value, or you
didn't restart `python run.py` after setting it. Re-run the `sed` command
from Step 4, verify with `grep SESSION_SECRET .env`, restart.

**`untrusted_origin` on sign up / login / any action**
`TRUSTED_ORIGINS` doesn't exactly match the address in your browser's URL
bar. Fix per Step 4 above. Check your browser's DevTools → Network tab →
the failing request → Request Headers → `Origin` to see exactly what your
browser is sending, and match that precisely.

**`csrf_missing` or CSRF errors on every action**
Almost always `SESSION_COOKIE_SECURE=true` while running on plain
`http://`. Set it to `false` for local HTTP use (see Step 4).

**`fatal error: libpq-fe.h: No such file or directory` during `pip install`**
Missing `libpq-dev` — install it (Step 0), then re-run `pip install`.

**`error: implicit declaration of function '_PyInterpreterState_Get'`
during `psycopg2-binary` build**
You're on Python 3.14, which `psycopg2-binary` doesn't support yet. Rebuild
the venv with an older Python (Step 2 note).

**`unknown shorthand flag: 'd'` from `docker compose up -d`**
The Compose *plugin* isn't installed (`docker-compose-plugin`), even if
plain `docker` is. Install it (Step 0).

**`ModuleNotFoundError: No module named 'flask'` when running `python run.py`**
Your venv doesn't actually have the packages installed — usually because
an earlier `pip install -r requirements.txt` failed partway through (a
single failing package aborts the whole install) and you didn't notice.
Scroll up in that install's output for the real error, fix it, re-run
`pip install -r requirements.txt`.

**Admin panel shows nothing / redirects to `/login?next=/admin-panel`**
That's the server correctly refusing to show the page because you're not
logged in — not a bug. Log in with an admin account first, then visit the
admin path again.

**Admin button doesn't appear on the Dashboard even though you're logged in**
The account you're logged in as isn't actually an admin — it was probably
created via the public sign-up form (always creates a normal user), not
via `flask create-admin`. Check with the "which accounts are admins"
command in Step 7.

---

## Environment variables reference

| Variable | Purpose |
|---|---|
| `SESSION_SECRET` | Signs sessions. App refuses to start without a real one (32+ chars). |
| `DATABASE_URL` | PostgreSQL connection string. |
| `ADMIN_PANEL_PATH` | Your chosen entry path to the admin panel (obscurity only — real gate is session+role). |
| `TRUSTED_ORIGINS` | Comma-separated exact origins allowed to make state-changing requests. |
| `SESSION_COOKIE_SECURE` | `true` only once served over HTTPS; `false` for local HTTP. |
| `SESSION_COOKIE_SAMESITE` | `Lax` is fine for normal use. |
| `PASSWORD_MIN_LENGTH` | Minimum password length enforced at registration and admin resets. |
| `RATELIMIT_STORAGE_URI` | `memory://` is fine for a single always-on process like this; only needs Redis if you scale to multiple worker processes. |

---

## Known limitations

- `flask init-db` uses `create_all()`, not real migrations — fine for
  first boot, wire up Alembic before changing the schema on a database
  with real data in it.
- `RATELIMIT_STORAGE_URI=memory://` only rate-limits within a single
  process — fine for `python run.py` as a single always-on server, but
  won't coordinate correctly if you ever run multiple worker processes
  behind something like gunicorn with `--workers > 1`.
- No email-based password reset — admin password reset (Step 7) is the
  account-recovery path for now.
- The `login_failures` table used for progressive login lockout is never
  pruned; add a periodic cleanup job if this runs long-term with real
  traffic.
