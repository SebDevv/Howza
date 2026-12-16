# Howza

How-to guides with checklists, inventories, accounts and email confirmation codes.

## Run it

```bash
python3 server.py
```

Then open http://127.0.0.1:8765. Needs Python 3.9+ and nothing else.

Accounts, progress and saved guides are stored in `howza.db` (SQLite) next to the server.

## Sending real confirmation emails

Without email settings the server runs in **dev mode**: the 6-digit code is printed in the
terminal and shown on the confirmation screen. To send real emails, set these before starting:

| Variable    | Example                    | Notes                                  |
|-------------|----------------------------|----------------------------------------|
| `SMTP_HOST` | `smtp.resend.com`          | Any SMTP provider works                |
| `SMTP_PORT` | `587`                      | 587 = STARTTLS, 465 = SSL              |
| `SMTP_USER` | `resend`                   | Your provider's SMTP username          |
| `SMTP_PASS` | your SMTP password/API key | Keep it out of source control          |
| `SMTP_FROM` | `Howza <hello@yourdomain>` | Must be a sender your provider allows  |

```bash
SMTP_HOST=smtp.example.com SMTP_PORT=587 SMTP_USER=... SMTP_PASS=... SMTP_FROM="Howza <hello@yourdomain>" python3 server.py
```

When hosting it publicly, put it behind HTTPS and set `HOWZA_SECURE=1` so the session cookie
is marked Secure. `HOWZA_HOST`, `PORT` and `HOWZA_DB` change the bind address, port and database path.

## How accounts work

- Sign up with name, email and password (8+ characters). Passwords are hashed with PBKDF2.
- A 6-digit code is emailed; it expires after 15 minutes, allows 5 tries, and can be resent every 30 seconds.
- Logging in to an unconfirmed account sends a fresh code.
- Visitors can browse and read guides; ticking steps, ticking inventory and saving guides need an account.
- The theme (device, light or dark) is remembered in the browser.

When the page is opened without this server (for example as a Claude artifact) it falls back to a
demo mode: accounts are kept in that browser only and the code is shown on screen.
