# Quickstart run (T088, 2026-12-20)

Every scenario in [quickstart.md](../quickstart.md) on a clean Linux host: Docker Engine 29.9,
Compose 5.7, no FMON images, volumes or containers, a fresh clone of `main` at `d878463`, host
name `localhost` (Caddy's own certificate). The browser steps were driven by Playwright.

## Timing (SC-001: under 30 minutes)

| Step (docs/install.md) | Elapsed |
|---|---|
| Clone and fill in `.env` | 0:01 |
| `docker compose build` | 0:12 |
| Key file created, owner and mode set | 0:13 |
| `docker compose up -d --wait` (pulls PostgreSQL 18 and Caddy 2) | 0:30 |
| `create-admin` | 0:31 |
| Signed in with a second factor, recovery codes shown | 0:33 |

The machine time from a clean server to first sign-in is well under a minute. The base images
(`python:3.13-slim`, uv) were already pulled, which adds about a minute on a normal connection.
Reading the install document and typing the commands by hand is the rest of the budget; with five
steps and no choices beyond the host name, that is comfortably inside 30 minutes.

## Scenarios

| Check | Result |
|---|---|
| First sign-in | Pass. A second `create-admin` is refused: `FMON is already set up`. |
| Lockout | Pass. After 5 wrong passwords: "Too many attempts". The right password is then refused too. `/audit` shows `auth.login_failed` and `auth.locked` for the email tried. |
| Separation | Pass. Clients A and B, a Viewer on A. As the Viewer, B's page, credentials and new-credential URLs answer `404`. "Client B" and B's id appear on none of `/clients`, `/audit`, `/account`, A's pages or the export. |
| Read-only role | Pass. No add link for the Viewer; `GET` and `POST` of A's new-credential page answer `403`, recorded as `access.denied` on Client A. |
| Secrets | Pass. A saved secret is in neither a plain `pg_dump`, the container logs, the audit page nor the export. |
| Wrong key | Pass. With another key file, `app` does not start and keeps restarting, logging the reason. With the right key it starts healthy again. |
| Audit | Pass. Filtered by the Viewer: the export has the same 23 entries as the database. `POST` and `DELETE` on `/audit` are refused. |
| Automated tests (Compose) | Pass. 417 passed, 2 skipped, in 3 min 14 s. |

## Found and changed

- The wrong-key log line only said `the key file does not contain key <id>`. It now adds that
  this is not the key the database was set up with, and to put back the saved key file.
- The Set up block in quickstart.md had drifted from docs/install.md (no database passwords or
  secret key, no `-T` on `generate-key`, no key owner and mode). It now points to install.md.
- The quickstart did not say that a user added from Users must change their temporary password
  before other pages open. It does now.

## Specific to the cloud test machine (not product issues)

That machine's network blocks `ghcr.io` downloads and inspects TLS, so the uv image was rebuilt
from PyPI and the Python image given the proxy's certificate, with builds on the host network.
None of that is in the repository.
