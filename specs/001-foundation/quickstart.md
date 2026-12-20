# Quickstart: validate the foundation

Describes the finished feature. Last run in full on 2026-12-20 (T088); results are in
[quickstart-run.md](checklists/quickstart-run.md).

## Prerequisites
A Linux host or VM with Docker Engine and the Compose plugin.

## Set up
Follow steps 1 to 4 of [docs/install.md](../../docs/install.md): clone, fill in `.env` (host name,
secret key and the three database passwords), build, create the key file with its owner and mode,
start, and run `create-admin`. The install document (FR-017) also covers upgrades and key backup.

A user added from **Users** has a temporary password. They must change it on `/account` before
any other page opens, so do that first for the Viewer in the checks below.

## Scenarios
| Check | Do | Expect |
|---|---|---|
| First sign-in (story 1) | open `https://<host>`, sign in, enrol a second factor | under 30 minutes from a clean server (SC-001); `create-admin` again is refused |
| Lockout | enter a wrong password 5 times | blocked and visible in `/audit` |
| Separation (story 2) | create clients A and B and a Viewer on A; as that user, open B's URL | `404`; B appears nowhere |
| Read-only role | as the Viewer, try to add a credential | refused and recorded |
| Secrets (story 3) | save a credential, then dump the database and read the logs | the secret appears in neither |
| Wrong key | replace the key file, restart | app refuses to start and says why |
| Audit (story 4) | filter by user and export | entries match; no way to edit them |

## Automated tests
```sh
docker compose -f compose.yaml -f compose.test.yaml run --rm test
```
They must include: every route against every role and another client (SC-003); RLS with app checks bypassed; audit write failure rolls back the change; secret absent from database, logs and export; audit search over 100 clients and one million entries in under 3 seconds (SC-006).
