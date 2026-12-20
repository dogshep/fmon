# Contract: server console commands

Run as `docker compose run --rm app fmon <command>`. Each is audited with actor `console`, except `generate-key`, which needs no database or existing key and is not recorded (it stores nothing). `check-key` runs before every start and records only a failure; storing the check value on its first run is not recorded. A command whose email or password is rejected is recorded as `failed`. Secrets are prompted for, never passed as arguments. Exit code 0 on success, non-zero with a reason otherwise.

| Command | Does |
|---|---|
| `generate-key` | print a new encryption key; stores nothing |
| `create-admin` | create the first platform administrator and first client; refused once any user exists |
| `reset-mfa <email>` | remove a second factor and end sessions |
| `reset-password <email>` | set a temporary password (prompted), end sessions, clear a sign-in block |
| `unlock <email>` | clear a sign-in block |
| `check-key` | verify the key against stored data; runs before the web server starts |
| `rotate-key` | re-encrypt everything with the first key in the key file |

Feature 2 adds `worker`, `feeds refresh|import|status` and `match recalc`: see [the feature 2 contract](../../002-cve-matching/contracts/cli.md).
