# Contract: audit actions

Names are stable: filters and exports rely on them.

| Group | Actions |
|---|---|
| Requests | `request` (every request, with method and route; no bodies or query values that may hold secrets) |
| Sign-in | `auth.login`, `auth.login_failed`, `auth.locked`, `auth.logout`, `auth.mfa_enrolled`, `auth.mfa_failed`, `auth.recovery_code_used`, `auth.password_changed`, `auth.recovery_codes_created` |
| Refusals | `access.denied` |
| Accounts | `user.created`, `user.disabled`, `user.enabled`, `user.reset`, `user.password_reset`, `user.unlocked` |
| Roles | `role.granted`, `role.changed`, `role.revoked` |
| Clients | `client.created`, `client.renamed`, `client.archived`, `client.restored`, `client.removed` |
| Credentials | `credential.created`, `credential.replaced`, `credential.deleted` |
| Operation | `audit.exported`, `key.rotated`, `key.check_failed` |

CSV columns: `occurred_at (UTC), actor, client, action, target, outcome, source_ip, request_id, details`.
