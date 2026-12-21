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
| Feeds (feature 2) | `feed.fetched`, `feed.refreshed`, `feed.imported`, `feed.reparsed`, `feed.settings_changed`, `feed.refresh_requested` |
| Advisories (feature 2) | `advisory.created`, `advisory.revised`, `advisory.withdrawn`, `advisory.rejected` |
| Devices (feature 2) | `device.created`, `device.updated`, `device.archived`, `device.restored`, `device.import_previewed`, `device.imported`, `device.import_cancelled` |
| Marks (feature 2) | `match.marked`, `match.mark_cleared` |
| Reports (feature 2) | `report.exported` |

Feature 2's actions and their details are in
[its contract](../../002-cve-matching/contracts/audit-events.md).

CSV columns: `occurred_at (UTC), actor, client, action, target, outcome, source_ip, request_id, details`.
