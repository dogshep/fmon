# Data model: Foundation

All IDs are UUIDs, all times UTC. "Scoped" means protected by row-level security.

## User (platform-wide)
| Field | Rules |
|---|---|
| email | required, unique ignoring case; the sign-in name |
| display_name | required |
| password | Argon2 hash |
| must_change_password | true after someone else sets the password; cleared when the user changes it |
| is_platform_admin | platform-wide role assignment |
| is_active | false = disabled |

State: `pending MFA` (must enrol before anything else) → `active` ↔ `disabled`. A reset removes the second factor and returns the user to `pending MFA`. A password reset sets a temporary password, sets `must_change_password`, ends the user's sessions and clears any sign-in block; the second factor stays. A new account's initial password is temporary too. Accounts are never deleted. The last active platform administrator cannot be disabled or demoted (enforced in one locked transaction).

## SecondFactor
`user` (one each), `secret` (encrypted), `confirmed_at`, `last_used_step` (stops code reuse).

## RecoveryCode
`user`, `code_hash`, `used_at`.

## Client (scoped)
| Field | Rules |
|---|---|
| name | required, unique ignoring case among clients not removed |
| status | `active` ↔ `archived` → `removed` |
| created_at | |

`archived`: hidden from normal lists, read-only. `removed`: platform administrator only, from `archived`, after typing the client name; its credentials and role assignments are deleted, the client row and its audit entries stay.

A single organization gets one client created during setup, so nothing extra is needed (story 2, scenario 3).

## RoleAssignment (scoped)
`user`, `client`, `role` (`client_admin`, `engineer`, `viewer`). Unique on (user, client). Platform Administrator is the flag on User.

| Action on an assigned client | Platform Admin | Client Admin | Engineer | Viewer |
|---|---|---|---|---|
| View client and credential details | yes | yes | yes | yes |
| Add, replace, delete credentials | yes | yes | yes | no |
| Rename client, manage its role assignments | yes | yes | no | no |
| View and export its audit entries | yes | yes | no | no |
| Create, archive, remove clients | yes | no | no | no |

A Client Administrator may create accounts, and may disable, reset or set a temporary password only for accounts whose every assignment is on clients they administer and which are not platform administrators. They see only users assigned to their clients. Adding an email that already exists gives the same response as a new one and reveals nothing about other clients.

## Credential (scoped)
| Field | Rules |
|---|---|
| client | required, cannot change |
| name | required, unique within the client |
| type | `username_password` or `api_token` |
| username | only for `username_password`; not secret |
| secret | encrypted (ciphertext, nonce, key ID); write-only |
| created_at, replaced_at | |

Replace overwrites the secret; delete removes the row. Neither keeps the old secret.

## AuditEntry (scoped, append-only)
| Field | Notes |
|---|---|
| occurred_at | |
| actor_type, actor_id, actor_label | `user`, `console`, `system` or `anonymous` |
| client_id, client_label | empty = platform-wide, visible to platform administrators only |
| action | see [audit events](contracts/audit-events.md) |
| target_type, target_id, target_label | |
| outcome | `success`, `refused`, `failed`, `attempted` |
| source_ip, request_id, details | details are masked before writing |

No foreign keys. Indexes: `(occurred_at)`, `(client_id, occurred_at)`, `(actor_id, occurred_at)`, `(action, occurred_at)`.

## KeyCheck (platform-wide)
One encrypted known value per key ID, used to verify the key at start-up.
