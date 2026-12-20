# Contract: web routes

Server-rendered pages; HTMX requests use the same routes and checks. No JSON API in this feature. Views call a service layer that does the permission check, so later entry points (FR-016) reuse it.

| Route | Purpose | Who |
|---|---|---|
| `/login`, `/logout` | password, then second factor | anyone / signed in |
| `/mfa/setup`, `/mfa/verify` | enrol, enter code or recovery code | after password |
| `/account` | change own password, new recovery codes | signed in |
| `/` | redirects to `/account` | signed in |
| `/users`, `/users/new`, `/users/<id>` | create, disable, reset, set a temporary password, assign roles; changes to `/users/<id>` are a `POST` with `action` = `disable`, `enable`, `reset`, `password`, `grant`, `change`, `revoke`, `promote` or `demote` | Platform Admin, Client Admin (limited) |
| `/clients`, `/clients/<id>` | list and view | assigned users |
| `/clients/new`, `/clients/<id>/archive`, `/clients/<id>/restore`, `/clients/<id>/remove` | lifecycle; `GET` on archive and remove asks for confirmation | Platform Admin |
| `/clients/<id>/rename` | rename | Platform Admin, Client Admin |
| `/clients/<id>/credentials[/new \| /<cid>/replace \| /<cid>/delete]` | credentials | view: all assigned; change: Engineer and above |
| `/audit`, `/audit/export.csv` | filter by user, client, action, time; export | Platform Admin, Client Admin |
| `/healthz` | database and key check; returns no data | anyone |

The permission table is in the [data model](../data-model.md).

## Rules for every route
- Deny by default: a route with no declared permission is refused, and a test fails.
- No access to a client or its records: `404`, the same as if it did not exist.
- Access to the client but not the action: `403`.
- Changes are `POST` with a CSRF token. `/` and `/healthz` answer `GET` and `HEAD` only.
- A user without a confirmed second factor can reach only `/mfa/setup` and `/logout`.
- A user who must change their password can, after the second factor, reach only `/account` and `/logout`.
- No response, form or export ever contains a saved secret.
- Pages are sent with `Cache-Control: no-store`; every response carries a Content Security Policy that allows only FMON's own static files, and refuses framing.
- Wrong current passwords on `/account` count like failed sign-ins: the fifth blocks the account and address and ends the session.
- Text in the sign-in email field that is not an email address is not stored or logged.
- CSV export neutralises cells that a spreadsheet would read as formulas.
- Every request is audited, including `/healthz` failures; successful health checks are not recorded, as they come from the server itself. Static files that load (status below 400) are not recorded either; a missing or refused one is.
