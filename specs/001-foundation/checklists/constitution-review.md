# Constitution and security review: Foundation

**Reviewed**: 2026-12-19, by reading all of `fmon/`, the migrations and the deployment files.
The same author wrote the code, so this is not an independent review.

## III. Client separation

- [x] No unscoped query outside console commands. `platform_scope()` is used only by
  `create-admin` and `rotate-key`. Requests get their scope from the signed-in user's roles.
  Accounts, second factors, recovery codes, sessions and key checks are platform-wide.
- [x] Scoped tables (`client`, `role_assignment`, `credential`, `audit_entry`) have row-level
  security. The one exception is a function that answers true or false
  ([ADR 3](../../../docs/adr/0003-client-separation-in-the-database.md)).
- [x] The route matrix and RLS tests cover cross-client access.
- [ ] A Client Administrator learns nothing about other clients: **not fully**, see open items 1 and 2.

## IV. Secrets

- [x] Credentials and TOTP seeds are encrypted; passwords, recovery codes and session keys are
  hashed. The key is outside the database.
- [x] Logs get exception types and stack frames, never values. Gunicorn and Caddy keep no access
  log. Error pages carry no detail.
- [x] Sign-in text that is not an email address is no longer stored (fixed in this review).
- [x] Traffic leaves the host only through Caddy over HTTPS; inside it, Unix sockets.
  Not run yet (T041 to T044).

## V. Audit

- [x] Every request and every change to accounts, roles, clients and credentials has an entry in
  the same transaction.
- [x] Failed console commands are recorded (fixed in this review).
- [x] Changes with no entry of their own, all internal: the key check value on first start, an
  unconfirmed second-factor seed, the last used code period, sessions, failure counters and
  `migrate`.
- [x] Entries cannot be changed or removed through the application.

## Security review

Fixed:

| Finding | Fix |
|---|---|
| Unlimited current-password guesses on `/account` with a borrowed session | counted like sign-in failures |
| A password typed in the email field was stored | not stored unless it is an email address |
| Failed `reset-mfa`, `reset-password`, `unlock` left no entry | recorded as `failed` |
| Browsers could cache pages naming clients and users | `Cache-Control: no-store` |
| CSRF failure page broke the new Content Security Policy | own template |

Open, for the maintainer to decide:

1. **Adding an existing email shows that account.** The response is the same as for a new
   account, but the user page then shows the existing name and that a second factor is set up.
   Changing this needs a design change, such as an invitation the person accepts.
2. **Client names are unique across clients**, so a rename can reveal that a name is taken.
3. **An account with no role anywhere** can be added by any Client Administrator, who may then
   set its password and reset its second factor. A role given to it later on another client
   would be usable by that administrator. This follows the rule in the data model.
4. Creating new recovery codes does not ask for the password again.
5. Three web workers: slow request bodies or several large exports could stall the site. Caddy
   sets no body size limit or buffering.
6. Anyone who can reach the site can grow the audit log, as every request is recorded.
7. Row-level security lets any member of a client change its credential rows; that Viewers cannot
   is enforced by the application only.
8. A Client Administrator does not see their own unfiltered audit export in the log.
9. Dependencies were not scanned for known vulnerabilities, and nothing was run under
   Docker or Caddy.
