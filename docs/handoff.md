# Handoff (2026-12-21, feature 2 polish)

## Done
- Vision, roadmap, constitution 1.0.0, feature 1 spec, plan and tasks.
- Feature 1 phases 1 to 6: all four user stories are built.
- Phase 7: T074 to T086 are done (the CI change in T081 has not run yet). 412 tests
  (including the million-entry one) and ruff pass on the development PC.
- `/audit` was checked in a browser: HTMX filtering, paging, back, export, a bad filter,
  a phone-width screen, no console errors. Sign-in with second-factor setup, clients,
  adding a credential, users and account pages were also looked at.
- Reviews: [constitution-review.md](../specs/001-foundation/checklists/constitution-review.md)
  lists what was fixed and what is open.

## Verified with Docker (2026-12-20)
- CI is green on GitHub: `test`, `compose` and `compose-tests` all passed on the first push.
- T041 to T045 and T087: `docs/install.md` was followed end to end on Linux (Docker 29,
  PostgreSQL 18, Caddy 2): build, key, start, interactive `create-admin` (a second run is
  refused), browser sign-in with second-factor setup, Caddy root certificate copy, backup,
  restore onto empty volumes, upgrade, key replacement with `rotate-key` (one credential
  and one second factor re-encrypted, the app starts with only the new key), `unlock`,
  `reset-password` and `reset-mfa`. A saved credential's secret was in neither a plain
  `pg_dump` nor the container logs. Tests under Compose: 410 passed, 2 skipped.

## Quickstart run (T088, 2026-12-20)
- Every quickstart scenario passed on a clean Linux host. Clean server to first sign-in with a
  second factor took 33 seconds of machine time (SC-001). Tests under Compose: 417 passed,
  2 skipped. Details: [quickstart-run.md](../specs/001-foundation/checklists/quickstart-run.md).
- Changed: the wrong-key error now says to put back the saved key file; quickstart.md points to
  install.md for setup and mentions the temporary password a new user must change first.

## Not verified
- No dependency vulnerability scan. Export time for a very large log was not measured.

## For the maintainer to decide
See "Open" in the review. The main one: adding an email that already has an account shows a
Client Administrator that account's name and second-factor state.

Feature 2, result rule 6 (to check): the data model says a version is not affected when it is
"past every affected interval on its branch with a fix named for that branch".
`fmon/matching/rules.py` reads it as "past the affected interval just below the version, with a
fix named between that interval's end and the version". Example: Palo Alto lists 11.1 as
affected from 11.1.0 up to 11.1.2-h18 and from 11.1.3 up to 11.1.6-h1. Read literally, 11.1.2-h20
would be unknown, because a later affected range exists above it. Read this way it is not
affected, because 11.1.2-h18 fixes it. A version below every affected range on a listed branch is
still unknown (rule 8). If you agree, the data model's wording should change to match; if not,
`_past_with_fix` in `rules.py` and the oracle that made `tests/fixtures/known-answers.json`
change instead.

## Feature 2 progress (2026-12-20)
Phases 1 and 2 and user story 1 (T001 to T034) are built: the MVP. Advisories stored from
vendor CSAF files are matched against devices and shown per client on `/advisories/<id>`.
- Vendor modules: `fmon/vendors/fortinet` and `fmon/vendors/paloalto` (versions, CSAF parsers,
  model list); shared CSAF reading in `fmon/vendors/csaf.py`; the core sees only
  `fmon/vendors/base.py` and the registry (`tests/vendors/test_core_is_neutral.py`).
- The model list (100 F and G models) comes from the FortiOS 7.4.9, 7.6.0 and 7.6.4 release
  notes. FortiWiFi and Rugged short names keep their prefix (`FWF-60F`) so that none repeat.
- Result rules: `fmon/matching/rules.py`. Rule 6 reads "past the affected range below the
  version, with a fix named in between", so a gap between two ranges on one branch (Palo Alto
  hotfix lines) is not affected when its fix is named. A version below every range on a listed
  branch stays unknown (rule 8).
- Known-answer set: 31 advisories and 59 devices in `tests/fixtures/`; the expected results in
  `known-answers.json` came from a separate small oracle written from the data model's rules.
- `fmon/devices/services.create` has no permission check yet; user story 5 adds the pages
  and checks. Advisories can only be loaded by code until user story 2 (`fmon feeds import`).

User story 2 (T035 to T054) is built: advisories are fetched and kept current.
- `fmon/feeds/http.py` is the only outside client: HTTPS, a host allow-list per source,
  redirects checked, size limits, one `feed.fetched` audit entry per call.
- Vendor feed code: `fmon/vendors/<vendor>/feed.py` (`discover`, `fetch`, `backfill_ref`,
  `stored_ref`, `advisory_ids`, `claims`); `backfill_cpes` maps each NVD CPE to a product.
- `fmon/feeds/refresh.py`: a run fetches everything first and stores everything in one
  transaction afterwards, so a failed source or a stop changes nothing for it. The backfill
  pages NVD by CPE, then fetches a few advisories per step; a Fortinet advisory whose page has
  no CSAF link is stored with no ranges (every device of its product unknown). An advisory
  whose page cannot be read is tried 3 times, then listed in the cursor's `gave_up`.
- `fmon/feeds/worker.py` (`fmon worker`): queue every 30 s, refresh when due, weekly sweep,
  backfill in between. `/feeds/refresh` only sets `next_refresh_at` (the app has no network).
- The NVD key lives in `FeedSettings.ciphertext/nonce/key_id`; `rotate-key` moves it too.
  Audit details cannot use names containing "key" (they are masked), hence `nvd_api` and
  `feed_settings`.
- Commands: `fmon feeds refresh|import|status`, `fmon match recalc [--all]`.
- Compose: the `worker` service is the only one on a network (`egress`);
  `tests/security/test_compose_network.py` checks this. `pyyaml` is a new dev dependency.
- The live Palo Alto files differ from the US1 fixtures (research section 2, "Checked again");
  `fmon/vendors/paloalto/csaf.py` now reads both, with `sparse-fixes.json` as the test.
- Not tried against the live sites from a running install yet: Shep wants a live test once
  the device list pages (US5) are built too.

User story 5 (T055 to T062) is built: device pages and spreadsheet import.
- `fmon/devices/services.py`: `add`, `edit`, `archive`, `restore` check `device.manage`;
  `create` and `update` keep the data rules for them and for the import. A changed version
  clears open marks (`match.mark_cleared`, actor `system`, reason `version_changed`).
- The form offers listed models in a select (short name first) and a typed field for any
  other model; a product is posted as `vendor:product`.
- `fmon/devices/importing.py`: a device is matched by serial, or by name when the row has
  none. A row with an unreadable version is rejected in the import (a person can still save
  one by hand, where it shows as unknown). Template rows starting with `#` are skipped.
- The device page lists stored match rows only; the fix-all version and the fleet view come
  with US3.

## Live test (2026-12-20, on Hestia)
- Feeds, backfill, import and device pages ran against the real sources.
- Found and fixed: the worker log was empty (root logger at WARNING); older advisories had no
  version ranges, so FMON now takes NVD's when the vendor file has none (research section 5);
  device value times lacked a space.

## User story 3 (T063-T070)
- `/fleet` (`fmon/matching/fleet.py`): open matches of the user's clients, counts by result and
  severity, devices worst first. Each read is of one table (matches, devices, clients, marks,
  revisions, CVEs) and they are joined and sorted in Python. Joins in SQL took 70 s at 50,000
  matches when the planner's statistics dated from smaller tables, as in the full test run
  in CI; this is under 1 s (`tests/matching/test_performance.py`, marked slow). Keep big
  pages free of SQL joins and long id lists.
- A match's score and severity are the vendor's, else the highest NVD values of its CVEs.
  `marked=1` shows matches with a mark in force (not cleared, review date not passed).
- The device page shows the lowest version on its branch that fixes every affected,
  conditional or older-branch advisory (unknown ones do not count), or "no single version".
- Exports (`fmon/matching/export.py`) build their rows in the request, in the user's scope, and
  record `report.exported` once per client in the file, or once platform-wide when empty.

## User story 4 and fixes after it (2026-12-21)
- Marks (`fmon/matching/marks.py`, `/matches/<id>/mark`): mitigated or risk accepted, with a
  reason and an optional review date. A revision that changes only the score or notes keeps a
  mark; a change to the device's version or the advisory's ranges clears it.
- "FortiOS 7.2 all versions" is read as the whole branch, capped at a named fix (PR 16).
  `fmon feeds reparse` reads stored vendor files again with the current parsers (PR 17).

## Phase 8, polish (T075 to T082, 2026-12-21)
- Route matrix: every page, exports included, must not change when another client gains
  devices (no counts leak). Filter forms are checked to work without JavaScript.
- `tests/network_guard.py`, installed for the whole test run from `tests/conftest.py`: notes
  every feed request and fails the run if one went to a host that is not a source's; refuses
  socket connections away from the test machine. A new test that needs a real network
  connection will fail by design.
- Constitution and security review:
  [constitution-review.md](../specs/002-cve-matching/checklists/constitution-review.md). Five
  findings fixed; three open items for the maintainer.
- ADRs 4 to 6: the worker as the only service with network, where version ranges come from,
  big pages read one table at a time.
- Vendor source keys now come from the registry (`fmon.vendors.keys()`) in refresh, the
  `fmon feeds` command and the feeds page.

## Next
- T083: run every scenario in `specs/002-cve-matching/quickstart.md` on a connected host,
  including one real refresh, and record it in `checklists/quickstart-run.md`. The cloud
  sessions cannot reach the vendor sites.
- Confirm on Hestia that older Fortinet advisories get NVD ranges after a full refresh, and run
  `fmon feeds reparse` once after pulling.
- Then feature 3, the FortiManager connector.

- Every view needs `@access(...)` from `fmon.access`, or it is refused.
- Every new route goes in `ROUTES` in `tests/isolation/test_route_matrix.py`.
- Code outside a signed-in request sees no rows without a scope from `fmon.scope`.
- Templates cannot use inline scripts, styles or event handlers (Content Security Policy).

## Run the tests (Windows)
PostgreSQL 18 is installed. A private throwaway cluster lives in `.devdb/` on port 5433, with
its settings in `.env` (both ignored by git). Start it, then test:

```powershell
& "C:\Program Files\PostgreSQL\18\bin\pg_ctl.exe" -D .devdb\data -o "-p 5433 -c listen_addresses=127.0.0.1" -l .devdb\server.log start
```

```powershell
uv run --env-file .env pytest
```

For the web pages, set `FMON_DEBUG=1` and use `uv run --env-file .env fmon runserver`
(run `fmon migrate` first).

## Added beyond the design documents
- Audit action `auth.recovery_codes_created`; route `/` redirects to `/account`.
- `/` and `/healthz` answer `GET` and `HEAD` only (the route matrix found they took `POST`).
- `/users/<id>` takes every account change as a `POST` with an `action` field (in
  `contracts/web.md`); making and removing platform administrators is `promote` and `demote`,
  recorded as `role.granted` and `role.revoked` with `role: platform_admin` and no client.
- Nobody can disable, reset or set a temporary password on their own account from
  `/users`; they get a message instead.
- Adding a user records `user.created` platform-wide and `role.granted` on the client, so a
  Client Admin's audit view is the same whether the email was new or already existed. The
  existing-email path also hashes the password, so timing does not tell them apart.
- `permissions.allows()` answers the same question as `check()` without recording a
  refusal; templates use it to hide buttons only.
- Credential names are unique within a client ignoring case. A database trigger stops a
  credential moving to another client. Replacing can also change the username.
- Removing a client records `credential.deleted` for each credential it deletes.
- The audit user filter is the actor's email (or `console`, `anonymous`). Failed sign-ins
  have actor `anonymous`; the email tried is in the target column.
- `audit.exported` is recorded on the client filtered by, so its administrators see it;
  an export without a client filter is platform-wide, visible to platform administrators only.
- The export holds entries up to the moment it was asked for.
- Added in Phase 7: security headers (`fmon/headers.py`), a limit on current-password guesses
  on `/account`, failed console commands in the audit log
  ([ADR 3](adr/0003-client-separation-in-the-database.md) records the separation design).

- After the click-test (2026-12-20): archiving asks for confirmation on its own page; a
  Client Administrator cannot change or remove their own role and is not shown account
  actions they would be refused; static files that load are not recorded in the audit log;
  `/audit` says so when From is not before To.

## Working agreements
- Commit directly to `main`
- All code written fresh; invented test data only
