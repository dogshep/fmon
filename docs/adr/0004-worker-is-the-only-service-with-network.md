# 4. The worker is the only service with network access

**Date**: 2026-12-21. **Status**: accepted.

## Context

Feature 2 fetches vendor advisories, NVD CVE details and the CISA known exploited catalogue.
FMON must never contact a firewall or management platform outside a connector (constitution I,
FR-025), every outside call must be audited (V), and installation must stay simple (VIII).
Running fetches in the web app would give every web worker network access and tie a long
download or the backfill to a page request.

## Decision

- A `worker` Compose service runs `fmon worker` from the same image. It is the only service on
  the `egress` network; the app, Caddy's inside network and the database have none
  (`tests/security/test_compose_network.py`).
- All outside calls go through `fmon/feeds/http.py`: HTTPS only, a host list per source (the
  vendor module's `hosts`, NVD's and KEV's), redirects checked against the same list, size
  limits, one `feed.fetched` audit entry per call. No other module imports a network library
  (`tests/security/test_no_device_contact.py`).
- The web app asks for work through the database: "refresh now" sets the next refresh time,
  and recalculation requests are rows in `recalc_request`. The worker polls every 30 seconds.
  No message broker.
- Offline installs import files from `/feeds/import` or `fmon feeds import`; the web app reads
  the upload and needs no network.

## Consequences

- One more container, but no Celery or Redis. A refresh starts within a minute of asking.
- The worker runs under a platform scope, so it must only write shared advisory tables and
  match rows computed from them.
- The whole test run fails if a feed client asks any host but a source's, and any socket
  connection away from the test machine fails the test that opens it (`tests/network_guard.py`).
- Connectors (feature 3 on) need network too. They will need their own decision: the worker,
  or a separate collector service with its own allow-list.
