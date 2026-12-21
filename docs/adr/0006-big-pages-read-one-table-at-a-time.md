# 6. Big pages read one table at a time

**Date**: 2026-12-21. **Status**: accepted.

## Context

The fleet view and its export summarise every open match of the user's clients, which can be
tens of thousands of rows. Written as SQL joins, the fleet query took about 70 seconds at 50,000
matches when PostgreSQL's statistics dated from smaller tables, as happens in a full test run and
after a large import. Row-level security policies add to every joined table's cost.

## Decision

- Pages and exports over many matches read each table once (matches, devices, clients, marks,
  revisions, CVEs), each filtered by the user's scope, and join and sort in Python
  (`fmon/matching/fleet.py`).
- No long lists of IDs in SQL; filters that can be expressed per table stay in SQL.
- `tests/matching/test_performance.py` (marked slow) keeps the fleet and advisory pages under
  3 seconds at 50,000 matches, for a Platform Administrator and for a user of one client.

## Consequences

- More Python code than a join, and memory grows with the number of open matches.
- Row-level security still applies to every read, so client separation does not depend on the
  Python join.
