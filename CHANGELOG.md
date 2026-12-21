# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added

- The foundation: one-time setup of the first administrator; sign-in with a password and a
  second factor, with recovery codes and blocking after repeated failures.
- Clients, with a role per user per client, kept apart by the application and by PostgreSQL
  row-level security.
- Credentials that are encrypted with a key kept outside the database and cannot be read back,
  with key rotation.
- An append-only audit log with search and CSV export.
- Installation with Docker Compose and HTTPS, and console commands for recovery.
- CVE matching (feature 2, in progress): vendor advisories matched against a device list.
- Advisory feeds: a `worker` service, the only one with outbound network access, fetches
  Fortinet and Palo Alto advisories, NVD CVE details and the CISA known exploited catalogue;
  `/feeds` for Platform Administrators, offline import, and `fmon feeds` and `fmon match`
  commands.
- Marks: an Engineer or above marks an affected, conditional or older-branch match as mitigated
  or risk accepted, with a reason and an optional review date, from `/matches/<id>/mark`. A
  marked match leaves the open list; the mark clears itself when the device's version or the
  advisory's version ranges change, and a passed review date reopens the match.
- `fmon feeds reparse`: reads the stored advisory files again with the current parsers, so an
  upgrade that reads advisories better also applies to advisories already stored.

### Fixed

- Fortinet advisories that list a whole branch ("FortiOS 7.2 all versions") are matched instead
  of giving unknown for every FortiOS device.

### Dependencies

- `defusedxml`: vendor RSS feeds and spreadsheet files are untrusted XML; it blocks entity
  expansion and external entities (feature 2 research, section 8).
- `openpyxl`: reads device lists kept as Excel files, in read-only mode (feature 2 research,
  section 13).
- `pyyaml` (development only): the Compose network test reads `compose.yaml`.
