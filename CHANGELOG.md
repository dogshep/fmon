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
