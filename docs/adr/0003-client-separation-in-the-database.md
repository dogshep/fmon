# 3. Client separation in the database

**Date**: 2026-12-19. **Status**: accepted.

## Context

Client separation must hold even if an application check is missed (constitution III), yet some
rules need a fact that row-level security hides, and the audit log must survive the application.

## Decision

- Row-level security reads transaction-local settings that the application sets for each request
  or command. It is enabled but not forced, so `fmon_owner` can migrate; the application connects
  as `fmon_app`.
- A rule that needs hidden rows gets a `SECURITY DEFINER` function that returns only true or
  false and treats "no scope" as the unsafe answer. There is one: whether a user has roles
  outside the current administrator's clients.
- The audit log is append-only twice over: `fmon_app` has no update, delete or truncate right,
  and a trigger rejects them for everyone, the owner included.

## Consequences

- New client tables need their own policies and a test with the application checks bypassed.
- Code that runs outside a request, such as a streamed export or a later collector, must set a
  scope itself or it sees nothing.
- Cleaning up audit entries (a retention feature) needs a migration that changes the trigger.
