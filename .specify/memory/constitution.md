# FMON (Fleet Monitor) Constitution

## Core Principles

### I. Patching Is the Only Write (NON-NEGOTIABLE)

- FMON MUST NOT change anything on a firewall or management platform except to apply patches,
  including the steps a vendor requires to deliver and schedule them.
- The first release MUST be read-only.
- Connectors MUST request the least privilege the vendor allows.

Rationale: a fleet tool with broad write access could break every client at once.

### II. A Person Approves Every Patch (NON-NEGOTIABLE)

- No patch MAY be applied or scheduled without explicit approval from an authorized person.
- A person MUST set the schedule. FMON MUST NOT patch automatically.

### III. Client Separation

- Every device, credential, backup, report and log entry MUST belong to one client, or be
  explicitly platform-wide.
- Every read and write MUST be checked against the user's client access. Access is denied by default.
- Automated tests MUST prove that one client's data cannot be reached by another's users.

### IV. Secrets and Backups Are Always Encrypted

- Credentials, API keys, tokens and configuration backups MUST be encrypted at rest, in every
  deployment including single-user ones, and MUST travel only over encrypted connections.
- Secrets MUST NOT appear in logs, error messages, reports or the repository.

### V. Everything Is Audited

- Every API call, both into FMON and from FMON to devices, platforms and feeds, MUST be logged
  with who or what made it, the target, the time and the outcome. Secrets are masked.
- Every user action and configuration change MUST be logged.
- Audit entries MUST NOT be editable or removable through the application.

### VI. Vendor-Neutral Core

- The core MUST NOT contain vendor-specific logic.
- Each vendor MUST be a connector that produces the same standard records.
- Adding a vendor MUST NOT require changes to other connectors.

### VII. Honest Data

- FMON MUST NOT guess. A value that cannot be determined MUST be shown as unknown.
- Every value MUST record its source and when it was collected.
- An unknown result MUST NOT be presented as "not affected", healthy or up to date.

### VIII. Simple to Run

- Installation and upgrades MUST be simple and documented, with little ongoing upkeep.
- New services and dependencies MUST be justified in the plan that adds them.

## Security and Licensing

- All code MUST be written for FMON or come from a source whose license is compatible with
  GPL-3.0-or-later. Code or data owned by an employer or client MUST NOT be committed.
- Tests and examples MUST use invented data, never real client, device or network details.

## Development Workflow

- Features are specified, planned and broken into tasks with Spec Kit before implementation.
- Every plan MUST check itself against these principles.
- Code that enforces principles I to V MUST have automated tests.
- Significant, hard-to-reverse decisions are recorded in `docs/adr/`.

## Governance

This constitution takes precedence over other project practices. Amendments are made by the
maintainer in a commit that states the reason. Versioning is semantic: MAJOR for removing or
redefining a principle, MINOR for adding or expanding one, PATCH for wording.

**Version**: 1.0.0 | **Ratified**: 2026-12-19 | **Last Amended**: 2026-12-19
