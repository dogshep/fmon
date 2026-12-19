# Contributing to fmon

## Start with an issue

Open an issue describing the problem before writing code.

## Spec first

Features are specified before they are built, using [GitHub Spec Kit](https://github.com/github/spec-kit). Project principles live in `.specify/memory/constitution.md`; each feature gets a folder under `specs/`.

With Claude Code, run in order:

1. `/speckit-specify`: what to build and why
2. `/speckit-clarify`: resolve open questions
3. `/speckit-plan`: technical approach
4. `/speckit-tasks`: break the plan into tasks
5. `/speckit-implement`: build it

Small fixes and typos don't need a spec.

## Local setup

You need [uv](https://docs.astral.sh/uv/), which fetches Python 3.13 itself, and PostgreSQL 18.
Row-level security cannot be tested on anything else.

1. `uv sync`
2. Create the two database roles and the database, as a PostgreSQL superuser. `for_tests=1` lets
   `fmon_owner` create the test database; never use it on a real installation.

   ```sh
   psql -v owner_password=<owner password> -v app_password=<app password> -v for_tests=1 -f db/create_roles.sql postgres
   ```

3. Copy `.env.example` to `.env`. Set `FMON_HOST=localhost`, any long `FMON_SECRET_KEY`, and the
   two passwords in the `DATABASE_URL` lines.
4. Create a key: `uv run fmon generate-key > secrets/fmon.key` (make the `secrets` folder first).
   On Windows use `cmd` or PowerShell 7: Windows PowerShell's `>` writes UTF-16, which FMON
   rejects.
5. Test and lint:

   ```sh
   uv run --env-file .env pytest
   uv run ruff check .
   uv run ruff format --check .
   ```

   `-m "not slow"` leaves out the million-entry search test, which takes about a minute.

To see the pages, set `FMON_DEBUG=1` in `.env` (plain HTTP and debug pages, for your own computer
only), then:

```sh
uv run --env-file .env fmon migrate
uv run --env-file .env fmon create-admin
uv run --env-file .env fmon runserver
```

`migrate` connects with `DATABASE_OWNER_URL`; everything else uses `DATABASE_URL`.

## Decisions

Record significant, hard-to-reverse choices as short files in `docs/adr/`.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`). Note user-visible changes in `CHANGELOG.md`.

Contributions are licensed under GPL-3.0-or-later. Only submit code and data you have the right to share, and never real client or network details.
