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

## Decisions

Record significant, hard-to-reverse choices as short files in `docs/adr/`.

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`). Note user-visible changes in `CHANGELOG.md`.

Contributions are licensed under GPL-3.0-or-later. Only submit code and data you have the right to share, and never real client or network details.
