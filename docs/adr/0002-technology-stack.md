# 2. Python, Django, PostgreSQL and Docker Compose

Status: accepted (2026-12-19)

## Context
FMON needs connectors for many vendors, a small on-site collector later, and easy installation with little upkeep.

## Decision
- Python 3.13 and Django 5.2 LTS, server-rendered pages with HTMX
- PostgreSQL 18, with row-level security for client separation
- Docker Compose, with Caddy for HTTPS

## Alternatives
- **Go**: a single small binary, better for the collector, but more sign-in and admin code to write and fewer vendor libraries.
- **TypeScript with a separate front end**: two codebases to maintain.
- **SQLite**: one service fewer, but no row-level security and weaker with concurrent writes.

## Consequences
The server needs Docker, in practice Linux. The collector ships as a container from the same code. Django and Python need upgrades before their support ends.
