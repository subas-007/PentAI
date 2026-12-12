# 0001. Least-privilege database roles
- Status: Accepted
- Date: 2026-12-11 (revised 2026-12-12: migration 0004 narrows the grants)
- Deciders: project owner

## Context
The first server build used one Postgres role, the owner, for everything: migrations, the server, and the audit trail. That role can drop tables and rewrite or delete audit rows. Spec §12 requires an immutable, auditable trail, and §14 requires every user action to be reconstructable after the fact. A compromised server process must not be able to erase its own trail.

## Decision
The server connects as `pentagi_app` (`DATABASE_URL`). Migrations run as the owner (`MIGRATION_DATABASE_URL`). `pentagi_app` may SELECT, INSERT and UPDATE on `users` (no DELETE), SELECT, INSERT, UPDATE and DELETE on `sessions` and `login_throttles`, and INSERT on `audit_events` only for the four columns the server sets (`actor`, `action`, `outcome`, `source_ip`). It cannot read, change, delete or truncate the audit trail, and the database sets `id` and `occurred_at`. A one-time init script creates the role on first start. Migrations 0003 and 0004 grant and narrow the privileges, and do nothing where the role is absent (tests, bare databases).

## Options considered
| Option | Pros | Cons |
|---|---|---|
| A. One owner role for everything (first build) | One secret, simple | Server can alter the schema and rewrite the audit trail |
| B. Owner for migrations, runtime role for the server (chosen) | Audit rows are append-only for the server; schema changes need the owner | Two secrets; grants live in migrations; the init script runs on fresh volumes only |
| C. Triggers that block UPDATE/DELETE on `audit_events` | Applies to every role | The owner can disable triggers; more moving parts |
| D. Ship audit events to an external append-only store | Strongest tamper evidence | Outside Phase 1; another service to run |

## Consequences
- Positive: the server cannot rewrite or delete audit rows, or change the schema. Test `TestRuntimeRoleCanAppendToTheAuditTrailButNotRewriteIt` guards the grants.
- Negative: the server container still holds the owner DSN (`MIGRATION_DATABASE_URL`) in its environment, so separation limits the runtime connection, not the migration credential. The official Postgres image makes that owner a superuser, so a compromised server that reads the DSN can rewrite the audit trail and reach the operating system through the database. Until migrations run in a separate job, the runtime role narrows only the normal connection. Existing Postgres volumes never run the init script and need a fresh volume.
- Security impact: reduces the blast radius of a server compromise on the audit trail. Connections use plaintext on the Compose network (accepted for Phase 1; noted in `docker-compose.yml`).
- Follow-up: run migrations in a one-shot job so the owner credential never enters the long-running server container. Enable Postgres TLS before any multi-host deployment.
