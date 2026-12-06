# ADR 0001: SQLAlchemy Core with explicit SQL, no ORM models

Status: accepted (2026-12-06)

**Context.** The specification names SQLAlchemy and requires row-level security, parameterized access and
explicit response models.

**Decision.** Use SQLAlchemy engines/connections with parameterized `text()` statements and Alembic
migrations written as explicit DDL. Typed contracts are Pydantic models at the API and import boundary.

**Why.** RLS policies, forced RLS, grants and `SECURITY DEFINER` functions are the core of the isolation
design; writing them as explicit SQL keeps them reviewable. Every tenant query runs inside one
transaction with `app.tenant_id` set, which is simpler to guarantee with explicit connections than with
ORM session/identity-map behaviour.

**Consequences.** No ORM-level typed rows; query results are dictionaries. Table and column identifiers
interpolated into SQL are constants in code, never request input. Revisit if the domain model grows to
the point where hand-written SQL becomes the main maintenance cost.
