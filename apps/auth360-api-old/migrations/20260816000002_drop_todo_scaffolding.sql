-- Drop the `todos` table left over from the project template.
--
-- It backed three unauthenticated routes — GET/POST /api/todos, PATCH
-- /api/todos/{id}/toggle, DELETE /api/todos/{id} — which are removed in the same change. Nothing
-- in Auth360 referenced this table: no foreign key points at it, and no other migration reads it.
--
-- The original 20260807000001_create_todos.sql is deliberately left in place. Migrations are
-- forward-only once shared, and the legacy fixture test still applies it by name while replaying
-- the pre-unification schema.

DROP TABLE IF EXISTS todos;
