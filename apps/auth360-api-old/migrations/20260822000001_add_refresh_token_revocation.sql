-- Explicit refresh-token revocation, distinct from `consumed_at`.
--
-- `consumed_at` means "rotated away by a newer refresh in the same lineage" - a routine, expected
-- event. `revoked_at` means "a client, or Auth360 on its behalf, deliberately ended this token
-- before it would otherwise expire or rotate." Overloading `consumed_at` for both would make "was
-- this token rotated or revoked" unrecoverable for audit purposes.
--
-- Both columns are nullable with no backfill: every existing row was rotated or is still live,
-- never revoked under a concept that did not exist yet.

ALTER TABLE refresh_tokens
    ADD COLUMN revoked_at TIMESTAMPTZ NULL,
    ADD COLUMN revocation_reason TEXT NULL CHECK (
        revocation_reason IS NULL
        OR revocation_reason IN ('client_requested', 'replay_detected', 'session_revoked', 'lifecycle_change', 'administrative', 'logout')
    ),
    ADD CONSTRAINT refresh_tokens_revocation_reason_requires_revoked_at
        CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL));
