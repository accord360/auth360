-- Additive operational projections. Audit remains the immutable source of truth.
CREATE TABLE console_notification_outbox (
    event_id TEXT PRIMARY KEY REFERENCES plane_audit_events(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ
);
CREATE INDEX console_notification_outbox_pending_idx
    ON console_notification_outbox(created_at, event_id) WHERE delivered_at IS NULL;
CREATE TABLE console_notifications (
    id TEXT PRIMARY KEY,
    recipient_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source_key TEXT NOT NULL,
    event_id TEXT REFERENCES plane_audit_events(id) ON DELETE RESTRICT,
    tenant_id TEXT REFERENCES tenants(id) ON DELETE CASCADE,
    realm_id TEXT REFERENCES realms(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('security', 'setup')),
    lifecycle TEXT NOT NULL DEFAULT 'active' CHECK (lifecycle IN ('active', 'resolved')),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version > 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    read_at TIMESTAMPTZ,
    UNIQUE(recipient_user_id, source_key),
    CHECK ((kind='security') = (event_id IS NOT NULL))
);
CREATE INDEX console_notifications_recipient_idx
    ON console_notifications(recipient_user_id, created_at DESC, id DESC);
CREATE FUNCTION enqueue_console_notification() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    -- No payload copy: readers use safe projections of the committed source event.
    IF NEW.outcome <> 'succeeded' OR NEW.event_type ~ '(revok|credential|recover|disable|signing|rotation)' THEN
        INSERT INTO console_notification_outbox(event_id) VALUES(NEW.id) ON CONFLICT DO NOTHING;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER enqueue_console_notification_after_audit
    AFTER INSERT ON plane_audit_events FOR EACH ROW EXECUTE FUNCTION enqueue_console_notification();
