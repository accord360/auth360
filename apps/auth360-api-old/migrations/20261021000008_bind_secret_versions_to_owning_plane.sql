-- Preserve explicit ownership on every Realm-owned row, including encrypted versions.
ALTER TABLE encrypted_secret_records ADD CONSTRAINT secret_record_plane_key UNIQUE(id,plane);
ALTER TABLE encrypted_secret_records ADD CONSTRAINT secret_record_realm_key UNIQUE(id,realm_id);
ALTER TABLE encrypted_secret_versions ADD COLUMN plane TEXT;
ALTER TABLE encrypted_secret_versions ADD COLUMN realm_id TEXT;
UPDATE encrypted_secret_versions v SET plane=r.plane,realm_id=r.realm_id
FROM encrypted_secret_records r WHERE r.id=v.secret_id;
ALTER TABLE encrypted_secret_versions ALTER COLUMN plane SET NOT NULL;
ALTER TABLE encrypted_secret_versions ADD CONSTRAINT secret_version_plane_context CHECK(
    (plane='management' AND realm_id IS NULL) OR (plane='application' AND realm_id IS NOT NULL));
ALTER TABLE encrypted_secret_versions ADD CONSTRAINT secret_version_plane_owner
    FOREIGN KEY(secret_id,plane) REFERENCES encrypted_secret_records(id,plane) ON DELETE RESTRICT;
ALTER TABLE encrypted_secret_versions ADD CONSTRAINT secret_version_realm_owner
    FOREIGN KEY(secret_id,realm_id) REFERENCES encrypted_secret_records(id,realm_id) ON DELETE RESTRICT;
