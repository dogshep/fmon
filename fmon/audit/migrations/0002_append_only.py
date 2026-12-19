"""Entries can be added, and read within scope. Nothing changes them, not even the owner."""

from django.db import migrations

PLATFORM = "current_setting('fmon.platform_admin', true) = '1'"
ADMIN = "string_to_array(current_setting('fmon.admin_client_ids', true), ',')::uuid[]"

SQL = f"""
REVOKE UPDATE, DELETE, TRUNCATE ON audit_entry FROM fmon_app;

CREATE FUNCTION audit_entry_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_entry is append-only';
END
$$;
CREATE TRIGGER audit_entry_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_entry
    FOR EACH STATEMENT EXECUTE FUNCTION audit_entry_append_only();

ALTER TABLE audit_entry ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_insert ON audit_entry FOR INSERT WITH CHECK (true);
CREATE POLICY audit_select ON audit_entry FOR SELECT
    USING ({PLATFORM} OR client_id = ANY ({ADMIN}));
"""


class Migration(migrations.Migration):
    dependencies = [("audit", "0001_initial")]
    operations = [migrations.RunSQL(SQL)]
