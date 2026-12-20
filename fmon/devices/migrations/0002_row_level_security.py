"""RLS as for credentials; devices keep their client; device history is append-only."""

from django.db import migrations

PLATFORM = "current_setting('fmon.platform_admin', true) = '1'"
MEMBER = "string_to_array(current_setting('fmon.client_ids', true), ',')::uuid[]"
ALLOWED = f"{PLATFORM} OR client_id = ANY ({MEMBER})"


def policy(table):
    return f"""
ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
CREATE POLICY {table}_all ON {table} USING ({ALLOWED}) WITH CHECK ({ALLOWED});
"""


def policy_back(table):
    return f"""
DROP POLICY {table}_all ON {table};
ALTER TABLE {table} DISABLE ROW LEVEL SECURITY;
"""


FORWARD = (
    policy("device")
    + policy("device_change")
    + policy("device_import_batch")
    + """
CREATE FUNCTION fmon_device_keeps_client() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a device cannot move to another client';
END $$;
CREATE TRIGGER device_keeps_client BEFORE UPDATE ON device FOR EACH ROW
    WHEN (OLD.client_id IS DISTINCT FROM NEW.client_id)
    EXECUTE FUNCTION fmon_device_keeps_client();

CREATE FUNCTION fmon_device_change_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'device history is append-only';
END $$;
CREATE TRIGGER device_change_append_only BEFORE UPDATE OR DELETE ON device_change
    FOR EACH ROW EXECUTE FUNCTION fmon_device_change_append_only();
"""
)

BACKWARD = (
    """
DROP TRIGGER device_change_append_only ON device_change;
DROP FUNCTION fmon_device_change_append_only();
DROP TRIGGER device_keeps_client ON device;
DROP FUNCTION fmon_device_keeps_client();
"""
    + policy_back("device_import_batch")
    + policy_back("device_change")
    + policy_back("device")
)


class Migration(migrations.Migration):
    dependencies = [("devices", "0001_initial")]
    operations = [migrations.RunSQL(FORWARD, BACKWARD)]
