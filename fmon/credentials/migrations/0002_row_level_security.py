"""RLS as for clients: a member of the client, or platform scope. Roles are checked above."""

from django.db import migrations

PLATFORM = "current_setting('fmon.platform_admin', true) = '1'"
MEMBER = "string_to_array(current_setting('fmon.client_ids', true), ',')::uuid[]"
ALLOWED = f"{PLATFORM} OR client_id = ANY ({MEMBER})"

FORWARD = f"""
ALTER TABLE credential ENABLE ROW LEVEL SECURITY;
CREATE POLICY credential_all ON credential USING ({ALLOWED}) WITH CHECK ({ALLOWED});

CREATE FUNCTION fmon_credential_keeps_client() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a credential cannot move to another client';
END $$;
CREATE TRIGGER credential_keeps_client BEFORE UPDATE ON credential FOR EACH ROW
    WHEN (OLD.client_id IS DISTINCT FROM NEW.client_id)
    EXECUTE FUNCTION fmon_credential_keeps_client();
"""

BACKWARD = """
DROP TRIGGER credential_keeps_client ON credential;
DROP FUNCTION fmon_credential_keeps_client();
DROP POLICY credential_all ON credential;
ALTER TABLE credential DISABLE ROW LEVEL SECURITY;
"""


class Migration(migrations.Migration):
    dependencies = [("credentials", "0001_initial")]
    operations = [migrations.RunSQL(FORWARD, BACKWARD)]
