"""The second layer of client separation. Enabled, not forced: the owner runs migrations."""

from django.db import migrations

PLATFORM = "current_setting('fmon.platform_admin', true) = '1'"
MEMBER = "string_to_array(current_setting('fmon.client_ids', true), ',')::uuid[]"
ADMIN = "string_to_array(current_setting('fmon.admin_client_ids', true), ',')::uuid[]"
SELF = "nullif(current_setting('fmon.user_id', true), '')::uuid"

CLIENT = f"""
ALTER TABLE client ENABLE ROW LEVEL SECURITY;
CREATE POLICY client_select ON client FOR SELECT
    USING ({PLATFORM} OR id = ANY ({MEMBER}));
CREATE POLICY client_insert ON client FOR INSERT WITH CHECK ({PLATFORM});
CREATE POLICY client_update ON client FOR UPDATE
    USING ({PLATFORM} OR id = ANY ({ADMIN}))
    WITH CHECK ({PLATFORM} OR id = ANY ({ADMIN}));
CREATE POLICY client_delete ON client FOR DELETE USING ({PLATFORM});
"""

# A user may always read their own assignments: the scope is built from them.
MANAGE = f"{PLATFORM} OR client_id = ANY ({ADMIN})"
ROLE = f"""
ALTER TABLE role_assignment ENABLE ROW LEVEL SECURITY;
CREATE POLICY role_select ON role_assignment FOR SELECT
    USING ({PLATFORM} OR client_id = ANY ({MEMBER}) OR user_id = {SELF});
CREATE POLICY role_insert ON role_assignment FOR INSERT WITH CHECK ({MANAGE});
CREATE POLICY role_update ON role_assignment FOR UPDATE USING ({MANAGE}) WITH CHECK ({MANAGE});
CREATE POLICY role_delete ON role_assignment FOR DELETE USING ({MANAGE});
"""


class Migration(migrations.Migration):
    dependencies = [("clients", "0001_initial")]
    operations = [migrations.RunSQL(CLIENT), migrations.RunSQL(ROLE)]
