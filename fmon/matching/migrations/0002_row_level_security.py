"""RLS on matches and marks as for credentials; marks are never deleted, by anyone."""

from django.db import migrations

PLATFORM = "current_setting('fmon.platform_admin', true) = '1'"
MEMBER = "string_to_array(current_setting('fmon.client_ids', true), ',')::uuid[]"
ALLOWED = f"{PLATFORM} OR client_id = ANY ({MEMBER})"

FORWARD = f"""
ALTER TABLE match ENABLE ROW LEVEL SECURITY;
CREATE POLICY match_all ON match USING ({ALLOWED}) WITH CHECK ({ALLOWED});
ALTER TABLE mark ENABLE ROW LEVEL SECURITY;
CREATE POLICY mark_all ON mark USING ({ALLOWED}) WITH CHECK ({ALLOWED});

CREATE FUNCTION fmon_mark_never_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'marks are cleared, never deleted';
END $$;
CREATE TRIGGER mark_never_deleted BEFORE DELETE ON mark
    FOR EACH ROW EXECUTE FUNCTION fmon_mark_never_deleted();

CREATE FUNCTION fmon_match_keeps_client() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a match or mark cannot move to another client';
END $$;
CREATE TRIGGER match_keeps_client BEFORE UPDATE ON match FOR EACH ROW
    WHEN (OLD.client_id IS DISTINCT FROM NEW.client_id)
    EXECUTE FUNCTION fmon_match_keeps_client();
CREATE TRIGGER mark_keeps_client BEFORE UPDATE ON mark FOR EACH ROW
    WHEN (OLD.client_id IS DISTINCT FROM NEW.client_id)
    EXECUTE FUNCTION fmon_match_keeps_client();
"""

BACKWARD = """
DROP TRIGGER mark_keeps_client ON mark;
DROP TRIGGER match_keeps_client ON match;
DROP FUNCTION fmon_match_keeps_client();
DROP TRIGGER mark_never_deleted ON mark;
DROP FUNCTION fmon_mark_never_deleted();
DROP POLICY mark_all ON mark;
ALTER TABLE mark DISABLE ROW LEVEL SECURITY;
DROP POLICY match_all ON match;
ALTER TABLE match DISABLE ROW LEVEL SECURITY;
"""


class Migration(migrations.Migration):
    dependencies = [("matching", "0001_initial")]
    operations = [migrations.RunSQL(FORWARD, BACKWARD)]
