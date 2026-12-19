"""Whether a user has role assignments outside the current admin's clients.

Row-level security hides those assignments from a Client Administrator, who still
needs to know they exist before disabling or resetting the account. This function
runs as its owner (fmon_owner), which row-level security does not apply to, and
answers only true or false. With no scope set, every assignment counts as outside,
so it fails closed.
"""

from django.db import migrations

SQL = """
CREATE FUNCTION fmon_user_has_other_clients(target uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.role_assignment
        WHERE user_id = target
          AND NOT (client_id = ANY (coalesce(
              string_to_array(nullif(current_setting('fmon.admin_client_ids', true), ''), ',')
                  ::uuid[],
              '{}'::uuid[])))
    );
$$;
REVOKE ALL ON FUNCTION fmon_user_has_other_clients(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fmon_user_has_other_clients(uuid) TO fmon_app;
"""

REVERSE = "DROP FUNCTION fmon_user_has_other_clients(uuid);"


class Migration(migrations.Migration):
    dependencies = [("clients", "0002_row_level_security")]
    operations = [migrations.RunSQL(SQL, REVERSE)]
