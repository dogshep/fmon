"""Let fmon_app use the tables the migrations create, in any database.

Runs before every other app's tables exist, so later migrations can take rights away.
"""

from django.db import migrations

SQL = """
GRANT USAGE ON SCHEMA public TO fmon_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO fmon_app;
GRANT SELECT ON django_migrations TO fmon_app;
"""


class Migration(migrations.Migration):
    initial = True
    dependencies = []
    run_before = [
        ("contenttypes", "0001_initial"),
        ("auth", "0001_initial"),
        ("axes", "0001_initial"),
        ("accounts", "0001_initial"),
        ("clients", "0001_initial"),
        ("audit", "0001_initial"),
    ]
    operations = [migrations.RunSQL(SQL, migrations.RunSQL.noop)]
