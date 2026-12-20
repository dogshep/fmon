"""The four sources, the settings row and the catalogue counter; revisions are append-only."""

from django.db import migrations

APPEND_ONLY = """
CREATE FUNCTION fmon_advisory_revision_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'advisory revisions are append-only';
END $$;
CREATE TRIGGER advisory_revision_append_only BEFORE UPDATE OR DELETE ON advisory_revision
    FOR EACH ROW EXECUTE FUNCTION fmon_advisory_revision_append_only();
"""

APPEND_ONLY_BACK = """
DROP TRIGGER advisory_revision_append_only ON advisory_revision;
DROP FUNCTION fmon_advisory_revision_append_only();
"""


def seed(apps, schema_editor):
    source = apps.get_model("advisories", "AdvisorySource")
    for key in ("fortinet", "paloalto", "nvd", "kev"):
        source.objects.get_or_create(key=key)
    apps.get_model("advisories", "FeedSettings").objects.get_or_create(id=1)
    apps.get_model("advisories", "Catalogue").objects.get_or_create(id=1)


class Migration(migrations.Migration):
    dependencies = [("advisories", "0001_initial")]
    operations = [
        migrations.RunPython(seed, migrations.RunPython.noop),
        migrations.RunSQL(APPEND_ONLY, APPEND_ONLY_BACK),
    ]
