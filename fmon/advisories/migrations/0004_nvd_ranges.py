"""NVD's version ranges on each CVE, used when the vendor's file has none.

The vendor backfills run again once, so advisories they could not read before are stored
and given NVD's ranges.
"""

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("advisories", "0003_feed_fields")]

    operations = [
        migrations.AddField(
            model_name="cve",
            name="nvd_ranges",
            field=models.JSONField(default=None, null=True),
        ),
        migrations.RunSQL(
            "UPDATE advisory_source SET backfill_state = 'pending', backfill_cursor = '{}' "
            "WHERE key IN ('fortinet', 'paloalto')",
            migrations.RunSQL.noop,
        ),
    ]
