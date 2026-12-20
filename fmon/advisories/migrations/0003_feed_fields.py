from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("advisories", "0002_seed_and_append_only")]

    operations = [
        migrations.RenameField("feedsettings", "nvd_key_ciphertext", "ciphertext"),
        migrations.RenameField("feedsettings", "nvd_key_nonce", "nonce"),
        migrations.RenameField("feedsettings", "nvd_key_id", "key_id"),
        migrations.AddField("feedsettings", "next_sweep_at", models.DateTimeField(null=True)),
        migrations.AddField(
            "advisory", "source_url", models.URLField(blank=True, max_length=500, default="")
        ),
        migrations.AddField(
            "advisory", "etag", models.CharField(blank=True, max_length=200, default="")
        ),
        migrations.AddField(
            "advisory", "last_modified", models.CharField(blank=True, max_length=100, default="")
        ),
    ]
