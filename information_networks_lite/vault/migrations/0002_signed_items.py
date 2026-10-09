"""Items become signed and bound to (user, uid, version).

Items written by the previous format can't be verified or decrypted (their AES additional data
differs), so they are removed. This only affects data created before this migration.
"""
from django.db import migrations, models


def drop_legacy_items(apps, schema_editor):
    apps.get_model("vault", "Item").objects.all().delete()


class Migration(migrations.Migration):
    dependencies = [("vault", "0001_initial")]

    operations = [
        migrations.RunPython(drop_legacy_items, migrations.RunPython.noop),
        migrations.AddField("item", "uid", models.CharField(default="", max_length=36), preserve_default=False),
        migrations.AddField("item", "version", models.PositiveIntegerField(default=1)),
        migrations.AddField("item", "signature", models.TextField(default=""), preserve_default=False),
        migrations.AddConstraint("item", models.UniqueConstraint(fields=("owner", "uid"), name="unique_item_uid_per_owner")),
    ]
