from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("vault", "0002_signed_items")]

    operations = [
        migrations.AddField("user", "manifest_seq", models.PositiveIntegerField(default=0)),
        migrations.AddField("user", "manifest_signature", models.TextField(blank=True, default="")),
    ]
