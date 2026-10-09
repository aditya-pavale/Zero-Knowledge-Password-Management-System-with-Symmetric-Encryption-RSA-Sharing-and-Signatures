import hashlib
import json
import threading

from django.contrib.auth.models import AbstractUser
from django.core.validators import RegexValidator
from django.db import connection, models, transaction
from django.utils import timezone


class User(AbstractUser):
    """The server holds only public data or data encrypted by a key it never sees."""

    username = models.CharField(max_length=64, unique=True, validators=[
        RegexValidator(r"^[A-Za-z0-9_.-]{3,64}$", "3-64 letters, digits, _ . -")])
    kdf_salt = models.CharField(max_length=64)               # Argon2id params (public)
    kdf_memory_kib = models.PositiveIntegerField(default=65536)
    kdf_iterations = models.PositiveIntegerField(default=3)
    kdf_parallelism = models.PositiveSmallIntegerField(default=1)
    protected_vault_key = models.TextField()                 # vault key, AES-GCM wrapped by the password key
    encryption_public_key = models.TextField()               # RSA-OAEP: receive shares
    encrypted_encryption_private_key = models.TextField()
    signing_public_key = models.TextField()                  # RSA-PSS: sign shares
    encrypted_signing_private_key = models.TextField()
    # Signed manifest of all items (see views._mutate_items): lets any device detect hidden,
    # deleted, replaced or rolled-back items. seq 0 = empty vault, no signature yet.
    manifest_seq = models.PositiveIntegerField(default=0)
    manifest_signature = models.TextField(blank=True, default="")

    PROFILE_FIELDS = ["id", "username", "kdf_salt", "kdf_memory_kib", "kdf_iterations", "kdf_parallelism",
                      "protected_vault_key", "encryption_public_key", "encrypted_encryption_private_key",
                      "signing_public_key", "encrypted_signing_private_key"]

    def profile(self):
        return {f: getattr(self, f) for f in self.PROFILE_FIELDS}


class Item(models.Model):
    """One vault entry: AES-256-GCM ciphertext made in the browser (even the title is encrypted),
    signed by the owner with RSA-PSS over (user, uid, version, iv, ciphertext). The server verifies
    the signature on every write; the browser verifies it again on every read."""

    owner = models.ForeignKey(User, on_delete=models.CASCADE, related_name="items")
    uid = models.CharField(max_length=36)          # client-generated UUID, bound into AAD + signature
    version = models.PositiveIntegerField(default=1)  # +1 per edit; stops stale/replayed overwrites
    iv = models.CharField(max_length=24)
    ciphertext = models.TextField()
    signature = models.TextField()
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["owner", "uid"], name="unique_item_uid_per_owner")]

    def data(self):
        return {"id": self.id, "uid": self.uid, "version": self.version, "iv": self.iv,
                "ciphertext": self.ciphertext, "signature": self.signature}


class Share(models.Model):
    """Hybrid-encrypted item: AES key wrapped for the recipient (RSA-OAEP) and signed by the sender (RSA-PSS)."""

    sender = models.ForeignKey(User, on_delete=models.CASCADE, related_name="sent")
    recipient = models.ForeignKey(User, on_delete=models.CASCADE, related_name="received")
    iv = models.CharField(max_length=24)
    ciphertext = models.TextField()
    wrapped_key = models.TextField()
    signature = models.TextField()
    sender_signing_public_key = models.TextField()  # snapshot, so key changes can't re-validate old shares
    created_at = models.DateTimeField(auto_now_add=True)

    def data(self):
        return {"id": self.id, "sender": self.sender.username, "recipient": self.recipient.username,
                "iv": self.iv, "ciphertext": self.ciphertext, "wrapped_key": self.wrapped_key,
                "signature": self.signature, "sender_signing_public_key": self.sender_signing_public_key,
                "created_at": self.created_at.isoformat()}


_audit_lock = threading.Lock()  # one process, one writer: concurrent writers would fork the hash chain


class AuditLog(models.Model):
    """Hash-chained event log: entry_hash = sha256(prev_hash + entry). Editing a row breaks the chain."""

    timestamp = models.DateTimeField()
    actor = models.CharField(max_length=64, blank=True)
    event = models.CharField(max_length=40)
    detail = models.JSONField(default=dict)
    prev_hash = models.CharField(max_length=64)
    entry_hash = models.CharField(max_length=64)

    def digest(self):
        body = json.dumps([self.timestamp.isoformat(), self.actor, self.event, self.detail], sort_keys=True)
        return hashlib.sha256((self.prev_hash + body).encode()).hexdigest()

    @classmethod
    def record(cls, event, actor="", **detail):
        """Never pass secrets in `detail`."""
        with _audit_lock, transaction.atomic():
            if connection.vendor == "postgresql":  # also serialize across processes
                with connection.cursor() as cursor:
                    cursor.execute(f"LOCK TABLE {cls._meta.db_table} IN EXCLUSIVE MODE")
            last = cls.objects.order_by("-id").first()
            row = cls(timestamp=timezone.now(), actor=actor, event=event, detail=detail,
                      prev_hash=last.entry_hash if last else "0" * 64)
            row.entry_hash = row.digest()
            row.save()

    @classmethod
    def verify(cls):
        prev, count = "0" * 64, 0
        for row in cls.objects.order_by("id").iterator():
            count += 1
            if row.prev_hash != prev or row.digest() != row.entry_hash:
                return {"ok": False, "first_bad_id": row.id, "checked": count}
            prev = row.entry_hash
        return {"ok": True, "checked": count}
