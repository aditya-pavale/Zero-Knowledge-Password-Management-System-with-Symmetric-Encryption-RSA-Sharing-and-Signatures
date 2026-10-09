"""The whole JSON API. Auth is Django's session cookie + CSRF header; the "password" the server
receives is already an HKDF-derived auth hash, never the master password."""
import base64
import hashlib
import hmac
import json
import re
from datetime import timedelta
from functools import wraps

from django.conf import settings
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.db import DataError, IntegrityError, transaction
from django.http import JsonResponse
from django.utils import timezone
from django.shortcuts import render
from django.views.decorators.csrf import ensure_csrf_cookie

from . import crypto
from .models import AuditLog, Item, Share, User

KDF = {"kdf_memory_kib": 65536, "kdf_iterations": 3, "kdf_parallelism": 1}
MAX_ITEMS, MAX_INBOX = 5000, 100  # storage / spam caps per user


@ensure_csrf_cookie
def index(request):
    return render(request, "index.html")


def contains_nul(value):
    """PostgreSQL text columns cannot hold NUL characters (SQLite can): refuse them up front, anywhere in the JSON."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if "\x00" in item:
                return True
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def api(*methods, auth=True):
    """Parse JSON body, enforce method/login, turn ValueError into a 400."""
    def deco(fn):
        @wraps(fn)
        def view(request, **kwargs):
            if request.method not in methods:
                return JsonResponse({"detail": "Method not allowed"}, status=405)
            if auth and not request.user.is_authenticated:
                return JsonResponse({"detail": "Login required"}, status=401)
            try:
                body = json.loads(request.body or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("JSON object expected")
                if contains_nul(body) or contains_nul(list(kwargs.values())):
                    raise ValueError("NUL characters are not allowed")
                result = fn(request, body, **kwargs)
            # malformed input is a 400, never a 500 (RecursionError: absurdly deep JSON; DataError: backstop for the database)
            except (ValueError, KeyError, TypeError, AttributeError, ValidationError, RecursionError, DataError) as exc:
                return JsonResponse({"detail": str(exc) or "Bad request"}, status=400)
            return result if hasattr(result, "status_code") else JsonResponse(result, safe=False)
        return view
    return deco


def throttled(request, scope, limit=20, window=60):
    """Per-IP rate limit (in-process cache; use a shared cache when running several workers)."""
    key = f"rl:{scope}:{request.META.get('REMOTE_ADDR')}"
    cache.add(key, 0, window)
    return cache.incr(key) > limit


LOCKOUT_FAILURES, LOCKOUT_WINDOW = 10, timedelta(minutes=15)
SENSITIVE_FAILURES = 5  # wrong "current password" attempts allowed in LOCKOUT_WINDOW for password change / delete


def locked_out(username, event, limit):
    since = timezone.now() - LOCKOUT_WINDOW
    return AuditLog.objects.filter(actor=username, event=event, timestamp__gte=since).count() >= limit


def fail(detail, status):
    return JsonResponse({"detail": detail}, status=status)


# ------------------------------------------------------------------ accounts

@api("GET", auth=False)
def health(request, body):
    return {"status": "ok"}


@api("GET", auth=False)
def kdf_defaults(request, body):
    return KDF


@api("POST", auth=False)
def prelogin(request, body):
    """Unknown users get a deterministic fake salt, so this can't be used to list accounts."""
    if throttled(request, "auth"):
        return fail("Too many requests.", 429)
    username = str(body.get("username", ""))[:64]
    user = User.objects.filter(username=username).first()
    if user:
        return {k: getattr(user, k) for k in ("kdf_salt", *KDF)}
    fake = hmac.new(settings.SECRET_KEY.encode(), f"prelogin:{username}".encode(), hashlib.sha256).digest()[:16]
    return {"kdf_salt": base64.b64encode(fake).decode(), **KDF}


@api("POST", auth=False)
def register(request, body):
    if throttled(request, "auth"):
        return fail("Too many requests.", 429)
    crypto.b64(body["auth_hash"], exact=32)
    crypto.b64(body["kdf_salt"], exact=16)
    for f in ("protected_vault_key", "encrypted_encryption_private_key", "encrypted_signing_private_key"):
        crypto.check_envelope(body[f])
    crypto.rsa_public_key(body["encryption_public_key"])
    crypto.rsa_public_key(body["signing_public_key"])
    mem, iters, par = (int(body[k]) for k in KDF)
    if not (19456 <= mem <= 1048576 and 2 <= iters <= 20 and 1 <= par <= 8):
        raise ValueError("KDF parameters out of range")
    if not isinstance(body["username"], str):
        raise ValueError("username must be a string")
    if User.objects.filter(username__iexact=body["username"]).exists():  # "Alice" vs "alice" would invite impersonation
        raise ValueError("Username already taken")
    user = User(username=body["username"], kdf_memory_kib=mem, kdf_iterations=iters, kdf_parallelism=par,
                **{f: body[f] for f in ("kdf_salt", "protected_vault_key", "encryption_public_key",
                                        "encrypted_encryption_private_key", "signing_public_key",
                                        "encrypted_signing_private_key")})
    user.full_clean(exclude=["password"])
    user.set_password(body["auth_hash"])
    try:
        user.save()
    except IntegrityError:
        raise ValueError("Username already taken") from None
    login(request, user)
    AuditLog.record("register", user.username)
    return user.profile()


@api("POST", auth=False)
def login_view(request, body):
    if throttled(request, "auth"):
        return fail("Too many requests.", 429)
    username = str(body.get("username", ""))[:64]
    if locked_out(username, "login_failed", LOCKOUT_FAILURES):
        AuditLog.record("login_locked", username)
        return fail("Too many failed attempts. Try again in 15 minutes.", 429)
    user = authenticate(request, username=username, password=str(body.get("auth_hash", "")))
    if user is None:  # same answer for "no such user" and "wrong password"
        AuditLog.record("login_failed", username)
        return fail("Invalid username or password.", 401)
    login(request, user)
    AuditLog.record("login", username)
    return user.profile()


@api("POST")
def logout_view(request, body):
    AuditLog.record("logout", request.user.username)
    logout(request)
    return {}


@api("POST")
def change_password(request, body):
    """Re-wrap the vault key under a new master password; every other session is logged out."""
    user = request.user
    if locked_out(user.username, "password_change_failed", SENSITIVE_FAILURES):
        return fail("Too many wrong attempts. Try again in 15 minutes.", 429)
    if not user.check_password(str(body.get("current_auth_hash", ""))):
        AuditLog.record("password_change_failed", user.username)
        return fail("Current master password is wrong.", 400)
    crypto.b64(body["new_auth_hash"], exact=32)
    crypto.b64(body["kdf_salt"], exact=16)
    crypto.check_envelope(body["protected_vault_key"])
    mem, iters, par = (int(body[k]) for k in KDF)
    if not (19456 <= mem <= 1048576 and 2 <= iters <= 20 and 1 <= par <= 8):
        raise ValueError("KDF parameters out of range")
    user.kdf_salt, user.protected_vault_key = body["kdf_salt"], body["protected_vault_key"]
    user.kdf_memory_kib, user.kdf_iterations, user.kdf_parallelism = mem, iters, par
    user.set_password(body["new_auth_hash"])
    user.save()
    update_session_auth_hash(request, user)  # keeps this session; Django invalidates all others
    AuditLog.record("password_change", user.username)
    return user.profile()


@api("POST")
def delete_account(request, body):
    """Permanently delete the account with all its items and shares (needs the master password)."""
    user = request.user
    if locked_out(user.username, "account_delete_failed", SENSITIVE_FAILURES):
        return fail("Too many wrong attempts. Try again in 15 minutes.", 429)
    if not user.check_password(str(body.get("auth_hash", ""))):
        AuditLog.record("account_delete_failed", user.username)
        return fail("Master password is wrong.", 400)
    name = user.username
    logout(request)
    user.delete()  # cascades to items and shares
    AuditLog.record("account_deleted", name)
    return {}


@api("GET")
def me(request, body):
    return request.user.profile()


@api("GET")
def public_keys(request, body, username):
    """Recipient's public keys. Users compare the fingerprint out-of-band to catch a swapped key."""
    if throttled(request, "lookup", limit=30):
        return fail("Too many requests.", 429)
    user = User.objects.filter(username=username).first()
    if user is None:
        return fail("No such user.", 404)
    return {"username": user.username, "encryption_public_key": user.encryption_public_key,
            "fingerprint": crypto.fingerprint(user.encryption_public_key),
            "signing_fingerprint": crypto.fingerprint(user.signing_public_key)}


# ------------------------------------------------------------------ vault items

def _envelope(body):
    crypto.b64(body["iv"], exact=12)
    crypto.b64(body["ciphertext"], min_len=17, max_len=64 * 1024)
    return body["iv"], body["ciphertext"]


UID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class Conflict(Exception):
    """The vault changed since the client last looked (another device/tab)."""


def _signed_item(user, body, uid, version):
    """Check iv/ciphertext format and that `user` signed exactly (uid, version, iv, ciphertext)."""
    iv, ct = _envelope(body)
    message = crypto.item_signing_message(user.pk, uid, version, iv, ct)
    if not crypto.verify_signature(user.signing_public_key, body["signature"], message):
        raise ValueError("Invalid item signature.")
    return iv, ct, body["signature"]


def _mutate_items(request, body, event, apply):
    """Apply one item change AND the matching signed manifest in a single transaction.

    The client sends the manifest (seq + signature) for the vault *as it will be after the change*.
    We rebuild that item list from the database, so the stored manifest always describes the real
    contents, and any device can later notice if items were hidden, deleted, swapped or rolled back.
    """
    manifest = body["manifest"]
    seq, signature = manifest["seq"], manifest["signature"]
    try:
        with transaction.atomic():
            user = User.objects.select_for_update().get(pk=request.user.pk)  # serialize writers per user
            if type(seq) is not int or seq != user.manifest_seq + 1:
                raise Conflict
            result = apply(user)
            entries = user.items.values_list("uid", "version")
            if not crypto.verify_signature(user.signing_public_key, signature,
                                           crypto.manifest_message(user.pk, seq, entries)):
                raise ValueError("Invalid vault manifest signature.")
            user.manifest_seq, user.manifest_signature = seq, signature
            user.save(update_fields=["manifest_seq", "manifest_signature"])
    except Conflict:
        return fail("The vault changed on another device. Reload and try again.", 409)
    except ValueError as exc:
        AuditLog.record("item_rejected", request.user.username, why=str(exc)[:80])
        raise
    AuditLog.record(event, request.user.username, **result)
    return result


@api("GET", "POST")
def items(request, body):
    user = request.user
    if request.method == "GET":
        return {"items": [i.data() for i in user.items.order_by("-updated_at")],
                "manifest": {"seq": user.manifest_seq, "signature": user.manifest_signature}}
    if throttled(request, f"write{user.pk}", limit=120):
        return fail("Too many requests.", 429)
    uid = body["uid"]
    if not isinstance(uid, str) or not UID_RE.match(uid) or body["version"] != 1:
        raise ValueError("Bad item id or version.")

    def create(u):
        if u.items.count() >= MAX_ITEMS:
            raise ValueError("Item limit reached.")
        if u.items.filter(uid=uid).exists():
            raise ValueError("Item already exists.")
        iv, ct, sig = _signed_item(u, body, uid, 1)
        item = Item.objects.create(owner=u, uid=uid, version=1, iv=iv, ciphertext=ct, signature=sig)
        return {"item": item.id}

    result = _mutate_items(request, body, "item_create", create)
    if isinstance(result, JsonResponse):
        return result
    return JsonResponse(Item.objects.get(pk=result["item"]).data(), status=201)


@api("PUT", "DELETE")
def item_detail(request, body, pk):
    if not request.user.items.filter(pk=pk).exists():  # scoped to the owner: others' ids are 404
        return fail("Not found.", 404)

    def delete(u):
        u.items.get(pk=pk).delete()
        return {"item": pk}

    def update(u):
        item = u.items.get(pk=pk)
        if body["version"] != item.version + 1:  # also rejects stale writes from an out-of-date device
            raise ValueError(f"Version conflict: expected {item.version + 1}.")
        item.iv, item.ciphertext, item.signature = _signed_item(u, body, item.uid, item.version + 1)
        item.version += 1
        item.save()
        return {"item": pk}

    result = _mutate_items(request, body, "item_delete" if request.method == "DELETE" else "item_update",
                           delete if request.method == "DELETE" else update)
    if isinstance(result, JsonResponse):
        return result
    return {} if request.method == "DELETE" else Item.objects.get(pk=pk).data()


# ------------------------------------------------------------------ sharing

@api("GET", "POST")
def shares(request, body):
    me = request.user
    if request.method == "GET":
        return {"inbox": [s.data() for s in Share.objects.filter(recipient=me).select_related("sender", "recipient")],
                "sent": [s.data() for s in Share.objects.filter(sender=me).select_related("sender", "recipient")]}
    recipient = User.objects.filter(username=str(body["recipient"])).first()
    if recipient is None or recipient == me:
        raise ValueError("Pick another existing user as recipient.")
    if throttled(request, f"write{me.pk}", limit=120):
        return fail("Too many requests.", 429)
    if Share.objects.filter(recipient=recipient).count() >= MAX_INBOX:
        raise ValueError("Recipient's inbox is full.")
    iv, ct = _envelope(body)
    crypto.b64(body["wrapped_key"], min_len=128, max_len=1024)
    message = crypto.signing_message(me.username, recipient.username, iv, ct, body["wrapped_key"])
    if not crypto.verify_signature(me.signing_public_key, body["signature"], message):
        AuditLog.record("share_bad_signature", me.username, recipient=recipient.username)
        return fail("Invalid signature.", 400)
    share = Share.objects.create(sender=me, recipient=recipient, iv=iv, ciphertext=ct,
                                 wrapped_key=body["wrapped_key"], signature=body["signature"],
                                 sender_signing_public_key=me.signing_public_key)
    AuditLog.record("share_create", me.username, recipient=recipient.username)
    return JsonResponse(share.data(), status=201)


@api("DELETE")
def share_detail(request, body, pk):
    """Sender revokes or recipient dismisses."""
    share = Share.objects.filter(pk=pk).filter(sender=request.user).first() or \
        Share.objects.filter(pk=pk, recipient=request.user).first()
    if share is None:
        return fail("Not found.", 404)
    share.delete()
    AuditLog.record("share_delete", request.user.username, share=pk)
    return {}


# ------------------------------------------------------------------ audit

def chain_intact():
    """Whole-table check, so cache it for a minute instead of scanning on every request."""
    ok = cache.get("audit-chain-ok")
    if ok is None:
        ok = AuditLog.verify()["ok"]
        cache.set("audit-chain-ok", ok, 60)
    return ok


@api("GET")
def audit(request, body):
    if throttled(request, f"audit{request.user.pk}", limit=30):
        return fail("Too many requests.", 429)
    # only events since THIS account was created: a recycled username must not show a previous owner's history
    rows = AuditLog.objects.filter(actor=request.user.username, timestamp__gte=request.user.date_joined).order_by("-id")[:100]
    return {"events": [{"time": r.timestamp.isoformat(), "event": r.event, "detail": r.detail} for r in rows],
            "chain_ok": chain_intact()}  # a yes/no only: no system-wide counts or ids are revealed
