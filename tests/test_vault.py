"""Server-side tests. Blobs are random-but-well-formed (the server can't tell, by design);
RSA keys are real so signature checks are genuine."""
import base64
import json
import os
import uuid

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from django.test import Client

from vault.crypto import item_signing_message, manifest_message, signing_message
from vault.models import AuditLog

b64 = lambda raw: base64.b64encode(raw).decode()
envelope = lambda: f"v1.{b64(os.urandom(12))}.{b64(os.urandom(48))}"
spki = lambda k: b64(k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def post(client, path, body):
    return client.post(f"/api/{path}", json.dumps(body), content_type="application/json")


class Person:
    """A registered, logged-in user with real RSA keys."""

    def __init__(self, name, password_hash=None):
        self.name = name
        self.auth_hash = password_hash or b64(os.urandom(32))
        self.sign = rsa.generate_private_key(65537, 2048)
        self.enc = rsa.generate_private_key(65537, 2048)
        self.client = Client()
        self.seq, self.entries = 0, {}
        payload = {
            "username": name, "auth_hash": self.auth_hash, "kdf_salt": b64(os.urandom(16)),
            "kdf_memory_kib": 65536, "kdf_iterations": 3, "kdf_parallelism": 1,
            "protected_vault_key": envelope(), "encrypted_encryption_private_key": envelope(),
            "encrypted_signing_private_key": envelope(),
            "encryption_public_key": spki(self.enc), "signing_public_key": spki(self.sign),
        }
        r = post(self.client, "register", payload)
        assert r.status_code == 200, r.content
        self.id = r.json()["id"]

    def manifest(self, entries, seq=None):
        """Signed manifest of `entries` ({uid: version}) at sequence number `seq` (default: next)."""
        seq = self.seq + 1 if seq is None else seq
        msg = manifest_message(self.id, seq, entries.items())
        return {"seq": seq, "signature": b64(self.sign.sign(msg, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256()))}

    def item_body(self, uid=None, version=1, entries=None, **tamper):
        """A signed item plus the manifest for the vault after adding/updating it, like the browser sends."""
        uid = uid or str(uuid.uuid4())
        iv, ct = b64(os.urandom(12)), b64(os.urandom(48))
        msg = item_signing_message(self.id, uid, version, iv, ct)
        sig = b64(self.sign.sign(msg, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256()))
        entries = {**self.entries, uid: version} if entries is None else entries
        return {"uid": uid, "version": version, "iv": iv, "ciphertext": ct, "signature": sig,
                "manifest": self.manifest(entries), **tamper}

    def create(self, **tamper):
        body = self.item_body(**tamper)
        r = post(self.client, "items", body)
        if r.status_code == 201:
            self.seq += 1
            self.entries[body["uid"]] = body["version"]
        return r

    def update(self, item, version, **tamper):
        body = self.item_body(uid=item["uid"], version=version, **tamper)
        r = self.client.put(f"/api/items/{item['id']}", json.dumps(body), content_type="application/json")
        if r.status_code == 200:
            self.seq += 1
            self.entries[item["uid"]] = version
        return r

    def delete(self, item, **manifest_override):
        entries = {k: v for k, v in self.entries.items() if k != item["uid"]}
        body = {"manifest": {**self.manifest(entries), **manifest_override}}
        r = self.client.delete(f"/api/items/{item['id']}", json.dumps(body), content_type="application/json")
        if r.status_code == 200:
            self.seq += 1
            self.entries = entries
        return r

    def share_body(self, to, **tamper):
        iv, ct, wk = b64(os.urandom(12)), b64(os.urandom(48)), b64(os.urandom(384))
        msg = signing_message(self.name, to, iv, ct, wk)
        sig = b64(self.sign.sign(msg, padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256()))
        return {"recipient": to, "iv": iv, "ciphertext": ct, "wrapped_key": wk, "signature": sig, **tamper}


@pytest.fixture
def alice(db):
    return Person("alice")


@pytest.fixture
def bob(db):
    return Person("bob")


def test_login_hides_whether_user_exists(alice):
    bad_pw = post(Client(), "login", {"username": "alice", "auth_hash": b64(os.urandom(32))})
    no_user = post(Client(), "login", {"username": "nobody", "auth_hash": b64(os.urandom(32))})
    assert (bad_pw.status_code, bad_pw.json()) == (no_user.status_code, no_user.json()) == (401, bad_pw.json())
    ok = post(Client(), "login", {"username": "alice", "auth_hash": alice.auth_hash})
    assert ok.status_code == 200 and ok.json()["username"] == "alice"


def test_prelogin_fake_salt_is_stable(db):
    a = post(Client(), "prelogin", {"username": "ghost"}).json()
    assert a == post(Client(), "prelogin", {"username": "ghost"}).json()


def test_register_rejects_garbage(db):
    r = post(Client(), "register", {"username": "x", "auth_hash": "nope"})
    assert r.status_code == 400


def test_duplicate_username_rejected(alice):
    with pytest.raises(AssertionError):
        Person("alice")


def test_items_need_login_and_are_private(alice, bob):
    assert Client().get("/api/items").status_code == 401
    created = alice.create()
    assert created.status_code == 201
    item_id = created.json()["id"]
    assert bob.client.get("/api/items").json()["items"] == []
    assert bob.client.delete(f"/api/items/{item_id}").status_code == 404
    assert len(alice.client.get("/api/items").json()["items"]) == 1


def test_item_rejects_malformed_blob(alice):
    assert alice.create(iv="short").status_code == 400


def test_valid_share_is_delivered_and_revocable(alice, bob):
    r = post(alice.client, "shares", alice.share_body("bob"))
    assert r.status_code == 201
    inbox = bob.client.get("/api/shares").json()["inbox"]
    assert [s["sender"] for s in inbox] == ["alice"]
    assert bob.client.delete(f"/api/shares/{inbox[0]['id']}").status_code == 200


def test_forged_or_tampered_share_is_rejected(alice, bob):
    assert post(alice.client, "shares", alice.share_body("bob", ciphertext=b64(os.urandom(48)))).status_code == 400
    assert post(bob.client, "shares", alice.share_body("bob")).status_code == 400  # signed by alice, sent by bob
    assert post(alice.client, "shares", alice.share_body("alice")).status_code == 400  # can't share to self


def test_third_party_cannot_delete_share(alice, bob):
    sid = post(alice.client, "shares", alice.share_body("bob")).json()["id"]
    mallory = Person("mallory")
    assert mallory.client.delete(f"/api/shares/{sid}").status_code == 404


def test_public_keys_endpoint(alice, bob):
    keys = alice.client.get("/api/users/bob/keys").json()
    assert keys["encryption_public_key"] == spki(bob.enc)
    assert alice.client.get("/api/users/ghost/keys").status_code == 404


def test_audit_chain_detects_tampering(alice):
    assert alice.client.get("/api/audit").json()["chain_ok"] is True
    row = AuditLog.objects.first()
    AuditLog.objects.filter(pk=row.pk).update(event="something_else")
    assert not AuditLog.verify()["ok"]


def test_audit_never_logs_secrets(alice):
    alice.create()
    dump = json.dumps(list(AuditLog.objects.values("event", "detail")))
    assert alice.auth_hash not in dump and "ciphertext" not in dump


def test_security_headers(alice):
    r = alice.client.get("/api/me")
    assert "script-src 'self'" in r["Content-Security-Policy"] and r["Cache-Control"] == "no-store"


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    from django.core.cache import cache
    cache.clear()


def test_lockout_after_repeated_failures(alice):
    for _ in range(10):
        assert post(Client(), "login", {"username": "alice", "auth_hash": b64(os.urandom(32))}).status_code == 401
    # even the right password is refused while locked
    assert post(Client(), "login", {"username": "alice", "auth_hash": alice.auth_hash}).status_code == 429


def test_rate_limit_per_ip(db):
    codes = [post(Client(), "prelogin", {"username": "x"}).status_code for _ in range(25)]
    assert codes[:20] == [200] * 20 and 429 in codes[20:]


def test_change_password_rewraps_and_logs_out_other_sessions(alice):
    other = Client()
    assert post(other, "login", {"username": "alice", "auth_hash": alice.auth_hash}).status_code == 200
    new_hash = b64(os.urandom(32))
    change = {"current_auth_hash": alice.auth_hash, "new_auth_hash": new_hash, "kdf_salt": b64(os.urandom(16)),
              "kdf_memory_kib": 65536, "kdf_iterations": 3, "kdf_parallelism": 1, "protected_vault_key": envelope()}
    assert post(alice.client, "change-password", {**change, "current_auth_hash": b64(os.urandom(32))}).status_code == 400
    assert post(alice.client, "change-password", change).status_code == 200
    assert alice.client.get("/api/me").status_code == 200       # this session survives
    assert other.get("/api/me").status_code == 401               # the other one doesn't
    assert post(Client(), "login", {"username": "alice", "auth_hash": alice.auth_hash}).status_code == 401
    assert post(Client(), "login", {"username": "alice", "auth_hash": new_hash}).status_code == 200


def test_health(db):
    assert Client().get("/api/health").json() == {"status": "ok"}


# ---------------------------------------------------------------- hardening

def test_malformed_input_is_400_not_500(db):
    c = Client()
    for body in ({"username": 5, "auth_hash": 5}, {"username": None}, [], {"username": "x" * 5}):
        assert post(c, "register", body).status_code == 400
    assert post(c, "login", {"username": ["a"], "auth_hash": {"x": 1}}).status_code in (400, 401)
    assert c.post("/api/login", "not json", content_type="application/json").status_code == 400


def test_usernames_are_case_insensitive_unique(alice):
    with pytest.raises(AssertionError):
        Person("ALICE")


def test_inbox_cap(alice, bob, monkeypatch):
    import vault.views as v
    monkeypatch.setattr(v, "MAX_INBOX", 2)
    for _ in range(2):
        assert post(alice.client, "shares", alice.share_body("bob")).status_code == 201
    assert post(alice.client, "shares", alice.share_body("bob")).status_code == 400


def test_item_cap(alice, monkeypatch):
    import vault.views as v
    monkeypatch.setattr(v, "MAX_ITEMS", 1)
    assert alice.create().status_code == 201
    assert alice.create().status_code == 400


def test_oversized_request_rejected(alice):
    assert alice.create(ciphertext=b64(os.urandom(300 * 1024))).status_code in (400, 413)


def test_user_lookup_is_rate_limited(alice, bob):
    codes = [alice.client.get("/api/users/bob/keys").status_code for _ in range(35)]
    assert codes[:30] == [200] * 30 and 429 in codes[30:]


def test_csrf_is_enforced_for_browsers(alice):
    strict = Client(enforce_csrf_checks=True)
    assert strict.post("/api/login", "{}", content_type="application/json").status_code == 403


def test_extra_security_headers(alice):
    r = alice.client.get("/api/me")
    assert r["Permissions-Policy"] and r["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "form-action 'self'" in r["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in r["Content-Security-Policy"]


def test_vendored_argon2_has_not_been_tampered_with():
    import hashlib
    from pathlib import Path
    vendor = Path(__file__).resolve().parent.parent / "frontend" / "static" / "vendor"
    for line in (vendor / "SHA256SUMS").read_text().split("\n"):
        if line.strip():
            digest, name = line.split()
            assert hashlib.sha256((vendor / name).read_bytes()).hexdigest() == digest, name


def test_debug_is_off_unless_asked(monkeypatch):
    import importlib, sys
    monkeypatch.delenv("DJANGO_DEBUG", raising=False)
    monkeypatch.delenv("DJANGO_SECRET_KEY", raising=False)
    monkeypatch.delitem(sys.modules, "pytest")  # settings only tolerate a missing key under pytest/debug
    import config.settings as settings
    with pytest.raises(RuntimeError):
        importlib.reload(settings)
    monkeypatch.setitem(sys.modules, "pytest", pytest)
    importlib.reload(settings)
    assert settings.DEBUG is False


# ---------------------------------------------------------------- signed items + manifest

def test_unsigned_or_forged_items_rejected(alice, bob):
    body = alice.item_body()
    assert post(alice.client, "items", {k: v for k, v in body.items() if k != "signature"}).status_code == 400
    assert post(alice.client, "items", {**body, "ciphertext": b64(os.urandom(48))}).status_code == 400  # tampered
    assert post(alice.client, "items", bob.item_body()).status_code == 400  # bob's signatures, alice's session
    assert alice.create(version=2).status_code == 400  # must start at 1
    assert alice.client.get("/api/items").json()["items"] == []


def test_signature_cannot_be_moved_to_another_uid(alice):
    a = alice.item_body()
    assert post(alice.client, "items", {**a, "uid": str(uuid.uuid4())}).status_code == 400


def test_item_update_requires_next_version_and_valid_signature(alice):
    item = alice.create().json()
    uid = item["uid"]
    assert alice.update(item, 1).status_code == 400                                  # replay / stale
    assert alice.update(item, 3, entries={uid: 3}).status_code == 400                # skipped version
    assert alice.update(item, 2, signature=item["signature"]).status_code == 400    # old signature reused
    ok = alice.update(item, 2)
    assert ok.status_code == 200 and ok.json()["version"] == 2
    assert alice.update({**item, "uid": str(uuid.uuid4())}, 3).status_code == 400    # uid can't change


def test_same_uid_allowed_for_different_users(alice, bob):
    uid = str(uuid.uuid4())
    assert alice.create(uid=uid).status_code == 201
    assert bob.create(uid=uid).status_code == 201


def test_manifest_matches_server_state_and_is_signed(alice):
    assert alice.client.get("/api/items").json()["manifest"] == {"seq": 0, "signature": ""}
    a, b = alice.create().json(), alice.create().json()
    alice.update(a, 2)
    got = alice.client.get("/api/items").json()
    assert got["manifest"]["seq"] == 3
    entries = {i["uid"]: i["version"] for i in got["items"]}
    assert entries == {a["uid"]: 2, b["uid"]: 1} == alice.entries
    # exactly what the browser verifies on load
    from vault.crypto import verify_signature
    assert verify_signature(spki(alice.sign), got["manifest"]["signature"], manifest_message(alice.id, 3, entries.items()))


def test_manifest_must_describe_the_real_vault(alice):
    alice.create()
    other = str(uuid.uuid4())
    # manifest that lists an item that isn't there / omits the new one is refused (and nothing is written)
    r = alice.create(manifest=alice.manifest({other: 1}))
    assert r.status_code == 400
    r = alice.create(manifest=alice.manifest(alice.entries))  # forgets to include the new item
    assert r.status_code == 400
    assert len(alice.client.get("/api/items").json()["items"]) == 1


def test_manifest_sequence_must_advance_by_one(alice):
    alice.create()
    body = alice.item_body()
    for seq in (alice.seq, alice.seq + 2, 0):  # replayed, skipped, reset
        assert post(alice.client, "items", {**body, "manifest": alice.manifest({**alice.entries, body["uid"]: 1}, seq=seq)}).status_code in (400, 409)
    assert alice.client.get("/api/items").json()["manifest"]["seq"] == 1


def test_stale_device_gets_conflict(alice):
    alice.create()
    stale = alice.manifest({**alice.entries, "x": 1}, seq=1)  # a device that missed the first change
    assert post(alice.client, "items", {**alice.item_body(), "manifest": stale}).status_code == 409


def test_delete_requires_valid_manifest(alice):
    a, b = alice.create().json(), alice.create().json()
    assert alice.delete(a, signature=b64(os.urandom(256))).status_code == 400   # bad manifest signature
    assert len(alice.client.get("/api/items").json()["items"]) == 2             # rolled back, nothing deleted
    assert alice.delete(a).status_code == 200
    assert [i["uid"] for i in alice.client.get("/api/items").json()["items"]] == [b["uid"]]


def test_server_cannot_forge_manifest_for_hidden_item(alice):
    """If the database owner deletes an item behind the scenes, the stored manifest no longer matches
    the item list, which is exactly what the browser checks (and flags) on load."""
    from vault.models import Item
    a, _ = alice.create().json(), alice.create().json()
    Item.objects.filter(uid=a["uid"]).delete()                                  # server silently hides it
    got = alice.client.get("/api/items").json()
    from vault.crypto import verify_signature
    entries = {i["uid"]: i["version"] for i in got["items"]}
    assert not verify_signature(spki(alice.sign), got["manifest"]["signature"],
                                manifest_message(alice.id, got["manifest"]["seq"], entries.items()))


# ---------------------------------------------------------------- review round 2

def _pw_change(client, current):
    return post(client, "change-password", {
        "current_auth_hash": current, "new_auth_hash": b64(os.urandom(32)), "kdf_salt": b64(os.urandom(16)),
        "kdf_memory_kib": 65536, "kdf_iterations": 3, "kdf_parallelism": 1, "protected_vault_key": envelope()})


def test_password_change_cannot_be_used_to_guess_the_password(alice):
    codes = [_pw_change(alice.client, b64(os.urandom(32))).status_code for _ in range(8)]
    assert codes[:5] == [400] * 5 and set(codes[5:]) == {429}
    assert _pw_change(alice.client, alice.auth_hash).status_code == 429  # even the right one is locked for now


def test_delete_account_needs_the_password_and_removes_everything(alice, bob):
    from vault.models import Item, Share, User
    alice.create()
    post(alice.client, "shares", alice.share_body("bob"))
    assert post(alice.client, "delete-account", {"auth_hash": b64(os.urandom(32))}).status_code == 400
    assert User.objects.filter(username="alice").exists()
    assert post(alice.client, "delete-account", {"auth_hash": alice.auth_hash}).status_code == 200
    assert not User.objects.filter(username="alice").exists()
    assert Item.objects.count() == 0 and Share.objects.count() == 0
    assert alice.client.get("/api/me").status_code == 401                      # session is gone too
    assert post(Client(), "login", {"username": "alice", "auth_hash": alice.auth_hash}).status_code == 401
    assert bob.client.get("/api/me").status_code == 200                        # others unaffected


def test_delete_account_is_lockout_protected(alice):
    for _ in range(5):
        post(alice.client, "delete-account", {"auth_hash": b64(os.urandom(32))})
    assert post(alice.client, "delete-account", {"auth_hash": alice.auth_hash}).status_code == 429


def test_audit_is_rate_limited_and_reveals_no_global_numbers(alice, bob):
    body = alice.client.get("/api/audit").json()
    assert set(body) == {"events", "chain_ok"}                                 # no counts / row ids of the whole system
    codes = [alice.client.get("/api/audit").status_code for _ in range(35)]
    assert 429 in codes


def test_audit_chain_status_reflects_tampering_after_cache_expiry(alice):
    from django.core.cache import cache
    from vault.models import AuditLog
    AuditLog.objects.filter(pk=AuditLog.objects.first().pk).update(event="edited")
    cache.clear()
    assert alice.client.get("/api/audit").json()["chain_ok"] is False


def test_secret_key_is_not_a_shared_constant(tmp_path, monkeypatch):
    """Outside pytest the dev key is random per checkout; production must supply its own."""
    import importlib, sys
    import config.settings as settings
    monkeypatch.delitem(sys.modules, "pytest")
    monkeypatch.setattr(settings, "BASE_DIR", tmp_path)
    key1 = settings._dev_secret_key()
    assert len(key1) >= 60 and key1 != "dev-only-insecure-key"
    assert settings._dev_secret_key() == key1                                  # stable for the checkout
    assert oct((tmp_path / ".dev_secret_key").stat().st_mode)[-3:] == "600"


def test_recycled_username_does_not_inherit_the_old_owners_history(alice):
    from vault.models import AuditLog
    alice.create()
    assert any(e["event"] == "item_create" for e in alice.client.get("/api/audit").json()["events"])
    assert post(alice.client, "delete-account", {"auth_hash": alice.auth_hash}).status_code == 200
    again = Person("alice")                                   # a different person takes the freed name
    events = [e["event"] for e in again.client.get("/api/audit").json()["events"]]
    assert events == ["register"], events                     # none of the previous owner's events
    assert AuditLog.objects.filter(event="item_create").exists()  # (the log itself is kept intact for the chain)


def test_nul_characters_are_a_400_on_every_database(alice):
    """PostgreSQL cannot store NUL in text columns; SQLite can. Both must answer 400, never 500."""
    c = Client(raise_request_exception=False)
    for path, body in [("login", {"username": "a\u0000b", "auth_hash": "x"}), ("prelogin", {"username": "\u0000"}),
                       ("register", {"username": "a\u0000b"}), ("login", {"username": "x", "auth_hash": "\u0000" * 5})]:
        assert post(c, path, body).status_code == 400, path
    assert post(alice.client, "shares", {"recipient": "bo\u0000b"}).status_code == 400
    assert alice.client.get("/api/users/a%00b/keys").status_code == 400
    assert alice.client.get("/api/items/99999999999999999999").status_code in (404, 405)   # huge id: no overflow 500


def test_absurdly_deep_json_is_a_400(db):
    c = Client(raise_request_exception=False)
    assert c.post("/api/login", "[" * 100000, content_type="application/json").status_code == 400
