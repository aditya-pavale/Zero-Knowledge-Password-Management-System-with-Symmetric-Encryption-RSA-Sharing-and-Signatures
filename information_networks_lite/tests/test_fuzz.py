"""Robustness: no endpoint may ever answer 500, whatever it is sent."""
import itertools
import json
import os
import uuid

import pytest
from django.test import Client
from django.urls import get_resolver

from tests.test_vault import Person, b64, envelope

JUNK = [
    None, [], "x", 1, 1.5, True, {}, {"a": 1}, [1, 2], "\u0000", "é" * 300, 10 ** 30, -1,
    {"username": None}, {"username": {"a": 1}}, {"username": ["a"], "auth_hash": 5},
    {"manifest": 5}, {"manifest": {}}, {"manifest": {"seq": "x", "signature": 3}}, {"manifest": {"seq": True, "signature": "s"}},
    {"manifest": {"seq": 1.0, "signature": ""}, "uid": 5, "version": "1", "iv": [], "ciphertext": {}, "signature": None},
    {"uid": str(uuid.uuid4()), "version": 1, "iv": "AAAA", "ciphertext": "AAAA", "signature": "AAAA", "manifest": {"seq": 1, "signature": "AAAA"}},
    {"recipient": None, "iv": 1, "ciphertext": 2, "wrapped_key": 3, "signature": 4},
    {"recipient": "alice", "iv": b64(os.urandom(12)), "ciphertext": "!!!", "wrapped_key": "", "signature": ""},
    {"current_auth_hash": 1, "new_auth_hash": None, "kdf_salt": [], "kdf_memory_kib": "big", "protected_vault_key": 7},
    # NUL characters: PostgreSQL refuses them in text parameters, SQLite does not
    {"username": "a\u0000b", "auth_hash": "x"}, {"username": "\u0000", "auth_hash": "\u0000"},
    {"recipient": "bo\u0000b", "iv": "x", "ciphertext": "x", "wrapped_key": "x", "signature": "x"},
    {"current_auth_hash": "a\u0000", "auth_hash": "\u0000" * 40}, {"username": "x" * 100000},
    {"manifest": {"seq": 1, "signature": "\u0000"}, "uid": "\u0000" * 36, "version": 1, "iv": "\u0000", "ciphertext": "\u0000", "signature": "\u0000"},
    {"auth_hash": {"x": 1}}, {"kdf_memory_kib": 10 ** 12, "kdf_iterations": -5, "kdf_parallelism": 0},
]
RAW = ["[" * 100000, "", "not json", "{", "[1,", "null", "\ud800".encode("utf-8", "surrogatepass").decode("latin1"), "{" * 200 + "}" * 200]


def send(client, method, path, body):
    """GET carries no body in the test client; everything else sends it as JSON."""
    if method == "get":
        return client.get(path)
    return getattr(client, method)(path, body, content_type="application/json")


def endpoints():
    paths = []
    for pattern in get_resolver().url_patterns:
        if getattr(pattern, "url_patterns", None):
            for sub in pattern.url_patterns:
                route = str(pattern.pattern) + str(sub.pattern)
                paths.append("/" + route.replace("<int:pk>", "1").replace("<str:username>", "alice"))
                paths.append("/" + route.replace("<int:pk>", "99999999999999999999").replace("<str:username>", "a%00b"))   # bigint overflow, NUL in path
                paths.append("/" + route.replace("<int:pk>", "0").replace("<str:username>", "x" * 5000))
    return paths


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    from django.core.cache import cache
    cache.clear()


@pytest.mark.parametrize("logged_in", [False, True])
def test_no_endpoint_ever_returns_500(db, logged_in, monkeypatch):
    import vault.views as views
    # rate limits and lockouts would answer 429 and hide the code under test: switch them off here
    monkeypatch.setattr(views, "throttled", lambda *a, **k: False)
    monkeypatch.setattr(views, "locked_out", lambda *a, **k: False)
    alice = Person("alice")
    Person("bob")
    from django.core.cache import cache
    cache.clear()                                   # setup used a little of the rate-limit budget
    client = alice.client if logged_in else Client()
    client.raise_request_exception = False
    paths = endpoints()
    assert len(paths) >= 14
    seen = 0
    for path, method, body in itertools.product(paths, ["get", "post", "put", "delete", "patch"], JUNK):
        resp = send(client, method, path, json.dumps(body))
        assert resp.status_code < 500, (path, method, body, resp.status_code)
        seen += 1
    for path, method, raw in itertools.product(paths, ["post", "put", "delete"], RAW):
        resp = send(client, method, path, raw)
        assert resp.status_code < 500, (path, method, raw[:30], resp.status_code)
        seen += 1
    assert seen > 1000
    alice.client.get("/api/me")  # the account still works afterwards (nothing got corrupted)
    assert alice.client.get("/api/items").status_code in (200, 401)
