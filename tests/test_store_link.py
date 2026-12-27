"""/store-link: only Vault's own page can connect, and only the store decides if a code is good."""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

OWN = "http://127.0.0.1:18899"


def _code(email="buyer@example.com"):
    return base64.urlsafe_b64encode(json.dumps({"m": email}).encode()).decode().rstrip("=") + ".sig"


@pytest.fixture()
def client(home, monkeypatch):
    from daemon import store_link
    from daemon.app import app

    sent = []
    monkeypatch.setattr(store_link, "complete", lambda code: sent.append(code) or {"ok": True})
    c = TestClient(app, base_url=OWN)
    c.sent = sent
    return c


def test_page_names_the_account_and_escapes_it(client):
    r = client.get("/store-link", params={"code": _code("<b>x@y.z")})
    assert r.status_code == 200
    assert "&lt;b&gt;x@y.z" in r.text and "<b>x@y.z" not in r.text
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert client.sent == []


def test_own_button_connects_without_an_admin_session(client):
    r = client.post("/store-link", data={"code": _code()}, headers={"origin": OWN})
    assert r.status_code == 200 and "Vault connected" in r.text
    assert client.sent == [_code()]


@pytest.mark.parametrize("origin", [None, "null", "https://powercore.app", "https://evil.example"])
def test_other_origins_cannot_connect(client, origin):
    r = client.post("/store-link", data={"code": _code()}, headers={"origin": origin} if origin else {})
    assert r.status_code in (401, 403)
    assert client.sent == []


def test_store_refusal_is_shown(client, monkeypatch):
    from daemon import store_link

    monkeypatch.setattr(store_link, "complete", lambda code: {"ok": False, "error": "code_expired"})
    r = client.post("/store-link", data={"code": _code()}, headers={"origin": OWN})
    assert r.status_code == 502 and "expired" in r.text


@pytest.mark.parametrize("code", ["", "junk", "x" * 5000], ids=["empty", "junk", "too-long"])
def test_bad_codes_never_reach_the_store(client, code):
    assert client.get("/store-link", params={"code": code}).status_code == 400
    assert client.post("/store-link", data={"code": code}, headers={"origin": OWN}).status_code == 400
    assert client.sent == []


def test_not_reachable_through_a_tunnel(client):
    r = client.get("/store-link", params={"code": _code()}, headers={"cf-ray": "abc"})
    assert r.status_code == 403


def test_pages_carry_the_artwork_and_load_nothing_remote(client):
    page = client.get("/store-link", params={"code": _code()})
    assert "url(data:image/webp;base64," in page.text
    assert "img-src data:" in page.headers["content-security-policy"]
    assert "src=" not in page.text and "@import" not in page.text
