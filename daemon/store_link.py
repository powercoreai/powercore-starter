"""Connect this Vault to a powercore.app account.

The store opens ``/store-link?code=…`` in a normal tab. The page is served by Vault itself, so
no CORS or local-network permission is involved. When the user clicks Connect, Vault (not the
browser) sends the code to the store, which verifies its signature and records the link.

Loopback only: daemon/edge_gate.py refuses anything that arrives through a tunnel. It carries no secret and
proves only that something speaking Vault's protocol answered; treat it as onboarding.
"""

from __future__ import annotations

import base64
import html
import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from vault.store_catalog import STORE_ORIGIN
from vault.updates import VAULT_APP_VERSION

MAX_CODE = 2000
_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    # Not no-referrer: that would turn the form's Origin header into "null".
    "Referrer-Policy": "same-origin",
}
_STYLE = (
    "body{font-family:system-ui;background:#0a0a0b;color:#f4f4f5;max-width:32rem;margin:15vh auto;"
    "padding:0 1.5rem;line-height:1.5}button{font:inherit;font-weight:600;padding:.7rem 1.2rem;"
    "border:0;border-radius:8px;background:#22d3ee;color:#0a0a0b;cursor:pointer}"
)
_ERRORS = {
    "code_expired": "This link has expired. Go back to your account page and choose Connect Vault again.",
    "invalid_code": "This link isn’t valid. Go back to your account page and choose Connect Vault again.",
}
_OFFLINE = "Vault couldn’t reach powercore.app. Check your connection, then try again."


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>{title}</title>'
        f"<style>{_STYLE}</style></head><body><h1>{title}</h1>{body}</body></html>",
        status_code=status,
        headers=_HEADERS,
    )


def _failed(message: str, status: int = 400) -> HTMLResponse:
    return _page("Vault isn’t connected", f"<p>{html.escape(message)}</p>", status)


def account_in(code: str) -> str:
    """Email inside the code, for display only. The store checks the signature."""
    try:
        part = code.split(".", 1)[0]
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        return str(data.get("m") or "")[:320]
    except (ValueError, AttributeError):
        return ""


def complete(code: str) -> dict[str, Any]:
    """Send the code to the store. Returns {"ok": bool, "error"?: str}."""
    req = urllib.request.Request(
        f"{STORE_ORIGIN}/api/vault/link/complete",
        data=json.dumps({"code": code}).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": f"PowerCore-Vault/{VAULT_APP_VERSION}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            return {"ok": bool(json.loads(res.read().decode("utf-8")).get("ok"))}
    except urllib.error.HTTPError as e:
        try:
            return {"ok": False, "error": str(json.loads(e.read().decode("utf-8")).get("error") or "")}
        except (ValueError, AttributeError):
            return {"ok": False, "error": ""}
    except (OSError, ValueError):
        return {"ok": False, "error": "offline"}


def build_router(own_origins: tuple[str, ...]) -> APIRouter:
    router = APIRouter()

    @router.get("/store-link")
    def store_link_page(code: str = "") -> HTMLResponse:
        email = account_in(code) if len(code) <= MAX_CODE else ""
        if not email:
            return _failed(_ERRORS["invalid_code"])
        return _page(
            "Connect Vault",
            f"<p>Connect this Vault to <strong>{html.escape(email)}</strong> on powercore.app?</p>"
            "<p>This confirms Vault is installed. Your keys stay on this PC.</p>"
            '<form method="post" action="/store-link">'
            f'<input type="hidden" name="code" value="{html.escape(code, quote=True)}">'
            "<button>Connect Vault</button></form>",
        )

    @router.post("/store-link")
    async def store_link_connect(request: Request) -> HTMLResponse:
        from starlette.concurrency import run_in_threadpool

        # Only this page's own button may connect; other sites must not link a visitor's Vault.
        if request.headers.get("origin") not in own_origins:
            return _failed("Open this from your powercore.app account page.", 403)
        raw = await request.body()
        code = parse_qs(raw.decode("utf-8", "replace")).get("code", [""])[0] if len(raw) <= MAX_CODE * 2 else ""
        if not account_in(code):
            return _failed(_ERRORS["invalid_code"])
        result = await run_in_threadpool(complete, code)
        if not result["ok"]:
            return _failed(_ERRORS.get(result.get("error", ""), _OFFLINE), 502)
        return _page("Vault connected", "<p>You can close this tab and return to your account page.</p>")

    return router
