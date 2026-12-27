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
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse

from vault.store_catalog import STORE_ORIGIN
from vault.updates import VAULT_APP_VERSION

MAX_CODE = 2000
_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; "
        "base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
    # Not no-referrer: that would turn the form's Origin header into "null".
    "Referrer-Policy": "same-origin",
}
_ART = Path(__file__).with_name("store_link_art.webp")
# Same split layout and artwork as powercore.app/sign-in. The emblem shows the state: dim while
# deciding, lit once connected, grey when something failed.
_STYLE = """
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0a0a0b;color:#f4f4f5;font-family:Inter,"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif}
.shell{display:grid;grid-template-columns:minmax(320px,480px) 1fr;min-height:100vh}
.panel{display:flex;align-items:center;padding:40px 36px 48px;border-right:1px solid #2a2a30}
.inner{width:100%;max-width:360px;margin:0 auto}
.logo{display:flex;align-items:center;gap:10px;margin-bottom:28px;font-size:13px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.mark{width:36px;height:36px;border-radius:50%;background:var(--art) -23px -4px/82px 46px no-repeat}
h1{margin:0 0 8px;font-size:clamp(1.6rem,2.5vw,1.95rem);font-weight:700;letter-spacing:-.02em;line-height:1.2}
p{margin:0 0 14px;color:#a1a1aa;font-size:.95rem;line-height:1.5;overflow-wrap:anywhere}
p strong{color:#f4f4f5;font-weight:600}
.cta{display:flex;align-items:center;justify-content:center;width:100%;min-height:46px;margin-top:28px;border:0;border-radius:8px;background:#22d3ee;color:#0a0a0b;font:inherit;font-size:.98rem;font-weight:600;text-decoration:none;cursor:pointer}
.cta:hover{filter:brightness(1.06)}
.cta:focus-visible{outline:2px solid #22d3ee;outline-offset:3px}
.art{background:var(--art) center/cover no-repeat;filter:saturate(.85) brightness(.55)}
.connected .art{filter:none;animation:light 1.4s cubic-bezier(.16,1,.3,1)}
.failed .art{filter:grayscale(1) brightness(.4)}
@keyframes light{from{filter:saturate(.85) brightness(.55)}}
@media (prefers-reduced-motion:reduce){.connected .art{animation:none}}
@media (max-width:900px){.shell{grid-template-columns:1fr;grid-template-rows:38vh auto}.art{order:-1}.panel{align-items:flex-start;padding:28px 24px 48px;border:0}}
"""
_ERRORS = {
    "code_expired": "This link has expired. Go back to your account page and choose Connect Vault again.",
    "invalid_code": "This link isn’t valid. Go back to your account page and choose Connect Vault again.",
}
_OFFLINE = "Vault couldn’t reach powercore.app. Check your connection, then try again."


@lru_cache(maxsize=1)
def _art() -> str:
    """Artwork as a CSS value, so the page needs no network or extra route."""
    try:
        return f"url(data:image/webp;base64,{base64.b64encode(_ART.read_bytes()).decode('ascii')})"
    except OSError:
        return "none"


def _page(title: str, body: str, status: int = 200, state: str = "") -> HTMLResponse:
    return HTMLResponse(
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{title} — PowerCore Vault</title><style>:root{{--art:{_art()}}}{_STYLE}</style></head>"
        f'<body class="{state}"><div class="shell"><main class="panel"><div class="inner">'
        f'<div class="logo"><span class="mark" aria-hidden="true"></span>PowerCore</div>'
        f'<h1>{title}</h1>{body}</div></main><div class="art" aria-hidden="true"></div></div></body></html>',
        status_code=status,
        headers=_HEADERS,
    )


def _account_link(text: str) -> str:
    return f'<a class="cta" href="{html.escape(STORE_ORIGIN, quote=True)}/account/">{text}</a>'


def _failed(message: str, status: int = 400) -> HTMLResponse:
    body = f"<p>{html.escape(message)}</p>{_account_link('Go to your account')}"
    return _page("Vault isn’t connected", body, status, "failed")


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
            '<button class="cta">Connect Vault</button></form>',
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
        return _page(
            "Vault connected",
            "<p>powercore.app now knows Vault is installed. Your keys stayed on this PC.</p>"
            + _account_link("Back to your account"),
            state="connected",
        )

    return router
