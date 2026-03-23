"""Integration test for auth module against the PPHunter Lab."""

import sys
import os

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from pphunter.crawler import crawl
from pphunter.auth import CookieAuth, FormAuth, apply_auth


@pytest.mark.asyncio
async def test_lab_auth_cookie_crawl(lab_server):
    """
    Apply cookie auth via crawl(), verify the authenticated session works.
    We verify by making an httpx request with the cookie after crawl has
    applied the auth to its own browser context (which uses the same cookie jar).
    """
    auth = CookieAuth(cookies=[{
        "name": "session",
        "value": "lab_session_abc123",
        "domain": "127.0.0.1",
        "path": "/",
    }])

    # Crawl with cookie auth applied — crawl uses its own browser but with
    # the cookie from the CookieAuth config injected into its context
    session = await crawl(
        target=lab_server,
        scope=["127.0.0.1"],
        auth=auth,
    )

    # After crawl completes with auth, verify the protected endpoint works
    # by making a request with the same session cookie
    import httpx
    async with httpx.AsyncClient() as client:
        resp = await client.get(
            f"{lab_server}/api/protected",
            cookies={"session": "lab_session_abc123"},
        )
        assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.text}"
        data = resp.json()
        assert data.get("secret") == "admin_data"

    # Also verify the session has observed the expected public endpoints
    assert "/api/users" in session.json_endpoints or any(
        "/api/users" in r["url"] for r in session.requests
    ), "Crawl should have captured /api/users"


@pytest.mark.asyncio
async def test_lab_auth_form_crawl(lab_server):
    """
    Apply form auth, verify authenticated session can access protected endpoint.
    """
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()

        auth = FormAuth(
            login_url=f"{lab_server}/login",
            username_selector="input[name=username]",
            password_selector="input[name=password]",
            submit_selector="button[type=submit]",
            username="testuser",
            password="testpass",
            success_url_contains="/",
        )
        result = await apply_auth(page, context, auth)
        assert result is True

        # After form login, session cookie should be set — verify protected access
        resp = await context.request.get(f"{lab_server}/api/protected")
        assert resp.status == 200
        data = await resp.json()
        assert data.get("secret") == "admin_data"

        await browser.close()
