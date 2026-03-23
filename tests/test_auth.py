"""Tests for auth.py — Cookie, Bearer, and Form authentication modes."""

import pytest
from playwright.async_api import async_playwright
from pphunter.auth import (
    apply_auth,
    verify_auth,
    CookieAuth,
    BearerAuth,
    FormAuth,
)


@pytest.mark.asyncio
async def test_cookie_auth_injection(lab_server):
    """Cookie mode: inject session cookie, verify /api/protected returns 200."""
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()

        # Apply cookie auth with the pre-established lab session
        auth = CookieAuth(cookies=[{
            "name": "session",
            "value": "lab_session_abc123",
            "domain": "127.0.0.1",
            "path": "/",
        }])
        result = await apply_auth(page, context, auth)
        assert result is True

        # Verify auth
        verified = await verify_auth(page, auth)
        assert verified is True

        # Navigate to protected endpoint and verify 200
        resp = await context.request.get(f"{lab_server}/api/protected")
        assert resp.status == 200
        data = await resp.json()
        assert data.get("secret") == "admin_data"

        await browser.close()


@pytest.mark.asyncio
async def test_bearer_auth_injection(lab_server):
    """Bearer mode: inject Authorization header, verify it appears in requests."""
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()

        auth = BearerAuth(token="lab_token_xyz", header_value_prefix="Bearer")
        result = await apply_auth(page, context, auth)
        assert result is True

        verified = await verify_auth(page, auth)
        assert verified is True

        await browser.close()


@pytest.mark.asyncio
async def test_form_auth_success(lab_server):
    """Form mode: apply auth with correct credentials, verify success."""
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

        verified = await verify_auth(page, auth)
        assert verified is True

        # After form login, session cookie should be set — verify protected access
        resp = await context.request.get(f"{lab_server}/api/protected")
        assert resp.status == 200
        data = await resp.json()
        assert data.get("secret") == "admin_data"

        await browser.close()


@pytest.mark.asyncio
async def test_form_auth_wrong_credentials(lab_server):
    """Form mode: wrong credentials should not succeed."""
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()
        page = await context.new_page()

        auth = FormAuth(
            login_url=f"{lab_server}/login",
            username_selector="input[name=username]",
            password_selector="input[name=password]",
            submit_selector="button[type=submit]",
            username="wronguser",
            password="wrongpass",
            success_url_contains="/",
        )
        result = await apply_auth(page, context, auth)
        # apply_auth returns False when wrong credentials submitted
        assert result is False

        await browser.close()
