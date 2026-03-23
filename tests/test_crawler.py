"""Tests for crawler.py."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from pphunter.crawler import Session, crawl, _url_matches_scope, wait_for_spa_ready, STEALTH_USER_AGENT


def test_url_matches_scope():
    """Test scope enforcement logic."""
    assert _url_matches_scope("https://app.example.com/js/app.js", ["app.example.com"])
    assert _url_matches_scope("https://api.example.com/data.json", ["app.example.com", "api.example.com"])
    assert not _url_matches_scope("https://evil.com/js/app.js", ["app.example.com"])
    assert _url_matches_scope("https://sub.app.example.com/js/app.js", ["app.example.com"])


def test_session_dataclass():
    """Test Session dataclass instantiation."""
    session = Session(
        target="https://example.com",
        scope=["example.com"],
        scripts=["https://example.com/app.js"],
        requests=[],
        proto_baseline={"constructor": "object"},
        url_params=["page", "id"],
        json_endpoints=["https://api.example.com/data"],
    )
    assert session.target == "https://example.com"
    assert "example.com" in session.scope
    assert len(session.scripts) == 1
    assert isinstance(session.proto_baseline, dict)


@pytest.mark.asyncio
async def test_crawl_example():
    """Crawl example.com and assert session structure is valid."""
    session = await crawl("https://example.com", ["example.com"], timeout=15000)

    assert isinstance(session.scripts, list)
    assert isinstance(session.proto_baseline, dict)
    assert isinstance(session.url_params, list)
    assert isinstance(session.requests, list)
    assert session.target == "https://example.com"
    assert session.scope == ["example.com"]


# ---- Step 0c: SPA/CDN stealth fixes ----

def test_stealth_user_agent_defined():
    """STEALTH_USER_AGENT is defined and is a realistic browser UA string."""
    assert STEALTH_USER_AGENT.startswith("Mozilla/5.0")
    assert "Chrome/120" in STEALTH_USER_AGENT
    assert "Safari/537" in STEALTH_USER_AGENT


@pytest.mark.asyncio
async def test_wait_for_spa_ready_handles_timeout():
    """
    wait_for_spa_ready handles TimeoutError from networkidle gracefully.
    Mocks wait_for_load_state to raise TimeoutError, asserts crawl still completes.
    """
    mock_page = MagicMock()
    # First call raises TimeoutError (networkidle), second call (wait_for_timeout) succeeds
    mock_page.wait_for_load_state.side_effect = [Exception("timeout"), None]
    mock_page.wait_for_timeout = AsyncMock()
    mock_page.wait_for_function = AsyncMock()

    # Should not raise — should fall through to timeout wait
    await wait_for_spa_ready(mock_page, timeout=5000)
    # Should have called wait_for_timeout (3s fallback)
    mock_page.wait_for_timeout.assert_called_once_with(3000)


@pytest.mark.asyncio
async def test_wait_for_spa_ready_react_hydration_marker():
    """wait_for_spa_ready detects React 18 hydration marker via wait_for_function."""
    mock_page = MagicMock()
    mock_page.wait_for_load_state = AsyncMock()
    mock_page.wait_for_timeout = AsyncMock()
    mock_page.wait_for_function = AsyncMock()

    await wait_for_spa_ready(mock_page, timeout=5000)

    # Should have called wait_for_function for hydration check
    mock_page.wait_for_function.assert_called_once()


def test_crawl_launch_args_include_automation_controlled():
    """
    Verify that browser launch args include --disable-blink-features=AutomationControlled.
    """
    with patch("pphunter.crawler.async_playwright") as mock_playwright:
        mock_browser = MagicMock()
        mock_browser.close = AsyncMock()
        mock_context = MagicMock()
        mock_page = MagicMock()
        mock_browser.new_context = AsyncMock(return_value=mock_context)
        mock_context.new_page = AsyncMock(return_value=mock_page)
        mock_page.goto = AsyncMock()
        mock_page.wait_for_load_state = AsyncMock()
        mock_page.wait_for_timeout = AsyncMock()
        mock_page.wait_for_function = AsyncMock()
        mock_page.content = AsyncMock(return_value="<html></html>")
        mock_page.evaluate = AsyncMock(return_value={})
        mock_context.add_init_script = AsyncMock()
        mock_context.route = AsyncMock()
        mock_playwright.return_value.__aenter__.return_value.chromium.launch = AsyncMock(return_value=mock_browser)

        from pphunter.crawler import crawl
        import asyncio
        asyncio.run(crawl("https://example.com", ["example.com"], timeout=5000))

        # Verify launch was called with stealth args
        call_kwargs = mock_playwright.return_value.__aenter__.return_value.chromium.launch.call_args
        assert call_kwargs is not None
        launch_kwargs = call_kwargs.kwargs if hasattr(call_kwargs, 'kwargs') else call_kwargs[1]
        assert "--disable-blink-features=AutomationControlled" in launch_kwargs.get("args", [])
