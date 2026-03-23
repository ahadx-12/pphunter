"""Tests for property_access_hooker.py — prototype chain access logging."""

import pytest
from unittest.mock import AsyncMock, MagicMock

from pphunter.property_access_hooker import (
    DANGEROUS_KEYS,
    INJECT_SCRIPT,
    REMOVE_SCRIPT,
    _gadget_viable_key,
    inject_hooks,
    collect_accesses,
    remove_hooks,
    PrototypeAccess,
)


class TestInjectHooks:
    """Script injection into Playwright page."""

    @pytest.mark.asyncio
    async def test_adds_init_script(self):
        mock_context = AsyncMock()
        page = MagicMock()
        page.context = mock_context

        await inject_hooks(page)

        mock_context.add_init_script.assert_called_once()
        # Verify the injected script contains DANGEROUS_KEYS
        injected = mock_context.add_init_script.call_args[0][0]
        assert "DANGEROUS_KEYS" in injected or "innerHTML" in injected


class TestRemoveHooks:
    """Hook removal after collection."""

    @pytest.mark.asyncio
    async def test_evaluates_remove_script(self):
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value=None)

        await remove_hooks(page)

        page.evaluate.assert_called_once()
        # Verify remove script calls delete on Object.prototype
        called_script = page.evaluate.call_args[0][0]
        assert "delete" in called_script


class TestGadgetViableKey:
    """Check which keys are in the gadget DB."""

    def test_innerHTML_is_viable(self):
        assert _gadget_viable_key("innerHTML") is True

    def test_transport_url_is_viable(self):
        assert _gadget_viable_key("transport_url") is True

    def test_srcdoc_is_viable(self):
        assert _gadget_viable_key("srcdoc") is True

    def test_onerror_is_viable(self):
        assert _gadget_viable_key("onerror") is True

    def test_random_key_not_viable(self):
        assert _gadget_viable_key("pphunter_random_xyz") is False

    def test_htmlContent_is_viable(self):
        assert _gadget_viable_key("htmlContent") is True


class TestDangerousKeys:
    """DANGEROUS_KEYS constant contains expected entries."""

    def test_contains_innerHTML(self):
        assert "innerHTML" in DANGEROUS_KEYS

    def test_contains_transport_url(self):
        assert "transport_url" in DANGEROUS_KEYS

    def test_contains_srcdoc(self):
        assert "srcdoc" in DANGEROUS_KEYS

    def test_contains_onerror(self):
        assert "onerror" in DANGEROUS_KEYS

    def test_contains_NODE_OPTIONS(self):
        assert "NODE_OPTIONS" in DANGEROUS_KEYS


class TestCollectAccesses:
    """Retrieve prototype accesses from page."""

    @pytest.mark.asyncio
    async def test_returns_list_of_accesses(self):
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value=[
            {"key": "innerHTML", "timestamp": 12345, "stack": "fn@line 1"},
            {"key": "transport_url", "timestamp": 12350, "stack": "fn2@line 2"},
        ])

        accesses = await collect_accesses(page)

        assert len(accesses) == 2
        assert accesses[0].key == "innerHTML"
        assert accesses[0].gadget_viable is True
        assert accesses[1].key == "transport_url"
        assert accesses[1].gadget_viable is True

    @pytest.mark.asyncio
    async def test_marks_unknown_keys_as_not_viable(self):
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value=[
            {"key": "pphunter_unknown_key", "timestamp": 12345, "stack": "fn@line 1"},
        ])

        accesses = await collect_accesses(page)

        assert accesses[0].gadget_viable is False

    @pytest.mark.asyncio
    async def test_empty_list_when_no_accesses(self):
        page = AsyncMock()
        page.evaluate = AsyncMock(return_value=[])

        accesses = await collect_accesses(page)

        assert accesses == []
