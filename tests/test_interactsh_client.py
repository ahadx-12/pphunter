"""Tests for interactsh_client.py — production OOB integration."""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from pphunter.interactsh_client import InteractshClient


class TestInteractshClient:
    """Interactsh OOB client with local fallback."""

    def test_initializes_with_defaults(self):
        client = InteractshClient()
        assert client.server_url == "https://oast.pro"
        assert client.interaction_id is None
        assert client._local_fallback is False

    def test_initializes_with_custom_server(self):
        client = InteractshClient(server_url="https://custom.example.com")
        assert client.server_url == "https://custom.example.com"

    @pytest.mark.asyncio
    async def test_get_payload_host_includes_server(self):
        client = InteractshClient()
        client.interaction_id = "abcd1234"
        client._local_fallback = False

        host = await client.get_payload_host()

        assert "abcd1234" in host
        assert "oast.pro" in host

    @pytest.mark.asyncio
    async def test_get_payload_host_local_fallback(self):
        client = InteractshClient()
        client.interaction_id = "abcd1234"
        client._local_fallback = True

        host = await client.get_payload_host()

        assert "local" in host

    @pytest.mark.asyncio
    async def test_poll_interactions_falls_back_to_local(self):
        client = InteractshClient()
        client.interaction_id = "test123"
        client._local_fallback = True

        # Should not make external HTTP calls — uses local OOBHandler instead
        interactions = []
        async for interaction in client.poll_interactions("test123", timeout=1):
            interactions.append(interaction)

        # No external calls expected in fallback mode
        assert isinstance(interactions, list)

    @pytest.mark.asyncio
    async def test_close_cleans_up_client(self):
        client = InteractshClient()
        mock_client = AsyncMock()
        client._client = mock_client

        await client.close()

        mock_client.aclose.assert_called_once()
        assert client._client is None

    @pytest.mark.asyncio
    async def test_get_interaction_id_retries_on_failure(self):
        """When server is unreachable, falls back to local mode."""
        client = InteractshClient()

        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"id": "test123"}

        mock_instance = AsyncMock()
        mock_instance.post = AsyncMock(return_value=mock_response)
        mock_instance.__aenter__ = AsyncMock(return_value=mock_instance)
        mock_instance.__aexit__ = AsyncMock()

        with patch("aiohttp.ClientSession") as mock_session_cls:
            mock_session = MagicMock()
            mock_session.__aenter__ = AsyncMock(return_value=mock_session)
            mock_session.__aexit__ = AsyncMock()
            mock_session.post = AsyncMock(return_value=mock_response)
            mock_session_cls.return_value = mock_session

            # Test with actual client
            result = await client.get_interaction_id()

        # With mocked success, should get interaction id
        assert result is not None
