"""PPHunter — Production OOB integration via interactsh."""

from __future__ import annotations

import asyncio
import httpx
import uuid
from typing import AsyncIterator


DEFAULT_INTERACTSH_SERVER = "https://oast.pro"


class InteractshClient:
    """
    Production OOB callback client using interactsh.

    Falls back to local mock when server is unreachable or not configured.
    """

    def __init__(
        self,
        server_url: str | None = None,
        token: str | None = None,
    ):
        self.server_url = server_url or DEFAULT_INTERACTSH_SERVER
        self.token = token
        self.interaction_id: str | None = None
        self.payload_host: str | None = None
        self._client: httpx.AsyncClient | None = None
        self._local_fallback = False

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            headers = {}
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            self._client = httpx.AsyncClient(
                base_url=self.server_url,
                headers=headers,
                timeout=30.0,
            )
        return self._client

    async def get_interaction_id(self) -> str:
        """
        Register with interactsh server and get a unique interaction ID.
        Returns the full correlation ID for this session.
        """
        try:
            client = await self._get_client()
            # interactsh registration endpoint
            resp = await client.post("/register")
            if resp.status_code == 200:
                data = resp.json()
                self.interaction_id = data.get("id", str(uuid.uuid4()))
            else:
                self.interaction_id = str(uuid.uuid4())
            return self.interaction_id or ""
        except (httpx.RequestError, OSError):
            self.interaction_id = str(uuid.uuid4())
            self._local_fallback = True
            return self.interaction_id

    async def get_payload_host(self) -> str:
        """
        Get the payload host URL to use for OOB callbacks.
        Format: {interaction_id}.{server}
        """
        if not self.interaction_id:
            await self.get_interaction_id()

        if self._local_fallback:
            # Local fallback — use a placeholder that will be handled by local mock
            return f"local.{self.interaction_id[:8]}"

        server_host = self.server_url.replace("https://", "").replace("http://", "")
        self.payload_host = f"{self.interaction_id[:8]}.{server_host}"
        return self.payload_host

    async def poll_interactions(
        self,
        interaction_id: str,
        timeout: int = 30,
    ) -> AsyncIterator[dict]:
        """
        Poll for OOB interactions until timeout.
        Yields each interaction as a dict.
        """
        if self._local_fallback:
            # Local fallback: poll the local mock oob_handler
            async for interaction in self._poll_local(interaction_id, timeout):
                yield interaction
            return

        client = await self._get_client()
        deadline = asyncio.get_event_loop().time() + timeout

        while asyncio.get_event_loop().time() < deadline:
            try:
                resp = await client.get(f"/poll/{interaction_id}")
                if resp.status_code == 200:
                    data = resp.json()
                    interactions = data.get("interactions", [])
                    for interaction in interactions:
                        yield {
                            "source": interaction.get("source", "unknown"),
                            "timestamp": interaction.get("timestamp", ""),
                            "type": interaction.get("type", "dns"),
                            "host": interaction.get("host", ""),
                        }
                    if interactions:
                        return
                await asyncio.sleep(2)
            except (httpx.RequestError, OSError):
                await asyncio.sleep(2)

    async def _poll_local(
        self,
        interaction_id: str,
        timeout: int,
    ) -> AsyncIterator[dict]:
        """Poll local OOB mock for interactions."""
        from pphunter.oob_handler import OOBHandler
        local_oob = OOBHandler()
        await local_oob.start()
        try:
            async for interaction in local_oob.poll_interactions(interaction_id, timeout):
                yield interaction
        finally:
            await local_oob.stop()

    async def close(self) -> None:
        """Clean up the HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None
