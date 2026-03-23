"""PPHunter — Session save/resume and checkpointing."""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class SessionStore:
    """
    Save and resume scan sessions.

    Auth credentials are NEVER written to disk. Raw HTTP response bodies
    are excluded from saved session data.
    """

    store_dir: str = "~/.pphunter/sessions"

    def __post_init__(self) -> None:
        self._store_path = Path(os.path.expanduser(self.store_dir))
        self._store_path.mkdir(parents=True, exist_ok=True)

    def _session_file(self, session_id: str) -> Path:
        return self._store_path / f"{session_id}.json"

    def save(self, session_id: str, data: dict) -> str:
        """
        Save session data to disk. Returns the session_id used.

        Auth credentials are stripped before saving.
        """
        # Strip auth credentials
        clean_data = self._strip_auth(data)

        file_path = self._session_file(session_id)
        file_path.write_text(json.dumps(clean_data, indent=2, default=str))
        return session_id

    def _strip_auth(self, data: dict) -> dict:
        """Remove auth credentials from session data before saving."""
        import copy
        cleaned = copy.deepcopy(data)

        # Remove auth-related top-level keys
        auth_keys = {"auth", "credentials", "auth_config", "cookie_jar", "bearer_token"}
        for key in auth_keys:
            cleaned.pop(key, None)

        # Strip from requests
        if "requests" in cleaned and isinstance(cleaned["requests"], list):
            for req in cleaned["requests"]:
                if "headers" in req and isinstance(req["headers"], dict):
                    # Case-insensitive header stripping
                    keys_to_remove = [
                        k for k in req["headers"]
                        if k.lower() in ("authorization", "cookie", "set-cookie")
                    ]
                    for k in keys_to_remove:
                        del req["headers"][k]
                req.pop("response_body", None)  # Never save raw response bodies

        return cleaned

    def load(self, session_id: str) -> dict | None:
        """Load session data from disk. Returns None if not found."""
        file_path = self._session_file(session_id)
        if not file_path.exists():
            return None
        try:
            return json.loads(file_path.read_text())
        except (json.JSONDecodeError, OSError):
            return None

    def list_sessions(self) -> list[dict]:
        """List all saved sessions with their metadata."""
        sessions = []
        for file_path in self._store_path.glob("*.json"):
            try:
                data = json.loads(file_path.read_text())
                sessions.append({
                    "session_id": file_path.stem,
                    "saved_at": data.get("_saved_at", "unknown"),
                    "target": data.get("target", "unknown"),
                    "scope": data.get("scope", []),
                })
            except (json.JSONDecodeError, OSError):
                continue
        return sessions

    def delete(self, session_id: str) -> bool:
        """Delete a saved session. Returns True if deleted, False if not found."""
        file_path = self._session_file(session_id)
        if file_path.exists():
            file_path.unlink()
            return True
        return False

    def checkpoint(self, session_id: str, module: str, data: dict) -> None:
        """
        Save a checkpoint for a specific module within a session.
        Checkpoints are stored as a dict of module_name -> checkpoint_data
        within the session file, under a "_checkpoints" key.
        """
        session_data = self.load(session_id)
        if session_data is None:
            session_data = {
                "_checkpoints": {},
                "target": data.get("target", ""),
                "scope": data.get("scope", []),
            }
        else:
            # Ensure _checkpoints exists even if loaded from a save without it
            session_data.setdefault("_checkpoints", {})

        session_data["_checkpoints"][module] = data
        session_data["_saved_at"] = datetime.now(timezone.utc).isoformat()

        # Re-strip auth when saving checkpoint
        clean_data = self._strip_auth(session_data)
        file_path = self._session_file(session_id)
        file_path.write_text(json.dumps(clean_data, indent=2, default=str))

    def get_last_checkpoint(self, session_id: str) -> dict | None:
        """Get the most recent checkpoint data for a session."""
        data = self.load(session_id)
        if not data:
            return None
        checkpoints = data.get("_checkpoints", {})
        if not checkpoints:
            return None
        # Return the last checkpoint (most recent by key insertion order)
        return checkpoints[list(checkpoints.keys())[-1]] if checkpoints else None
