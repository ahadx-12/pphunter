"""Tests for session_store.py."""

import os
import tempfile
import pytest
from pphunter.session_store import SessionStore


@pytest.fixture
def store():
    """Temp directory-based store for all tests."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield SessionStore(store_dir=tmpdir)


def test_save_and_load_roundtrip(store):
    """Save/load roundtrip preserves key fields."""
    data = {
        "target": "http://example.com",
        "scope": ["example.com"],
        "scripts": ["https://example.com/app.js"],
        "requests": [],
    }
    store.save("test-001", data)
    loaded = store.load("test-001")
    assert loaded["target"] == "http://example.com"
    assert loaded["scope"] == ["example.com"]
    assert loaded["scripts"] == ["https://example.com/app.js"]


def test_auth_credentials_not_in_saved_file(store):
    """Auth credentials must never appear in saved session file."""
    data = {
        "target": "http://example.com",
        "auth": {"type": "cookie", "cookies": [{"name": "session", "value": "secret123"}]},
        "bearer_token": "Bearer secret-token",
        "requests": [],
    }
    store.save("test-002", data)

    # Read raw file content
    file_path = store._session_file("test-002")
    raw = file_path.read_text()
    assert "secret123" not in raw
    assert "secret-token" not in raw
    assert "Bearer" not in raw


def test_authorization_header_stripped_from_requests(store):
    """Authorization headers are stripped from saved requests."""
    data = {
        "target": "http://example.com",
        "requests": [
            {
                "url": "https://example.com/api",
                "method": "GET",
                "headers": {
                    "Authorization": "Bearer secret123",
                    "Content-Type": "application/json",
                },
                "response_body": "sensitive data",
            }
        ],
    }
    store.save("test-003", data)
    loaded = store.load("test-003")

    req = loaded["requests"][0]
    assert "Authorization" not in req["headers"]
    assert "secret123" not in str(req)
    assert "response_body" not in req


def test_checkpoint_save_and_load(store):
    """Checkpoint saves module-specific data correctly."""
    data = {
        "target": "http://example.com",
        "scope": ["example.com"],
        "cspp_findings": [{"id": "CSPP-001", "confirmed": True}],
    }
    store.checkpoint("test-004", "cspp", data)

    loaded = store.load("test-004")
    assert "cspp" in loaded["_checkpoints"]
    assert loaded["_checkpoints"]["cspp"]["cspp_findings"][0]["id"] == "CSPP-001"


def test_get_last_checkpoint(store):
    """get_last_checkpoint returns most recent checkpoint."""
    store.checkpoint("test-005", "cspp", {"finding": "a"})
    store.checkpoint("test-005", "sspp", {"finding": "b"})
    store.checkpoint("test-005", "gadgets", {"finding": "c"})

    last = store.get_last_checkpoint("test-005")
    assert last["finding"] == "c"


def test_get_last_checkpoint_no_session(store):
    """get_last_checkpoint returns None for non-existent session."""
    assert store.get_last_checkpoint("nonexistent") is None


def test_list_sessions(store):
    """list_sessions returns metadata for all saved sessions."""
    store.save("s1", {"target": "http://a.com", "scope": []})
    store.save("s2", {"target": "http://b.com", "scope": []})
    store.save("s3", {"target": "http://c.com", "scope": []})

    sessions = store.list_sessions()
    ids = {s["session_id"] for s in sessions}
    assert ids == {"s1", "s2", "s3"}


def test_delete_session(store):
    """delete removes session file and returns True."""
    store.save("to-delete", {"target": "http://x.com", "scope": []})
    assert store._session_file("to-delete").exists()
    result = store.delete("to-delete")
    assert result is True
    assert not store._session_file("to-delete").exists()


def test_delete_nonexistent_returns_false(store):
    """delete returns False for non-existent session."""
    result = store.delete("nonexistent-session")
    assert result is False


def test_load_nonexistent_returns_none(store):
    """load returns None for non-existent session."""
    assert store.load("nonexistent") is None
