"""Integration tests for GraphQL schema reconstruction on the Lab target."""

import sys
import os

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from pphunter.graphql_recon import reconstruct_schema, _extract_from_bundle
from pphunter.crawler import Session


def test_extract_from_bundle():
    """Test that GraphQL operations are extracted from bundle.js."""
    js_contents = {
        "https://example.com/static/bundle.js": """
            var GET_USER_QUERY = "query GetUser($id: ID!) { user(id: $id) { id email role } }";
            var GET_USERS_QUERY = "query GetUsers { users { id name } }";
            var UPDATE_USER_MUTATION = "mutation UpdateUser($id: ID!, $role: String!) { updateUser(id: $id, role: $role) { id role } }";
        """,
    }

    operations = _extract_from_bundle(js_contents)

    # Should find 3 operations
    assert len(operations) == 3

    # Find GetUser query
    get_user = next((op for op in operations if op.name == "GetUser"), None)
    assert get_user is not None
    assert get_user.type == "query"
    assert "user" in get_user.fields
    assert "id" in get_user.arguments

    # Find UpdateUser mutation
    update_user = next((op for op in operations if op.name == "UpdateUser"), None)
    assert update_user is not None
    assert update_user.type == "mutation"
    assert "id" in update_user.arguments
    assert "role" in update_user.arguments


@pytest.mark.asyncio
async def test_reconstruct_schema_on_lab(lab_server):
    """Test GraphQL schema reconstruction against the Lab."""
    # Load bundle.js content from the Lab
    bundle_url = f"{lab_server}/static/bundle.js"
    import httpx
    async with httpx.AsyncClient() as client:
        resp = await client.get(bundle_url)
        bundle_content = resp.text

    js_contents = {bundle_url: bundle_content}

    # Create a minimal session
    session = Session(
        target=lab_server,
        scope=["127.0.0.1"],
        scripts=[bundle_url],
        requests=[],
        proto_baseline={},
        url_params=[],
        json_endpoints=[f"{lab_server}/api/users"],
    )

    result = await reconstruct_schema(session, js_contents)

    # Assert operations were found (Level 1 bundle extraction works without traffic)
    assert len(result.operations) >= 3

    # Find GetUser query
    get_user = next((op for op in result.operations if op.name == "GetUser"), None)
    assert get_user is not None
    assert get_user.type == "query"

    # Find UpdateUser mutation in high_value_operations
    assert "UpdateUser" in result.high_value_operations

    # Introspection should be disabled on the Lab
    assert result.introspection_enabled is False
