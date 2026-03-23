"""PPHunter — GraphQL schema reconstruction from JS bundles and traffic."""

from __future__ import annotations

import re
from dataclasses import dataclass

from pphunter.crawler import Session


OPERATION_PATTERN = re.compile(
    r'(query|mutation|subscription)\s+(\w+).*?\{(.*?)\}',
    re.DOTALL,
)

GRAPHQL_KEYWORDS = {
    "query", "mutation", "subscription", "fragment", "extends",
    "implements", "schema", "type", "interface", "enum", "union",
    "input", "scalar", "directive", "true", "false", "null",
}


@dataclass
class GraphQLOperation:
    """A single GraphQL operation extracted from bundle or traffic."""
    type: str       # "query" | "mutation" | "subscription"
    name: str
    fields: list[str]
    arguments: list[str]
    source: str     # "bundle" | "traffic" | "both"


@dataclass
class GraphQLReconResult:
    """Result of GraphQL schema reconstruction."""
    endpoint: str | None
    operations: list[GraphQLOperation]
    inferred_types: list[str]
    introspection_enabled: bool
    high_value_operations: list[str]  # mutations with ID args


def _extract_operation_args(operation_body: str) -> list[str]:
    """Extract argument names from an operation body."""
    args: list[str] = []
    # Match field(args) patterns — name: value
    arg_pattern = re.compile(r'(\w+)\s*:')
    for match in arg_pattern.finditer(operation_body):
        args.append(match.group(1))
    return args


def _is_high_value_mutation(operation: GraphQLOperation) -> bool:
    """Check if a mutation operates on high-value entities (has id/userId args)."""
    if operation.type.lower() != "mutation":
        return False
    id_args = {"id", "userid", "user_id", "uid"}
    return any(arg.lower() in id_args for arg in operation.arguments)


def _extract_fields_from_body(body: str) -> list[str]:
    """Extract GraphQL field names from an operation body.

    Handles two cases:
    1. Simple: field names are at depth=1 (e.g. `{ id email role }`)
    2. With arguments: a field at depth=1 has arguments before its nested set
       (e.g. ` user(id: $id) { id email role } ` — 'user' is at depth=1)

    The OPERATION_PATTERN regex captures from the first '{' onward, so we
    look BEFORE the captured start to find the parent field name.
    """
    fields: list[str] = []

    first_brace = body.find('{')
    if first_brace == -1:
        return fields

    # Check if there's a field name right before the first '{'
    # (this happens when the parent field has a nested selection set)
    # e.g. "\n    user(id: $id) { ... } " — 'user' precedes the '{'
    # Strategy: find the first word (handling \n escapes) which is the parent field
    if first_brace > 0:
        start = 0
        # Skip whitespace and \n escape sequences
        while start < len(body):
            if body[start] == '\\' and start + 1 < len(body) and body[start + 1] == 'n':
                start += 2
            elif body[start] in ' \t':
                start += 1
            else:
                break
        # Extract first word
        j = start
        while j < len(body) and (body[j].isalnum() or body[j] == '_'):
            j += 1
        if j > start:
            field_name = body[start:j]
            if field_name.lower() not in GRAPHQL_KEYWORDS and field_name not in fields:
                fields.append(field_name)
        # Skip any trailing whitespace before arguments
        while j < len(body) and body[j] in ' \t':
            j += 1
        # Skip arguments (content inside parens)
        if j < len(body) and body[j] == '(':
            paren_depth = 1
            j += 1
            while j < len(body) and paren_depth > 0:
                if body[j] == '(':
                    paren_depth += 1
                elif body[j] == ')':
                    paren_depth -= 1
                j += 1

    i = first_brace + 1
    n = len(body)
    depth = 1

    def _is_word_char(c: str) -> bool:
        """Check if character starts a GraphQL name token (alpha or backslash-escaped)."""
        return c.isalpha() or c == '\\'

    def _is_name_char(c: str) -> bool:
        """Check if character is part of a GraphQL name (alnum or underscore)."""
        return c.isalnum() or c == '_'

    while i < n and depth > 0:
        ch = body[i]

        if ch == '{':
            depth += 1
            i += 1
            continue
        elif ch == '}':
            depth -= 1
            i += 1
            continue

        if depth == 1 and _is_word_char(ch):
            # Handle backslash-escaped newlines — these are formatting in the
            # string literal, not actual GraphQL content. Skip them.
            if ch == '\\' and i + 1 < n and body[i + 1] == 'n':
                i += 2
                while i + 1 < n and body[i] == '\\' and body[i + 1] == 'n':
                    i += 2
                while i < n and body[i] in ' \t':
                    i += 1
                continue

            j = i
            while j < n and _is_name_char(body[j]):
                j += 1
            field_name = body[i:j]

            if (field_name.lower() not in GRAPHQL_KEYWORDS and
                    field_name not in fields):
                fields.append(field_name)

            # After extracting a field, skip to the next field name (alpha start)
            # or opening brace (nested set) or closing brace (end of this set)
            k = j
            while k < n:
                chk = body[k]
                if _is_word_char(chk) or chk == '{' or chk == '}':
                    break
                k += 1
            if k >= n:
                break
            if body[k] == '}':
                depth -= 1
                i = k + 1
                continue
            # body[k] is '{' or start of next field — let normal loop handle it
            # But first, skip any \n escape sequences that come next
            i = k
            # Skip \n sequences at depth 1
            while i + 1 < n and body[i] == '\\' and body[i + 1] == 'n':
                i += 2
            while i < n and body[i] in ' \t':
                i += 1
            continue

        i += 1

    return fields


def _extract_from_bundle(js_contents: dict[str, str]) -> list[GraphQLOperation]:
    """Extract GraphQL operations from JS bundle content."""
    operations: list[GraphQLOperation] = []

    for url, content in js_contents.items():
        for match in OPERATION_PATTERN.finditer(content):
            op_type = match.group(1).lower()
            op_name = match.group(2)
            op_body = match.group(3)

            fields = _extract_fields_from_body(op_body)
            args = _extract_operation_args(op_body)

            operations.append(GraphQLOperation(
                type=op_type,
                name=op_name,
                fields=fields,
                arguments=args,
                source="bundle",
            ))

    return operations


def _extract_from_traffic(session: Session) -> tuple[str | None, list[GraphQLOperation]]:
    """Extract GraphQL operations from observed traffic."""
    operations: list[GraphQLOperation] = []
    endpoint: str | None = None

    graphql_patterns = [r'/graphql', r'/api/graphql', r'/query', r'/gql']

    for req in session.requests:
        req_url = req.get("url", "")
        req_body = req.get("body")
        if any(re.search(p, req_url) for p in graphql_patterns):
            endpoint = req_url

            if req_body:
                try:
                    import json
                    body = json.loads(req_body)
                    if isinstance(body, dict) and "query" in body:
                        query_str = body["query"]
                        op_match = re.search(
                            r'(query|mutation|subscription)\s+(\w+)', query_str
                        )
                        if op_match:
                            op_type = op_match.group(1).lower()
                            op_name = op_match.group(2)
                            op_body_match = re.search(
                                r'\{(.*)\}', query_str, re.DOTALL
                            )
                            op_body = op_body_match.group(1) if op_body_match else ""
                            fields = _extract_fields_from_body(op_body)
                            args = _extract_operation_args(op_body)
                            variables = body.get("variables", {})

                            operations.append(GraphQLOperation(
                                type=op_type,
                                name=op_name,
                                fields=fields,
                                arguments=args + list(variables.keys()),
                                source="traffic",
                            ))
                except (json.JSONDecodeError, KeyError, AttributeError):
                    pass

    return endpoint, operations


async def reconstruct_schema(
    session: Session,
    js_contents: dict[str, str],
) -> GraphQLReconResult:
    """
    Reconstruct GraphQL schema from JS bundles and observed traffic.

    Level 1 (bundle): Extract operations from embedded GraphQL strings.
    Level 2 (traffic): Parse observed GraphQL requests.

    Args:
        session: The session object with observed requests
        js_contents: dict of {script_url: script_source_text}

    Returns:
        GraphQLReconResult with operations, inferred types, and metadata
    """
    bundle_ops = _extract_from_bundle(js_contents)
    endpoint, traffic_ops = _extract_from_traffic(session)

    # Merge operations (bundle + traffic), deduplicate by (type, name)
    all_ops: list[GraphQLOperation] = []
    seen: set[tuple[str, str]] = set()

    for op in bundle_ops + traffic_ops:
        key = (op.type, op.name)
        if key not in seen:
            all_ops.append(op)
            seen.add(key)

    # Infer type names from operation fields (capitalize field names as type hints)
    inferred_types = list({
        field.title() for op in all_ops
        for field in op.fields
        if field and field[0].islower()
    })

    # High-value operations are mutations with ID arguments
    high_value = [op.name for op in all_ops if _is_high_value_mutation(op)]

    # Introspection is not probed in this passive reconstruction pass
    introspection_enabled = False

    return GraphQLReconResult(
        endpoint=endpoint,
        operations=all_ops,
        inferred_types=inferred_types,
        introspection_enabled=introspection_enabled,
        high_value_operations=high_value,
    )
