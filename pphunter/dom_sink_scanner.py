"""PPHunter — Scan JS bundles for dangerous DOM sink patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass


SINK_PATTERNS = {
    "innerHTML": [
        r'\.innerHTML\s*=',
        r'\.innerHTML\s*\+=',
        r'innerHTML\s*:\s*',
    ],
    "srcdoc": [
        r'\.srcdoc\s*=',
        r'srcdoc\s*:\s*',
    ],
    "script_src": [
        r'script\.src\s*=',
        r'\.src\s*=.*transport',
        r'transport_url',
        r'scriptSrc',
    ],
    "eval": [
        r'\beval\s*\(',
        r'new\s+Function\s*\(',
        r'setTimeout\s*\(\s*[^,)]+,',
        r'setInterval\s*\(\s*[^,)]+,',
    ],
    "document_write": [
        r'document\.write\s*\(',
        r'document\.writeln\s*\(',
    ],
    "onerror": [
        r'\.onerror\s*=',
        r'onerror\s*:\s*',
    ],
    "fetch_creds": [
        r'credentials\s*:\s*',
        r'fetch\s*\([^)]+credentials',
    ],
    "node_options": [
        r'NODE_OPTIONS',
        r'child_process',
        r'execSync\s*\(',
        r'exec\s*\(',
        r'fork\s*\(',
        r'spawn\s*\(',
    ],
}

SINK_TO_GADGET_KEYS = {
    "innerHTML": ["innerHTML", "html", "content", "body"],
    "srcdoc": ["srcdoc"],
    "script_src": ["transport_url", "scriptSrc", "src"],
    "eval": ["sourceURL", "outputFunctionName", "ssrCssVars"],
    "onerror": ["onerror"],
    "fetch_creds": ["credentials"],
    "node_options": ["NODE_OPTIONS", "shell", "argv0", "execArgv"],
}


@dataclass
class SinkOccurrence:
    sink_type: str
    pattern_found: str
    source_url: str
    context: str
    gadget_keys: list[str]
    confidence: str


def _context_snippet(content: str, start: int, end: int, width: int = 60) -> str:
    """Extract a snippet around the matched region."""
    ctx_start = max(0, start - width)
    ctx_end = min(len(content), end + width)
    snippet = content[ctx_start:ctx_end]
    # Clean up newlines for display
    snippet = snippet.replace("\n", "\\n").replace("\r", "")
    return snippet


def scan_js_for_sinks(
    js_contents: dict[str, str],
) -> list[SinkOccurrence]:
    """
    Scan all JS bundle contents for dangerous DOM sink patterns.

    Args:
        js_contents: Dict of script_url -> script_content

    Returns:
        List of SinkOccurrence objects for each sink found
    """
    occurrences: list[SinkOccurrence] = []

    for script_url, content in js_contents.items():
        for sink_type, patterns in SINK_PATTERNS.items():
            gadget_keys = SINK_TO_GADGET_KEYS.get(sink_type, [])
            for pattern in patterns:
                for match in re.finditer(pattern, content):
                    start, end = match.start(), match.end()
                    # Determine confidence: if match ends with '=', it's a direct assignment
                    matched_text = match.group()
                    confidence = "high" if matched_text.rstrip().endswith('=') else "medium"

                    occurrences.append(SinkOccurrence(
                        sink_type=sink_type,
                        pattern_found=match.group(),
                        source_url=script_url,
                        context=_context_snippet(content, start, end),
                        gadget_keys=gadget_keys,
                        confidence=confidence,
                    ))

    return occurrences
