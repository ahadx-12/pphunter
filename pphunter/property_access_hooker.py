"""PPHunter — Inject prototype chain access logging into Playwright browser."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


DANGEROUS_KEYS = [
    'innerHTML', 'srcdoc', 'src', 'href', 'onerror', 'onload',
    'transport_url', 'scriptSrc', 'credentials', 'NODE_OPTIONS',
    'shell', 'argv0', 'execArgv', 'outputFunctionName', 'sourceURL',
    'htmlContent',
]

INJECT_SCRIPT = f"""(function() {{
    const DANGEROUS_KEYS = {DANGEROUS_KEYS};
    const accesses = [];

    DANGEROUS_KEYS.forEach(function(key) {{
        const original = Object.getOwnPropertyDescriptor(Object.prototype, key);
        if (original) return; // already defined on prototype — skip

        Object.defineProperty(Object.prototype, key, {{
            get: function() {{
                accesses.push({{
                    key: key,
                    timestamp: Date.now(),
                    stack: (new Error()).stack.split('\\n').slice(1, 4).join(' | ')
                }});
                return undefined;
            }},
            configurable: true,
            enumerable: false
        }});
    }});

    window.__pphunter_accesses = accesses;
}})();
"""

REMOVE_SCRIPT = f"""() => {{
    const keys = {DANGEROUS_KEYS};
    keys.forEach(function(k) {{
        try {{ delete Object.prototype[k]; }} catch(e) {{}}
    }});
}}"""


@dataclass
class PrototypeAccess:
    key: str
    timestamp: int
    call_stack: str
    gadget_viable: bool


def _gadget_viable_key(key: str) -> bool:
    """Check if a key is in the known gadget DB."""
    gadget_keys = {
        "innerHTML", "html", "content", "body",
        "srcdoc",
        "transport_url", "scriptSrc", "src",
        "sourceURL", "outputFunctionName", "ssrCssVars",
        "onerror",
        "credentials",
        "NODE_OPTIONS", "shell", "argv0", "execArgv",
        "htmlContent",
    }
    return key in gadget_keys


async def inject_hooks(page: Any) -> None:
    """
    Inject prototype chain access hooks into the Playwright page.
    Must be called before page navigation via add_init_script.
    """
    await page.context.add_init_script(INJECT_SCRIPT)


async def collect_accesses(page: Any) -> list[PrototypeAccess]:
    """
    Retrieve the log of prototype accesses collected during page execution.
    """
    raw: list[dict] = await page.evaluate("() => window.__pphunter_accesses || []")
    return [
        PrototypeAccess(
            key=a["key"],
            timestamp=a["timestamp"],
            call_stack=a.get("stack", ""),
            gadget_viable=_gadget_viable_key(a["key"]),
        )
        for a in raw
    ]


async def remove_hooks(page: Any) -> None:
    """
    Remove all injected prototype hooks after collection.
    """
    await page.evaluate(REMOVE_SCRIPT)
