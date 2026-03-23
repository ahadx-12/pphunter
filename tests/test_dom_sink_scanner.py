"""Tests for dom_sink_scanner.py — dangerous DOM sink pattern detection."""

import pytest

from pphunter.dom_sink_scanner import (
    scan_js_for_sinks,
    SinkOccurrence,
    SINK_PATTERNS,
)


class TestScanJSForSinks:
    """Sink detection from bundle content."""

    def test_detects_innerHTML_assignment(self):
        content = 'element.innerHTML = config.html;'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "innerHTML" for s in sinks)

    def test_detects_innerHTML_compound_assignment(self):
        content = 'div.innerHTML += "<b>bold</b>";'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "innerHTML" for s in sinks)

    def test_detects_script_src(self):
        content = 'script.src = config.transport_url;'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "script_src" for s in sinks)
        # Verify gadget_keys includes transport_url
        transport_sinks = [s for s in sinks if s.sink_type == "script_src"]
        assert any("transport_url" in s.gadget_keys for s in transport_sinks)

    def test_detects_eval(self):
        content = 'eval(userInput);'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "eval" for s in sinks)

    def test_detects_onerror(self):
        content = 'img.onerror = function() {};'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "onerror" for s in sinks)

    def test_detects_document_write(self):
        content = 'document.write("<script>alert(1)</script>");'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "document_write" for s in sinks)

    def test_detects_fetch_creds(self):
        content = 'fetch(url, {credentials: "include"})'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "fetch_creds" for s in sinks)

    def test_detects_node_options(self):
        content = 'child_process.execSync("ls")'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "node_options" for s in sinks)

    def test_high_confidence_for_assignment_context(self):
        """= after pattern should give high confidence."""
        content = 'div.innerHTML = config.html;'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        inner_sinks = [s for s in sinks if s.sink_type == "innerHTML"]
        assert any(s.confidence == "high" for s in inner_sinks)

    def test_context_snippet_includes_match(self):
        content = 'x = 1; element.innerHTML = config.html; y = 2;'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        inner_sinks = [s for s in sinks if s.sink_type == "innerHTML"]
        assert inner_sinks
        assert "innerHTML" in inner_sinks[0].context

    def test_source_url_recorded(self):
        content = 'div.innerHTML = "test"'
        sinks = scan_js_for_sinks({"http://example.com/static/bundle.js": content})
        assert sinks[0].source_url == "http://example.com/static/bundle.js"

    def test_handles_minified_no_spaces(self):
        """Minified JS has no spaces around ="""
        content = 'div.innerHTML=config.html;'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert any(s.sink_type == "innerHTML" for s in sinks)

    def test_empty_content_returns_empty(self):
        sinks = scan_js_for_sinks({})
        assert sinks == []

    def test_no_sinks_returns_empty(self):
        content = 'var x = 1; console.log("hello");'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        assert sinks == []

    def test_multiple_sinks_same_type(self):
        content = 'a.innerHTML=x; b.innerHTML=y;'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        inner_sinks = [s for s in sinks if s.sink_type == "innerHTML"]
        assert len(inner_sinks) == 2

    def test_transport_url_gadget_keys(self):
        """transport_url sink maps to correct gadget keys."""
        content = 'script.src = config.transport_url;'
        sinks = scan_js_for_sinks({"http://x/b.js": content})
        transport_sinks = [s for s in sinks if s.sink_type == "script_src"]
        assert transport_sinks
        assert "transport_url" in transport_sinks[0].gadget_keys
