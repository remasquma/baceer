"""
BaseeraSec Phase 1 Controlled Remediation - Regression Test Suite
================================================================
Comprehensive verification of Phase 1 targeted fixes:
- Fix A: SQL Injection error suppression and dynamic verification
- Fix B: Command Injection arithmetic evaluation and structured ID verification
- Fix C: XSS context-aware breakout verification (attribute, script, body, encoding)
- Fix D: Original parameter value preservation in AttackExecutor
"""
import unittest
import re
from unittest.mock import AsyncMock, patch
import httpx
from urllib.parse import parse_qs, urlsplit, unquote

from core.ai.attack_agent import TargetedAttackAction
from core.verifier.engine.attack_executor import AttackExecutor
from core.verifier.engine.sql_detector import SQLDetector
from core.verifier.engine.cmdi_detector import CMDiDetector
from core.verifier.engine.xss_detector import XSSDetector
from core.verifier.engine.fp_guard import ZeroFPGuard


class TestPhase1Remediation(unittest.IsolatedAsyncioTestCase):

    # =========================================================================
    # Fix A: SQL Injection Verification Tests
    # =========================================================================

    async def test_sqli_error_detected_dynamic(self):
        """Verify SQLi is detected when DBMS error is dynamically induced by quote."""
        async def handler(request: httpx.Request):
            url_str = unquote(str(request.url))
            if "'" in url_str:
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    content=b"<div>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</div>"
                )
            return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<div>User profile found: admin</div>")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await SQLDetector.audit_parameter("http://test.local/user?name=admin", "name", "admin", "GET", client)
            self.assertIsNotNone(res)
            self.assertTrue(res.get("is_vulnerable"))
            self.assertIn("SQL", res.get("type"))

    async def test_sqli_static_error_rejected(self):
        """Verify static DBMS error on page is rejected as False Positive."""
        async def handler(request: httpx.Request):
            # Page always contains MySQL error regardless of input (e.g. documentation or broken server)
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                content=b"<div>Documentation: You have an error in your SQL syntax near line 1</div>"
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await SQLDetector.audit_parameter("http://test.local/docs?q=syntax", "q", "syntax", "GET", client)
            # Must not be flagged as vulnerable
            self.assertTrue(res is None or not res.get("is_vulnerable"))

    async def test_sqli_quote_suppression(self):
        """Verify SQLi error suppression with double quote/comment suppresses the error."""
        async def handler(request: httpx.Request):
            url_str = unquote(str(request.url))
            if "''" in url_str or "--" in url_str:
                return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<div>User found: admin</div>")
            if "'" in url_str:
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    content=b"<div>PostgreSQL ERROR: syntax error at or near character 45</div>"
                )
            return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<div>User found: admin</div>")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await SQLDetector.audit_parameter("http://test.local/user?id=10", "id", "10", "GET", client)
            self.assertIsNotNone(res)
            self.assertTrue(res.get("is_vulnerable"))

    # =========================================================================
    # Fix B: Command Injection Verification Tests
    # =========================================================================

    async def test_cmdi_arithmetic_evaluation(self):
        """Verify CMDi is detected via dynamic arithmetic evaluation."""
        async def handler(request: httpx.Request):
            from urllib.parse import unquote_plus
            url_str = unquote_plus(str(request.url))
            m = re.search(r"expr\s+(\d+)\s*\+\s*(\d+)", url_str)
            if m:
                s = str(int(m.group(1)) + int(m.group(2)))
                return httpx.Response(200, headers={"Content-Type": "text/plain"}, content=f"PING output:\n{s}\n1 packets transmitted".encode())
            return httpx.Response(200, headers={"Content-Type": "text/plain"}, content=b"PING 127.0.0.1 status: OK")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await CMDiDetector.audit_parameter("http://test.local/ping?ip=127.0.0.1", "ip", "127.0.0.1", "GET", client)
            self.assertIsNotNone(res)
            self.assertTrue(res.get("is_vulnerable"))
            self.assertEqual(res.get("type"), "OS Command Injection (CWE-78)")

    async def test_cmdi_structured_id_output(self):
        """Verify CMDi is detected when target returns structured id command output."""
        async def handler(request: httpx.Request):
            url_str = str(request.url)
            if "id" in url_str:
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/plain"},
                    content=b"Output:\nuid=1000(bench_user) gid=1000(bench_group) groups=1000\nbaseera_cmdi_proven"
                )
            return httpx.Response(200, headers={"Content-Type": "text/plain"}, content=b"Host status: active")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await CMDiDetector.audit_parameter("http://test.local/check?host=127.0.0.1", "host", "127.0.0.1", "GET", client)
            self.assertIsNotNone(res)
            self.assertTrue(res.get("is_vulnerable"))

    async def test_cmdi_verbatim_echo_rejected(self):
        """Verify verbatim echo of command probe is rejected as secure / False Positive."""
        async def handler(request: httpx.Request):
            url_str = str(request.url)
            # Echoes the probe string verbatim as a standard error/input reflection
            return httpx.Response(
                200,
                headers={"Content-Type": "text/plain"},
                content=f"Invalid hostname provided: {url_str}".encode()
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await CMDiDetector.audit_parameter("http://test.local/ping?ip=127.0.0.1", "ip", "127.0.0.1", "GET", client)
            self.assertTrue(res is None or not res.get("is_vulnerable"))

    # =========================================================================
    # Fix C: Cross-Site Scripting (XSS) Verification Tests
    # =========================================================================

    async def test_xss_html_body_reflection(self):
        """Verify XSS reflection in plain HTML body is detected."""
        async def handler(request: httpx.Request):
            q = parse_qs(urlsplit(str(request.url)).query).get("q", [""])[0]
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                content=f"<div>Search result for: {q}</div>".encode()
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await XSSDetector.audit_parameter("http://test.local/search?q=test", "q", "GET", client)
            self.assertIsNotNone(res)
            self.assertTrue(res.get("is_vulnerable"))
            self.assertIn("Cross-Site Scripting", res.get("type"))

    async def test_xss_attribute_breakout(self):
        """Verify XSS reflection inside an HTML input attribute is detected via breakout prefix."""
        async def handler(request: httpx.Request):
            username = parse_qs(urlsplit(str(request.url)).query).get("username", [""])[0]
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                content=f"<form><input name='u' value='{username}'></form>".encode()
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await XSSDetector.audit_parameter("http://test.local/login?username=guest", "username", "GET", client)
            self.assertIsNotNone(res)
            self.assertTrue(res.get("is_vulnerable"))

    async def test_xss_script_context_breakout(self):
        """Verify XSS reflection inside a <script> block is detected via </script> breakout."""
        async def handler(request: httpx.Request):
            msg = parse_qs(urlsplit(str(request.url)).query).get("msg", [""])[0]
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                content=f"<script>let clientMsg = '{msg}';</script>".encode()
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await XSSDetector.audit_parameter("http://test.local/welcome?msg=hello", "msg", "GET", client)
            self.assertIsNotNone(res)
            self.assertTrue(res.get("is_vulnerable"))

    async def test_xss_html_entity_encoded_rejected(self):
        """Verify HTML entity encoded output is recognized as defended (TN)."""
        async def handler(request: httpx.Request):
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                content=b"<div>Safe search: &lt;baseeraxss731 id=&#39;poc&#39;&gt;</div>"
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            res = await XSSDetector.audit_parameter("http://test.local/search?q=test", "q", "GET", client)
            self.assertIsNotNone(res)
            self.assertFalse(res.get("is_vulnerable"))
            self.assertIn("Sanitized", res.get("type"))

    # =========================================================================
    # Fix D: Original Parameter Value Preservation Tests
    # =========================================================================

    async def test_parameter_preservation_in_attack_executor(self):
        """Verify AttackExecutor preserves original crawl parameter values."""
        captured_vals = {}

        async def fake_audit(target_url, param_name, current_val, method, client):
            captured_vals[param_name] = current_val
            return {"is_vulnerable": False}

        with patch("core.verifier.engine.attack_executor.SQLDetector.audit_parameter", side_effect=fake_audit):
            with patch("core.verifier.engine.attack_executor.TraversalDetector.audit_parameter", side_effect=fake_audit):
                action_sqli = TargetedAttackAction(
                    attack_name="SQL Injection on Parameter: username",
                    target_endpoint="http://test.local/profile?username=john_doe_2026",
                    attack_vector="query",
                    attack_category="SQL Injection",
                    test_payload="' OR '1'='1",
                    predicted_probability=0.9,
                    success_criteria="DBMS Error",
                    description="SQLi test",
                    original_value="john_doe_2026",
                    param_name="username"
                )
                action_trav = TargetedAttackAction(
                    attack_name="Path Traversal on Parameter: doc",
                    target_endpoint="http://test.local/view?doc=annual_report.pdf",
                    attack_vector="query",
                    attack_category="Path Traversal",
                    test_payload="../../etc/passwd",
                    predicted_probability=0.9,
                    success_criteria="etc/passwd leak",
                    description="Traversal test",
                    original_value="annual_report.pdf",
                    param_name="doc"
                )

                async with httpx.AsyncClient() as client:
                    await AttackExecutor.execute_attacks([action_sqli, action_trav], client)

        self.assertEqual(captured_vals.get("username"), "john_doe_2026")
        self.assertEqual(captured_vals.get("doc"), "annual_report.pdf")


if __name__ == "__main__":
    unittest.main()
