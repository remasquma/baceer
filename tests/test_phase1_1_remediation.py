"""
BaseeraSec Phase 1.1 Corrective Remediation Regression Test Suite
Tests all 7 audit findings with rigorous positive and negative controls:
1. CMDI-01: Reflection-based rejection vs true causal output verification
2. SQLI-01: Separation of error disclosure (CWE-209) from verified SQLi (CWE-89)
3. CMDI-02: Dynamic unpredictable arithmetic operands (removal of hardcoded 67385)
4. XSS-02: Double-quoted attribute context breakout ("><tag>)
5. XSS-01: Evidence classification (HTML_INJECTION / POTENTIAL_XSS vs live JS)
6. PARAM-01: Preservation of explicitly empty parameters (?param=)
7. PARAM-02: POST parameter preservation (JSON and urlencoded form bodies)
"""

import unittest
import asyncio
import re
import json
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit, unquote_plus
import httpx

from core.verifier.engine.fp_guard import ZeroFPGuard
from core.verifier.engine.cmdi_detector import CMDiDetector
from core.verifier.engine.sql_detector import SQLDetector
from core.verifier.engine.xss_detector import XSSDetector
from core.verifier.engine.attack_executor import AttackExecutor
from core.ai.attack_agent import TargetedAttackAction


class TestPhase1_1Remediation(unittest.IsolatedAsyncioTestCase):

    # =========================================================================
    # FIX 1 & 3: CMDI-01 (Reflection Rejection) & CMDI-02 (Dynamic Arithmetic)
    # =========================================================================

    async def test_cmdi_01_reflected_probe_is_rejected(self):
        """
        CMDI-01 Negative Test:
        When an application simply echoes the user payload (e.g. '; id'),
        verify_cmdi_dynamic MUST reject it and return False, even if 'id' is in probe.
        """
        probe = "; id"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text=f"Echo service received: {probe} with uid=0(root)")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            res = await ZeroFPGuard.verify_cmdi_dynamic(
                endpoint="http://testbed.local/vuln?cmd=test",
                param_name="cmd",
                method="GET",
                client=client,
                matched_pattern="uid=",
                probe_payload=probe,
            )
            self.assertFalse(res, "Verbatim reflection of probe must be rejected by reflection guard.")

    async def test_cmdi_01_true_causal_output_is_verified(self):
        """
        CMDI-01 Positive Test:
        When probe is NOT reflected verbatim, but actual command execution output is produced,
        verify_cmdi_dynamic confirms the execution.
        """
        probe = "; id"

        def handler(request: httpx.Request) -> httpx.Response:
            url_str = str(request.url)
            if "cmd=%3B+id" in url_str or "cmd=; id" in url_str:
                return httpx.Response(200, text="uid=1000(appuser) gid=1000(appuser) groups=1000(appuser)")
            return httpx.Response(200, text="Normal page content")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            res = await ZeroFPGuard.verify_cmdi_dynamic(
                endpoint="http://testbed.local/vuln?cmd=test",
                param_name="cmd",
                method="GET",
                client=client,
                matched_pattern=r"uid=\d+\([a-zA-Z0-9_\-]+\)",
                probe_payload=probe,
            )
            self.assertTrue(res, "Authentic shell output without verbatim reflection must be confirmed.")

    async def test_cmdi_02_dynamic_arithmetic_operands_verified(self):
        """
        CMDI-02 Positive Test:
        CMDiDetector dynamically calculates random operands (n1 + n2).
        When the server executes expr n1 + n2 and returns the exact sum, detector confirms CMDi.
        """
        def handler(request: httpx.Request) -> httpx.Response:
            decoded_url = unquote_plus(str(request.url))
            m = re.search(r"expr\s+(\d+)\s*\+\s*(\d+)", decoded_url)
            if m:
                val1, val2 = int(m.group(1)), int(m.group(2))
                return httpx.Response(200, text=f"Result:\n{val1 + val2}\nDone")
            return httpx.Response(200, text="Standard search page")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await CMDiDetector.audit_parameter(
                target_url="http://testbed.local/lookup?query=test",
                param_name="query",
                current_val="test",
                method="GET",
                client=client,
            )
            self.assertIsNotNone(result)
            self.assertTrue(result["is_vulnerable"])
            self.assertIn("Dynamic arithmetic sum", result["evidence"])

    async def test_cmdi_02_unrelated_numeric_output_rejected(self):
        """
        CMDI-02 Negative Test:
        Static page containing old hardcoded constant '67385' or random numbers
        must NOT trigger CMDi when dynamic operands sum to a different number.
        """
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="Page view count: 67385, User ID: 12345")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await CMDiDetector.audit_parameter(
                target_url="http://testbed.local/lookup?query=test",
                param_name="query",
                current_val="test",
                method="GET",
                client=client,
            )
            self.assertTrue(result is None or not result.get("is_vulnerable"), "Static unrelated numeric output must NOT verify CMDi.")

    # =========================================================================
    # FIX 2: SQLI-01 (Error Disclosure CWE-209 vs Confirmed SQLi CWE-89)
    # =========================================================================

    async def test_sqli_01_dynamic_dbms_error_without_repair_is_error_disclosure(self):
        """
        SQLI-01 Classification Test:
        When an unescaped single quote produces a DBMS error, but syntax repair
        does NOT repair the page, evidence is classified as DATABASE_ERROR_DISCLOSURE (CWE-209).
        """
        def handler(request: httpx.Request) -> httpx.Response:
            decoded_url = unquote_plus(str(request.url))
            if "id=1" in decoded_url and ("'" in decoded_url or "%27" in str(request.url) or "--" in decoded_url or "#" in decoded_url or "/*" in decoded_url):
                # Always returns DBMS error for all syntax attempts (repair failed)
                return httpx.Response(500, text="Fatal error: You have an error in your SQL syntax near ''' at line 1")
            return httpx.Response(200, text="Clean user profile: Alice")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await SQLDetector.audit_parameter(
                target_url="http://testbed.local/user?id=1",
                param_name="id",
                current_val="1",
                method="GET",
                client=client,
            )
            self.assertIsNotNone(result)
            self.assertTrue(result["is_vulnerable"])
            self.assertEqual(result.get("cwe_id"), "CWE-209")
            self.assertEqual(result.get("severity"), "MEDIUM")
            self.assertEqual(result.get("classification"), "DATABASE_ERROR_DISCLOSURE")
            self.assertIn("Database Error", result["type"])

    async def test_sqli_01_syntax_repair_confirms_verified_sqli(self):
        """
        SQLI-01 Verified Test:
        When quote breaks query and comment repair (-- or /*) restores normal syntax,
        evidence is classified as VERIFIED_SQL_INJECTION (CWE-89, Critical).
        """
        def handler(request: httpx.Request) -> httpx.Response:
            decoded_url = unquote_plus(str(request.url))
            if ("id=1'" in decoded_url or "id=1%27" in str(request.url)) and not any(repair in decoded_url for repair in ["--", "/*", "#", "''"]):
                return httpx.Response(500, text="Fatal error: You have an error in your SQL syntax near ''' at line 1")
            elif any(repair in decoded_url for repair in ["--", "/*", "#", "''"]):
                return httpx.Response(200, text="Clean user profile: Alice (restored)")
            return httpx.Response(200, text="Clean user profile: Alice")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await SQLDetector.audit_parameter(
                target_url="http://testbed.local/user?id=1",
                param_name="id",
                current_val="1",
                method="GET",
                client=client,
            )
            self.assertIsNotNone(result)
            self.assertTrue(result["is_vulnerable"])
            self.assertEqual(result.get("cwe_id"), "CWE-89")
            self.assertEqual(result.get("severity"), "CRITICAL")
            self.assertEqual(result.get("classification"), "VERIFIED_SQL_INJECTION")
            self.assertIn("Confirmed Error-Based SQL Injection", result["type"])

    async def test_sqli_01_static_baseline_dbms_error_rejected(self):
        """
        SQLI-01 Negative Test:
        If the target endpoint already exhibits a DBMS error on clean baseline requests,
        it must NOT be flagged as dynamic SQL injection.
        """
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(500, text="Database offline: pg_query(): Query failed: relation does not exist")

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await SQLDetector.audit_parameter(
                target_url="http://testbed.local/broken?id=1",
                param_name="id",
                current_val="1",
                method="GET",
                client=client,
            )
            self.assertIsNone(result, "Static DBMS error present on baseline must be rejected.")

    # =========================================================================
    # FIX 4 & 5: XSS-02 (Double-Quoted Breakout) & XSS-01 (Evidence Classification)
    # =========================================================================

    async def test_xss_02_double_quoted_attribute_breakout_verified(self):
        """
        XSS-02 Context Test:
        When input is reflected inside <input value="...">, the double-quoted breakout
        payload \"><baseeraxss... successfully escapes the attribute and creates a new DOM tag.
        """
        def handler(request: httpx.Request) -> httpx.Response:
            decoded_url = unquote_plus(str(request.url))
            m = re.search(r"name=([^&]+)", decoded_url)
            val = m.group(1) if m else ""
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=f'<html><body><input type="text" name="user" value="{val}"></body></html>'
            )

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await XSSDetector.audit_parameter(
                target_url="http://testbed.local/search?name=test",
                param_name="name",
                method="GET",
                client=client,
            )
            self.assertIsNotNone(result)
            self.assertTrue(result["is_vulnerable"])
            self.assertEqual(result.get("classification"), "HTML_INJECTION")
            self.assertEqual(result.get("evidence_classification"), "POTENTIAL_XSS")
            self.assertIn("Double-Quoted Attribute Context", result["evidence"])

    async def test_xss_01_classification_proves_html_injection_not_js(self):
        """
        XSS-01 Classification Test:
        XSSDetector must accurately state that HTML Injection / DOM breakout is proven,
        explicitly documenting that live JS execution requires browser runtime.
        """
        def handler(request: httpx.Request) -> httpx.Response:
            decoded_url = unquote_plus(str(request.url))
            m = re.search(r"msg=([^&]+)", decoded_url)
            val = m.group(1) if m else ""
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=f"<html><body><div>{val}</div></body></html>"
            )

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await XSSDetector.audit_parameter(
                target_url="http://testbed.local/greet?msg=hello",
                param_name="msg",
                method="GET",
                client=client,
            )
            self.assertIsNotNone(result)
            self.assertEqual(result.get("classification"), "HTML_INJECTION")
            self.assertEqual(result.get("evidence_classification"), "POTENTIAL_XSS")
            self.assertIn("HTML Injection Verified; Live JavaScript Execution Requires Browser Runtime", result["evidence"])

    async def test_xss_01_html_entity_encoded_reflection_rejected(self):
        """
        XSS-01 Negative Control:
        Properly HTML-entity-encoded reflections (&lt;tag&gt;) must be classified
        as DEFENDED_INPUT and rejected as vulnerabilities.
        """
        def handler(request: httpx.Request) -> httpx.Response:
            decoded_url = unquote_plus(str(request.url))
            m = re.search(r"q=([^&]+)", decoded_url)
            val = m.group(1) if m else ""
            safe_val = val.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;")
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html"},
                text=f"<html><body><p>Results for: {safe_val}</p></body></html>"
            )

        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            result = await XSSDetector.audit_parameter(
                target_url="http://testbed.local/search?q=test",
                param_name="q",
                method="GET",
                client=client,
            )
            self.assertTrue(result is None or not result.get("is_vulnerable"), "Entity-encoded reflections must NOT be flagged as XSS.")

    # =========================================================================
    # FIX 6 & 7: PARAM-01 (Empty Parameter) & PARAM-02 (POST Body Preservation)
    # =========================================================================

    async def test_param_01_explicitly_empty_query_parameter_preserved(self):
        """
        PARAM-01 Preservation Test:
        When target URL has ?filter= (explicitly empty string), AttackExecutor
        MUST NOT replace it with fallback '1', but preserve '' for non-targeted parameters.
        """
        captured_val = None

        async def fake_audit(target_url, param_name, current_val, method, client):
            nonlocal captured_val
            captured_val = current_val
            return {"is_vulnerable": False}

        with patch("core.verifier.engine.attack_executor.SQLDetector.audit_parameter", side_effect=fake_audit):
            async with httpx.AsyncClient() as client:
                action = TargetedAttackAction(
                    attack_name="SQL Injection on Parameter: filter",
                    target_endpoint="http://testbed.local/items?filter=",
                    attack_vector="query_param",
                    attack_category="Adversarial",
                    predicted_probability=0.9,
                    test_payload="' OR '1'='1",
                    success_criteria="sql syntax",
                    description="Test",
                    param_name="filter",
                    original_value="",
                    http_method="GET"
                )
                await AttackExecutor.execute_attacks([action], client=client)

        self.assertEqual(captured_val, "", "Explicitly empty parameter must be preserved as '', not replaced with fallback '1'.")

    async def test_param_02_post_form_urlencoded_parameter_preservation(self):
        """
        PARAM-02 Form Body Test:
        When executing attack against POST endpoint with form urlencoded parameter,
        AttackExecutor correctly extracts original value from post_body string.
        """
        captured_val = None

        async def fake_cmdi_audit(target_url, param_name, current_val, method, client):
            nonlocal captured_val
            captured_val = current_val
            return {"is_vulnerable": False}

        with patch("core.verifier.engine.attack_executor.CMDiDetector.audit_parameter", side_effect=fake_cmdi_audit):
            async with httpx.AsyncClient() as client:
                action = TargetedAttackAction(
                    attack_name="Command Injection on Parameter: role",
                    target_endpoint="http://testbed.local/api/update",
                    attack_vector="body_param",
                    attack_category="Adversarial",
                    predicted_probability=0.9,
                    test_payload="guest; id",
                    success_criteria="uid=",
                    description="Test",
                    param_name="role",
                    original_value=None,  # Not directly on action, must be extracted from post_body
                    http_method="POST",
                )
                action.post_body = "role=editor&status=active&notes="
                action.content_type = "application/x-www-form-urlencoded"
                await AttackExecutor.execute_attacks([action], client=client)

        self.assertEqual(captured_val, "editor", "Original value must be extracted from form post_body.")

    async def test_param_02_post_json_parameter_preservation(self):
        """
        PARAM-02 JSON Body Test:
        When executing attack against POST endpoint with JSON body,
        AttackExecutor correctly extracts original value from JSON structure.
        """
        captured_val = None

        async def fake_sql_audit(target_url, param_name, current_val, method, client):
            nonlocal captured_val
            captured_val = current_val
            return {"is_vulnerable": False}

        with patch("core.verifier.engine.attack_executor.SQLDetector.audit_parameter", side_effect=fake_sql_audit):
            async with httpx.AsyncClient() as client:
                action = TargetedAttackAction(
                    attack_name="SQL Injection on Parameter: user_role",
                    target_endpoint="http://testbed.local/api/profile",
                    attack_vector="json_param",
                    attack_category="Adversarial",
                    predicted_probability=0.9,
                    test_payload="admin'--",
                    success_criteria="syntax error",
                    description="Test",
                    param_name="user_role",
                    original_value=None,  # Must be extracted from json_data
                    http_method="POST",
                )
                action.post_body = '{"user_role": "billing_admin", "org_id": 99}'
                action.content_type = "application/json"
                await AttackExecutor.execute_attacks([action], client=client)

        self.assertEqual(captured_val, "billing_admin", "Original value must be extracted from JSON body.")


if __name__ == "__main__":
    unittest.main()
