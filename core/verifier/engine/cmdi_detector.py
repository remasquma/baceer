"""
Baseera Sec - Command Injection (CMDi) Verification Engine
Safely audits parameters for OS Command Injection (CWE-78) by:
1. Evaluating arithmetic command substitutions (expr 48102 + 19283 -> 67385)
2. Validating execution outputs (uid=... gid=...)
3. Distinguishing command output from simple input reflection.
"""
import re
import time
import random
import httpx
from typing import Dict, Any, List, Optional
from urllib.parse import urlencode, parse_qsl, urlsplit, urlunsplit
from core.verifier.engine.fp_guard import ZeroFPGuard


class CMDiDetector:
    PATTERNS = [
        (r"uid=\d+\([a-zA-Z0-9_\-]+\)\s+gid=\d+", "Unix/Linux id command structure"),
        (r"Windows IP Configuration", "Windows ipconfig output")
    ]

    @classmethod
    async def audit_parameter(
        cls,
        target_url: str,
        param_name: str,
        current_val: str,
        method: str,
        client: httpx.AsyncClient
    ) -> Optional[Dict[str, Any]]:
        parsed = urlsplit(target_url)
        base_endpoint = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
        orig_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
        if not orig_params and param_name:
            orig_params[param_name] = current_val if current_val is not None else "127.0.0.1"

        try:
            r_base = await client.request(method, target_url, timeout=5.0, follow_redirects=True)
            base_text = r_base.text
        except (httpx.TimeoutException, httpx.ConnectError):
            return {"is_vulnerable": False, "is_timeout": True, "error": "Network timeout"}
        except Exception:
            base_text = ""

        # Generate unpredictable arithmetic operands dynamically (CMDI-02)
        n1 = random.randint(10000, 49999)
        n2 = random.randint(10000, 49999)
        expected_sum = str(n1 + n2)

        probes = [
            (f"; expr {n1} + {n2}", expected_sum, r"\b" + expected_sum + r"\b", f"Dynamic arithmetic sum ({n1}+{n2}={expected_sum})"),
            (f"| expr {n1} + {n2}", expected_sum, r"\b" + expected_sum + r"\b", f"Pipe dynamic arithmetic sum ({n1}+{n2}={expected_sum})"),
            (f"`expr {n1} + {n2}`", expected_sum, r"\b" + expected_sum + r"\b", f"Backtick dynamic arithmetic sum ({n1}+{n2}={expected_sum})"),
            (f"$(expr {n1} + {n2})", expected_sum, r"\b" + expected_sum + r"\b", f"Dollar-paren dynamic arithmetic sum ({n1}+{n2}={expected_sum})"),
            ("; id", "uid=", r"uid=\d+\([a-zA-Z0-9_\-]+\)\s+gid=\d+", "Unix/Linux id command structure"),
            ("| id", "uid=", r"uid=\d+\([a-zA-Z0-9_\-]+\)\s+gid=\d+", "Unix/Linux id pipe probe")
        ]

        for probe_payload, expected_token, regex_pattern, probe_desc in probes:
            # Skip if expected token is already in baseline
            if expected_token in base_text:
                continue

            test_params = orig_params.copy()
            test_params[param_name] = f"{current_val}{probe_payload}" if current_val is not None else probe_payload

            try:
                t0 = time.perf_counter()
                if method.upper() == "POST":
                    resp = await client.post(base_endpoint, data=test_params, timeout=5.0, follow_redirects=True)
                else:
                    test_url = f"{base_endpoint}?{urlencode(test_params)}"
                    resp = await client.get(test_url, timeout=5.0, follow_redirects=True)
                lat_ms = round((time.perf_counter() - t0) * 1000, 2)

                if resp.status_code == 200:
                    resp_text = resp.text

                    # Reflection guard (CMDI-01): If input is simply echoed back verbatim with the probe string
                    if probe_payload.strip() in resp_text:
                        # Raw command string was mirrored back, not executed
                        continue

                    if re.search(regex_pattern, resp_text) and not re.search(regex_pattern, base_text):
                        # التحقق المزدوج الفعلي بتوليد أرقام عشوائية لعملية حسابية أو التحقق الهيكلي التكراري
                        is_repeatable = await ZeroFPGuard.verify_cmdi_dynamic(
                            target_url,
                            param_name,
                            method,
                            client,
                            current_val=current_val,
                            matched_pattern=regex_pattern,
                            probe_payload=probe_payload
                        )
                        if is_repeatable:
                            return {
                                "is_vulnerable": True,
                                "type": "OS Command Injection (CWE-78)",
                                "severity": "CRITICAL",
                                "param_name": param_name,
                                "payload": probe_payload,
                                "http_code": resp.status_code,
                                "latency_ms": lat_ms,
                                "evidence": f"OS Command executed and validated in response: detected '{probe_desc}' [Causal Execution Verified].",
                                "raw_request": f"{method} {base_endpoint} with {param_name}={test_params[param_name]}",
                                "raw_response": resp.text[:300].strip(),
                                "remediation": "Do not pass user input to shell interpreters (system, popen, exec). Use safe standard library functions with array arguments."
                            }
            except Exception:
                continue

        return None
