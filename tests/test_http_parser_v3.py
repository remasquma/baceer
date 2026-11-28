"""
Unit tests for HttpParserV3 - BaseeraSec Phase 4.3
Validates robust parsing of raw HTTP streams and ModSecurity audit logs.
"""
import pytest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
try:
    from data.lightgbm_v3.http_parser import HttpParserV3
except ModuleNotFoundError:
    pytest.skip("data module excluded from deployment release", allow_module_level=True)

def test_parse_standard_get():
    raw = (
        "GET /api/v1/products?category=laptops&sort=price%20asc HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
        "Accept: application/json\r\n\r\n"
    )
    res = HttpParserV3.parse_raw_http(raw)
    assert res["method"] == "GET"
    assert res["path"] == "/api/v1/products"
    assert res["query_params"]["category"] == ["laptops"]
    assert res["query_params"]["sort"] == ["price asc"]
    # De-biasing: User-Agent and Host should be excluded from preserved_headers
    assert "user-agent" not in res["preserved_headers"]
    assert "host" not in res["preserved_headers"]
    assert "GET /api/v1/products" in res["normalized_text"]
    assert "sort=price asc" in res["normalized_text"]

def test_parse_post_with_body():
    raw = (
        "POST /login HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Cookie: session_id=xyz123\r\n\r\n"
        "username=admin&password=secret%27+OR+%271%27%3D%271"
    )
    res = HttpParserV3.parse_raw_http(raw)
    assert res["method"] == "POST"
    assert res["path"] == "/login"
    assert res["preserved_headers"]["content-type"] == "application/x-www-form-urlencoded"
    assert res["preserved_headers"]["cookie"] == "session_id=xyz123"
    assert "username=admin&password=secret' OR '1'='1" in res["normalized_text"]

def test_parse_absolute_uri_csic():
    raw = (
        "GET http://localhost:8080/tienda1/publico/autenticar.jsp?user=admin&pass=123 HTTP/1.1\r\n"
        "Host: localhost:8080\r\n\r\n"
    )
    res = HttpParserV3.parse_raw_http(raw)
    assert res["method"] == "GET"
    assert res["path"] == "/tienda1/publico/autenticar.jsp"
    assert res["query_params"]["user"] == ["admin"]
    assert res["query_params"]["pass"] == ["123"]

def test_parse_modsec_transaction_with_section_c():
    """Verify Section B (headers) and Section C (body) are properly combined."""
    tx1 = {
        "A": ["[01/Aug/2025:00:01:00 +0200] tx001 1.2.3.4 80 5.6.7.8 80\n"],
        "B": ["POST /submit.php HTTP/1.1\nHost: target.com\nContent-Type: application/json\n"],
        "C": ['{"query": "\' UNION SELECT 1,2,3--"}'],
        "H": ['Message: [id "942100"] [tag "OWASP_CRS/WEB_ATTACK/SQL_INJECTION"]\n']
    }
    res1 = HttpParserV3.parse_modsec_transaction(tx1)
    assert res1 is not None
    assert res1["method"] == "POST"
    assert res1["path"] == "/submit.php"
    assert res1["body"] == '{"query": "\' UNION SELECT 1,2,3--"}'
    assert res1["rule_id"] == "942100"
    assert res1["attack_category"] == "sqli"

def test_modsec_transaction_no_leakage_between_records():
    """Verify that transaction 2 does not inherit metadata from transaction 1."""
    tx1 = {
        "B": ["GET /search?q=1 HTTP/1.1\n"],
        "H": ['[id "930130"] [tag "OWASP_CRS/WEB_ATTACK/LFI"]\n']
    }
    tx2 = {
        "B": ["GET /about.html HTTP/1.1\n"],
        "H": ['[id "920100"]\n'] # generic rule without tag
    }
    res1 = HttpParserV3.parse_modsec_transaction(tx1)
    res2 = HttpParserV3.parse_modsec_transaction(tx2)

    assert res1["attack_category"] == "path_traversal"
    assert res2["attack_category"] == "waf_blocked_generic"
    assert res2["rule_id"] == "920100"
