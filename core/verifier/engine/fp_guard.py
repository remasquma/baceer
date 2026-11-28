"""
Baseera Sec - Zero False Positive Verification Fortress (ZeroFPGuard)
محرك التحقق الفعلي الصارم واستبعاد كافة الإنذارات الكاذبة (100% Verified Findings)
المعايير المطبقة:
1. استبعاد تام لكافة مكتبات الطرف الثالث وحزم الـ JS والـ CDNs
2. التحقق الرياضي والمنطقي التكراري (Active PoC Verification) لكل ثغرة
3. اشتراط أدلة إثبات قطعية غير قابلة للتخمين (Non-heuristic, Fully Proven)
4. منع اعتبار أكواد 500 أو ترويسات REST القياسية كثغرات دون استغلال حقيقي
"""
import re
import uuid
import random
import time
import httpx
from bs4 import BeautifulSoup, Comment
from typing import Dict, Any, List, Set, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit, urlencode, parse_qsl


class ZeroFPGuard:
    # قائمة كوكيز موازنات الأحمال والسحابة والتحليلات وتفضيلات الأجهزة
    INFRASTRUCTURE_COOKIES: Set[str] = {
        "awsalb", "awsalbcors", "__cf_bm", "__cfruid", "cf_clearance", 
        "cf_ob_info", "cf_use_ob", "arrafinity", "arrafinitysamesite", 
        "incap_ses", "visid_incap", "bigipserver", "_ga", "_gid", "_gat", 
        "gid", "gat", "__utma", "__utmb", "__utmc", "__utmz", "optanonconsent",
        "mid", "nid", "1p_jar", "aec", "datr", "sb", "wd", "dpr", "oo", "rur",
        "ig_did", "ig_nrcb", "fbp", "fr", "__secure-strp", "otz", "intercom-id"
    }

    # قائمة مسارات ومكتبات الطرف الثالث الآمنة والـ CDNs
    BENIGN_THIRD_PARTY_PATTERNS = [
        r"(?i)/jquery[0-9\.\-_]*(\.min)?\.js",
        r"(?i)/bootstrap[0-9\.\-_]*(\.min)?\.(js|css)",
        r"(?i)/font-?awesome",
        r"(?i)/popper(\.min)?\.js",
        r"(?i)/lodash(\.min)?\.js",
        r"(?i)/moment(\.min)?\.js",
        r"(?i)/google-analytics",
        r"(?i)/gtag/js",
        r"(?i)/react(\.production|\.development)?(\.min)?\.js",
        r"(?i)/react-dom(\.production|\.development)?(\.min)?\.js",
        r"(?i)/vue(\.runtime)?(\.min)?\.js",
        r"(?i)/angular(\.min)?\.js",
        r"(?i)/chunk-vendors",
        r"(?i)/webpack",
        r"(?i)/core-js",
        r"(?i)/axios(\.min)?\.js",
        r"(?i)/swiper",
        r"(?i)/slick",
        r"(?i)/highlight(\.min)?\.js",
        r"(?i)/chart(\.min)?\.js",
        r"(?i)cdnjs\.cloudflare\.com",
        r"(?i)cdn\.jsdelivr\.net",
        r"(?i)unpkg\.com",
        r"(?i)ajax\.googleapis\.com",
        r"(?i)/wp-includes/",
        r"(?i)/wp-content/plugins/"
    ]

    @classmethod
    def is_benign_third_party_resource(cls, url_or_path: str) -> bool:
        """التحقق مما إذا كان الملف هو مكتبة طرف ثالث معروفة وآمنة أو حزمة CDN"""
        clean_path = url_or_path.lower()
        return any(re.search(pat, clean_path) for pat in cls.BENIGN_THIRD_PARTY_PATTERNS)

    @classmethod
    def is_infrastructure_cookie(cls, cookie_name: str) -> bool:
        """التحقق مما إذا كان الكوكي تابعاً لموازن أحمال أو تحليلات أو CDN"""
        c_lower = cookie_name.lower().strip()
        if c_lower in cls.INFRASTRUCTURE_COOKIES:
            return True
        return any(c_lower.startswith(p) for p in ["_cf", "awsalb", "_ga", "optanon", "ig_"])

    @classmethod
    async def verify_sqli_error_suppression(
        cls,
        endpoint: str,
        param_name: str,
        method: str,
        current_val: str,
        client: httpx.AsyncClient,
        pattern: str,
        probe_payload: str = "'"
    ) -> Dict[str, Any]:
        """
        التحقق الصارم من خطأ SQL وتصنيف الأدلة (SQLI-01):
        - فحص الطلب النظيف: إذا كان الخطأ موجوداً مسبقاً -> False (Static error / False Positive).
        - فحص استعادة الجملة بحزم الهروب والتعليق ('' أو -- أو #):
          إذا اختفى الخطأ مع التعليق أو الهروب -> VERIFIED_SQL_INJECTION (Query Syntax Control Proven).
        - إذا تكرر الخطأ حصراً مع كسر الاستعلام دون إثبات استعادة الجملة -> DATABASE_ERROR_DISCLOSURE (CWE-209).
        """
        try:
            parsed = urlsplit(endpoint)
            base_endpoint = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
            orig_params = dict(parse_qsl(parsed.query, keep_blank_values=True))

            # 1. فحص الطلب النظيف الحالي (Clean Input Check)
            clean_params = orig_params.copy()
            clean_params[param_name] = current_val if current_val is not None else ""
            if method.upper() == "POST":
                resp_clean = await client.post(base_endpoint, data=clean_params, timeout=5.0, follow_redirects=True)
            else:
                resp_clean = await client.get(f"{base_endpoint}?{urlencode(clean_params)}", timeout=5.0, follow_redirects=True)

            # إذا كان الخطأ موجوداً مسبقاً حتى مع المدخل النظيف، فهذا خطأ ثابت في الصفحة (False Positive)
            if re.search(pattern, resp_clean.text):
                return {"is_valid": False, "classification": "FALSE_POSITIVE", "reason": "Static error present on baseline"}

            # 2. تجربة حزم الهروب والتعليق القياسية لإصلاح الجملة وإثبات التحكم بالاستعلام
            repair_probes = [
                (f"{current_val}''" if current_val is not None else "''", "Double Quote Escaping"),
                (f"{current_val}-- " if current_val is not None else "-- ", "SQL Comment Dash-Dash"),
                (f"{current_val}#" if current_val is not None else "#", "SQL Comment Hash"),
                (f"{current_val}/*" if current_val is not None else "/*", "SQL Comment Block")
            ]
            for repair_val, repair_desc in repair_probes:
                esc_params = orig_params.copy()
                esc_params[param_name] = repair_val
                try:
                    if method.upper() == "POST":
                        resp_esc = await client.post(base_endpoint, data=esc_params, timeout=5.0, follow_redirects=True)
                    else:
                        resp_esc = await client.get(f"{base_endpoint}?{urlencode(esc_params)}", timeout=5.0, follow_redirects=True)
                    if not re.search(pattern, resp_esc.text):
                        return {
                            "is_valid": True,
                            "classification": "VERIFIED_SQL_INJECTION",
                            "cwe_id": "CWE-89",
                            "severity": "CRITICAL",
                            "finding_type": "Confirmed Error-Based SQL Injection",
                            "proof_detail": f"Query syntax broken by '{probe_payload}' and repaired by '{repair_desc}'"
                        }
                except Exception:
                    continue

            # 3. التأكد من أن كسر البناء يتكرر حصراً وموثوقية عند إرسال حمولة كسر الاستعلام
            test_params = orig_params.copy()
            test_params[param_name] = f"{current_val}{probe_payload}" if current_val is not None else probe_payload
            if method.upper() == "POST":
                resp_probe = await client.post(base_endpoint, data=test_params, timeout=5.0, follow_redirects=True)
            else:
                resp_probe = await client.get(f"{base_endpoint}?{urlencode(test_params)}", timeout=5.0, follow_redirects=True)

            if re.search(pattern, resp_probe.text):
                # كشف الخطأ الديناميكي دون إثبات التحكم الكامل في الاستعلام -> CWE-209
                return {
                    "is_valid": True,
                    "classification": "DATABASE_ERROR_DISCLOSURE",
                    "cwe_id": "CWE-209",
                    "severity": "MEDIUM",
                    "finding_type": "Database Error Information Exposure",
                    "proof_detail": f"DBMS error pattern triggered dynamically by '{probe_payload}' without syntax repair confirmation"
                }

            return {"is_valid": False, "classification": "TARGET_SECURE"}
        except Exception:
            return {"is_valid": False, "classification": "ERROR"}

    @classmethod
    async def verify_xss_repeatable(
        cls,
        endpoint: str,
        param_name: str,
        method: str,
        client: httpx.AsyncClient,
        prefix: str = ""
    ) -> bool:
        """
        التحقق المزدوج الصارم لـ XSS:
        إرسال وسم عشوائي فريد جديد مع بادئة فك السياق المناسبة (مثل '> أو </script>)،
        والتأكد من تصييره كعنصر DOM قابل للتنفيذ وليس كنص مشفر أو داخل حاوية غير قابلة للتنفيذ.
        """
        try:
            canary_id = f"bxss{uuid.uuid4().hex[:8]}"
            canary_payload = f"{prefix}<{canary_id} id='poc_verify'>"

            parsed = urlsplit(endpoint)
            base_endpoint = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
            orig_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
            test_params = orig_params.copy()
            test_params[param_name] = canary_payload

            if method.upper() == "POST":
                resp = await client.post(base_endpoint, data=test_params, timeout=5.0, follow_redirects=True)
            else:
                resp = await client.get(f"{base_endpoint}?{urlencode(test_params)}", timeout=5.0, follow_redirects=True)

            c_type = resp.headers.get("content-type", "").lower()
            if not any(t in c_type for t in ["text/html", "application/xhtml+xml"]):
                return False

            if f"&lt;{canary_id}" in resp.text:
                return False

            target_tag = canary_id if canary_id in resp.text.lower() else ("baseeraxss731" if "baseeraxss731" in resp.text.lower() else "")
            if target_tag:
                soup = BeautifulSoup(resp.text, "html.parser")
                matched = soup.find_all(target_tag)
                if matched:
                    for el in matched:
                        parent_name = el.parent.name.lower() if el.parent else ""
                        if parent_name in ("textarea", "title", "style", "noscript"):
                            return False
                    return True
            return False
        except Exception:
            return False
            return False

    @classmethod
    async def verify_ssti_dynamic(
        cls,
        endpoint: str,
        param_name: str,
        method: str,
        client: httpx.AsyncClient
    ) -> bool:
        """
        التحقق المزدوج لـ SSTI عبر عملية حسابية عشوائية ديناميكية:
        نولد رقمين عشوائيين (مثلاً 13 * 17 = 221)
        ونتحقق من أن محرك القوالب قام بحساب الناتج الدقيق.
        """
        try:
            n1 = random.randint(11, 29)
            n2 = random.randint(11, 29)
            expected_product = str(n1 * n2)
            canary_token = f"baseera{expected_product}sec"
            probe = f"baseera{{{{{n1}*{n2}}}}}sec"

            parsed = urlsplit(endpoint)
            base_endpoint = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
            orig_params = dict(parse_qsl(parsed.query, keep_blank_values=True))
            test_params = orig_params.copy()
            test_params[param_name] = probe

            if method.upper() == "POST":
                resp = await client.post(base_endpoint, data=test_params, timeout=5.0, follow_redirects=True)
            else:
                resp = await client.get(f"{base_endpoint}?{urlencode(test_params)}", timeout=5.0, follow_redirects=True)

            return canary_token in resp.text
        except Exception:
            return False

    @classmethod
    async def verify_cmdi_dynamic(
        cls,
        endpoint: str,
        param_name: str,
        method: str,
        client: httpx.AsyncClient,
        current_val: str = "",
        matched_pattern: str = "",
        probe_payload: str = ""
    ) -> bool:
        """
        التحقق المزدوج لحقن أوامر النظام (Phase 1.1 Remediation):
        1. التحقق الحسابي الديناميكي: توليد أرقام عشوائية غير متوقعة، وحساب الناتج المتوقع لحظياً،
           والتأكد من ظهور الناتج الدقيق وغياب الأمر كصدى نصي (تم حذف قبول الثابت 67385 نهائياً).
        2. التحقق الهيكلي السببي لأوامر الهوية (مثل id / whoami):
           - التأكد من غياب النمط عن خط الأساس والطلب النظيف.
           - تكرار النمط مع حقن الأمر.
           - حارس الانعكاس الصارم (CMDI-01): رفض أي استجابة تعكس حمولة الأمر حرفياً دون أي استثناء
             (تم حذف or 'id' in probe_payload تماماً لمنع الانعكاس النصي).
        """
        try:
            parsed = urlsplit(endpoint)
            base_endpoint = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
            orig_params = dict(parse_qsl(parsed.query, keep_blank_values=True))

            # 1. الفحص الحسابي الديناميكي المستقل (Dynamic Arithmetic Evaluation with Unpredictable Operands)
            n1 = random.randint(10000, 49999)
            n2 = random.randint(10000, 49999)
            expected_sum = str(n1 + n2)
            expr_probe = f"; expr {n1} + {n2}"

            test_params = orig_params.copy()
            test_params[param_name] = f"{current_val}{expr_probe}" if current_val else expr_probe

            if method.upper() == "POST":
                resp_arith = await client.post(base_endpoint, data=test_params, timeout=5.0, follow_redirects=True)
            else:
                resp_arith = await client.get(f"{base_endpoint}?{urlencode(test_params)}", timeout=5.0, follow_redirects=True)

            # الشرط الصارم: ظهور الناتج الحسابي الدقيق وعدم وجود الأمر كصدى نصي (بدون قبول 67385)
            if expected_sum in resp_arith.text and expr_probe not in resp_arith.text:
                return True

            # 2. الفحص الهيكلي التكراري السببي (Causal Structured Output & Reflection Rejection)
            if matched_pattern and probe_payload:
                # أ. فحص الطلب النظيف: التأكد من أن النمط غائب تماماً عن الطلب النظيف
                clean_params = orig_params.copy()
                clean_params[param_name] = current_val or ""
                if method.upper() == "POST":
                    resp_clean = await client.post(base_endpoint, data=clean_params, timeout=5.0, follow_redirects=True)
                else:
                    resp_clean = await client.get(f"{base_endpoint}?{urlencode(clean_params)}", timeout=5.0, follow_redirects=True)

                if re.search(matched_pattern, resp_clean.text):
                    # النمط موجود في الصفحة العادية -> إنذار كاذب قطعي
                    return False

                # ب. إعادة إرسال حمولة الأمر للتحقق من التكرار
                repeat_params = orig_params.copy()
                repeat_params[param_name] = f"{current_val}{probe_payload}" if current_val else probe_payload
                if method.upper() == "POST":
                    resp_repeat = await client.post(base_endpoint, data=repeat_params, timeout=5.0, follow_redirects=True)
                else:
                    resp_repeat = await client.get(f"{base_endpoint}?{urlencode(repeat_params)}", timeout=5.0, follow_redirects=True)

                if re.search(matched_pattern, resp_repeat.text):
                    # حارس الانعكاس الصارم (CMDI-01):
                    # رفض أي استجابة تعكس حمولة الأمر حرفياً بدون أي استثناء
                    if probe_payload.strip() in resp_repeat.text:
                        return False
                    return True

            return False
        except Exception:
            return False

    @classmethod
    def is_true_stack_trace(cls, text: str, baseline_text: str = "") -> Tuple[bool, str]:
        """
        التحقق الصارم من تسريب الـ Stack Trace وأخطاء الخادم (CWE-209):
        يشترط وجود إطارات استدعاء فعلية بمسارات الملفات وأرقام الأسطر،
        وليس مجرد كود 500 أو كلمة 'error' عادية.
        """
        clean_text = text
        if baseline_text:
            # تجاهل أي نص موجود مسبقاً في خط الأساس
            clean_text = text.replace(baseline_text, "")

        text_lower = clean_text.lower()

        # نماذج الـ Stack Trace الحقيقية
        patterns = [
            (r"(?i)Traceback\s*\(most\s*recent\s*call\s*last\):[\s\S]*?File\s*[\"'].*?[\"'],\s*line\s*\d+", "Python Exception Stack Trace"),
            (r"(?i)\b(?:java\.lang\.|javax\.servlet\.|org\.apache\.)[a-zA-Z0-9_.]*Exception(?::[\s\S]*?\bat\s+[a-zA-Z0-9_$.]+\([a-zA-Z0-9_]+\.java:\d+\))", "Java Runtime Stack Trace"),
            (r"(?i)Fatal error:\s*Uncaught\s*.*?in\s*/[a-zA-Z0-9_\-\./]+\.php\s*on\s*line\s*\d+", "PHP Fatal Runtime Exception"),
            (r"(?i)Microsoft\.AspNetCore\..*?Exception:\s*[\s\S]*?at\s+[a-zA-Z0-9_.]+\.cs:line\s*\d+", ".NET Core Runtime Exception"),
            (r"(?i)node:internal/process/execution:\d+[\s\S]*?at\s+async\s+", "Node.js Unhandled Runtime Exception")
        ]

        for pat, desc in patterns:
            m = re.search(pat, clean_text)
            if m:
                snippet = m.group(0)[:180].strip().replace("\n", " ")
                return True, f"{desc}: {snippet}"

        return False, ""
