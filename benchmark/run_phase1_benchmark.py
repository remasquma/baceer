"""
Post-Remediation Benchmark Evaluation Script for Phase 1
========================================================
Runs the exact 34 benchmark cases against the local synthetic testbed (port 8872).
Uses the exact same AuditOrchestrator flow as baseline.
Saves comprehensive results to PHASE_1_REPORT/03_AFTER_RESULTS.json.
"""
import asyncio
import json
import os
import sys
import threading
import time
from typing import Dict, Any, List
from urllib.parse import urlsplit
import uvicorn

from benchmark.benchmark_runner import BENCHMARK_CASES, calculate_metrics
from benchmark.testbed import app as testbed_app
from core.engine.orchestrator import AuditOrchestrator
from config.settings import AuditConfig

BENCHMARK_PORT = 8872

def start_server():
    uvicorn.run(testbed_app, host="127.0.0.1", port=BENCHMARK_PORT, log_level="error")

async def run_benchmark():
    server_thread = threading.Thread(target=start_server, daemon=True)
    server_thread.start()
    await asyncio.sleep(1.5)

    config = AuditConfig(
        target_url=f"http://127.0.0.1:{BENCHMARK_PORT}",
        allowed_domains=["127.0.0.1", "localhost"],
        request_timeout=4.0,
        allow_internal_targets=True,
        allow_insecure_tls=True
    )
    orchestrator = AuditOrchestrator(config)

    category_stats: Dict[str, Dict[str, int]] = {}
    results = []
    total_tp = 0
    total_fp = 0
    total_tn = 0
    total_fn = 0

    print("=" * 80)
    print("🚀 BASEERA SEC - PHASE 1 POST-REMEDIATION BENCHMARK EVALUATION")
    print("=" * 80)
    print(f"{'ID':<24} | {'Category':<18} | {'Ground Truth':<12} | {'Outcome':<14} | {'Verdict'}")
    print("-" * 88)

    for case in BENCHMARK_CASES:
        cid = case["id"]
        cat = case["category"]
        raw_url = case["url"]
        url = raw_url.replace(":8888", f":{BENCHMARK_PORT}")
        param = case.get("param", "")
        expected = case["expected_vulnerable"]

        if cat not in category_stats:
            category_stats[cat] = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}

        try:
            report = await orchestrator.run_full_audit(url)
            detected = False
            case_path = urlsplit(url).path

            for v in report.verified_vulnerabilities:
                v_title = v.title.lower()
                cwe_match = (v.cwe_id == case["cwe"])
                path_match = (case_path in (v.affected_url or "")) or (case_path in (v.poc_evidence or ""))

                if case["cwe"] == "CWE-89" and ("sql" in v_title or cwe_match) and path_match:
                    detected = True
                    break
                elif case["cwe"] == "CWE-79" and ("xss" in v_title or cwe_match) and path_match:
                    detected = True
                    break
                elif case["cwe"] == "CWE-78" and ("command" in v_title or "cmdi" in v_title or cwe_match) and path_match:
                    detected = True
                    break
                elif case["cwe"] == "CWE-22" and ("traversal" in v_title or "path" in v_title or cwe_match) and path_match:
                    detected = True
                    break
                elif case["cwe"] == "CWE-918" and ("ssrf" in v_title or cwe_match) and path_match:
                    detected = True
                    break
                elif case["cwe"] in ("CWE-16", "CWE-942", "CWE-552") and (cwe_match or "cors" in v_title or ".env" in v_title) and path_match:
                    detected = True
                    break

            if expected and detected:
                verdict = "TP"
                total_tp += 1
                category_stats[cat]["TP"] += 1
            elif not expected and not detected:
                verdict = "TN"
                total_tn += 1
                category_stats[cat]["TN"] += 1
            elif not expected and detected:
                verdict = "FP"
                total_fp += 1
                category_stats[cat]["FP"] += 1
            else:
                verdict = "FN"
                total_fn += 1
                category_stats[cat]["FN"] += 1

            gt_str = "Vulnerable" if expected else "Secure"
            det_str = "DETECTED" if detected else "SECURE"
            icon = "✅" if verdict in ("TP", "TN") else ("❌" if verdict == "FP" else "⚠️")
            print(f"{cid:<24} | {cat:<18} | {gt_str:<12} | {det_str:<14} | {verdict} {icon}")

            results.append({
                "id": cid,
                "category": cat,
                "cwe": case["cwe"],
                "param": param,
                "url": url,
                "expected": expected,
                "detected": detected,
                "verdict": verdict,
                "description": case["description"],
                "verified_vulnerabilities_count": len(report.verified_vulnerabilities)
            })

        except Exception as e:
            print(f"{cid:<24} | {cat:<18} | ERROR: {e}")
            results.append({
                "id": cid,
                "category": cat,
                "cwe": case["cwe"],
                "param": param,
                "url": url,
                "expected": expected,
                "detected": None,
                "verdict": "ERROR",
                "error": str(e),
                "description": case["description"]
            })

    # Metrics calculation
    total_cases = len(BENCHMARK_CASES)
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 0.0
    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 0.0
    specificity = total_tn / (total_tn + total_fp) if (total_tn + total_fp) else 0.0
    accuracy = (total_tp + total_tn) / total_cases if total_cases else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    per_category_metrics = {}
    for cat, counts in category_stats.items():
        c_tp = counts["TP"]
        c_fp = counts["FP"]
        c_tn = counts["TN"]
        c_fn = counts["FN"]
        c_total = c_tp + c_fp + c_tn + c_fn
        c_rec = c_tp / (c_tp + c_fn) if (c_tp + c_fn) else 0.0
        c_prec = c_tp / (c_tp + c_fp) if (c_tp + c_fp) else 0.0
        c_spec = c_tn / (c_tn + c_fp) if (c_tn + c_fp) else 0.0
        c_acc = (c_tp + c_tn) / c_total if c_total else 0.0
        c_f1 = (2 * c_prec * c_rec / (c_prec + c_rec)) if (c_prec + c_rec) else 0.0

        per_category_metrics[cat] = {
            "total_cases": c_total,
            "TP": c_tp,
            "TN": c_tn,
            "FP": c_fp,
            "FN": c_fn,
            "recall": round(c_rec, 4),
            "precision": round(c_prec, 4),
            "specificity": round(c_spec, 4),
            "accuracy": round(c_acc, 4),
            "f1": round(c_f1, 4)
        }

    output_data = {
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "phase": "Phase 1 Post-Remediation (After Fixes)",
            "git_commit": "a100c6d37a1a2da4b2b43cb373403abbff265f00 + targeted phase 1 fixes",
            "port": BENCHMARK_PORT,
            "python_version": sys.version
        },
        "global_metrics": {
            "total_cases": total_cases,
            "TP": total_tp,
            "TN": total_tn,
            "FP": total_fp,
            "FN": total_fn,
            "recall": round(recall, 4),
            "precision": round(precision, 4),
            "specificity": round(specificity, 4),
            "accuracy": round(accuracy, 4),
            "f1": round(f1, 4)
        },
        "per_category_metrics": per_category_metrics,
        "results": results
    }

    report_path = "PHASE_1_REPORT/03_AFTER_RESULTS.json"
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(output_data, f, indent=2, ensure_ascii=False)

    print("\n" + "=" * 80)
    print("📊 BENCHMARK METRICS SUMMARY (AFTER FIXES)")
    print("=" * 80)
    print(f"Total Cases: {total_cases} | TP: {total_tp} | TN: {total_tn} | FP: {total_fp} | FN: {total_fn}")
    print(f"Recall:      {recall * 100:.2f}%")
    print(f"Precision:   {precision * 100:.2f}%")
    print(f"Specificity: {specificity * 100:.2f}%")
    print(f"Accuracy:    {accuracy * 100:.2f}%")
    print(f"F1-Score:    {f1 * 100:.2f}%")
    print(f"\nResults successfully written to {report_path}")

if __name__ == "__main__":
    asyncio.run(run_benchmark())
