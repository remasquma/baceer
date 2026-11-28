"""
CodeBERT v2 Threshold Calibration & False Positive Reduction
Builds an independent calibration dataset from val_v3.jsonl (NOT test data),
sweeps classification thresholds tau in [0.50, 0.9999],
finds the optimal operating point balancing FPR <= 10% and Recall >= 90%,
and verifies the calibrated threshold on the untouched 90-sample benchmark.
"""
import os
import json
import time
import random
from collections import defaultdict, Counter
from typing import List, Dict, Any, Tuple

import torch
from transformers import AutoConfig, AutoModelForSequenceClassification, AutoTokenizer

SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)
torch.set_num_threads(8)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
VAL_PATH = os.path.join(BASE_DIR, "data", "lightgbm_v3", "splits", "val_v3.jsonl")
BENCHMARK_PATH = os.path.join(BASE_DIR, "data", "codebert_evaluation", "codebert_benchmark_dataset.json")
V2_MODEL_DIR = os.path.join(BASE_DIR, "core", "ai", "models", "Nazzoor_Models", "codebert_nazzoor_v2")
OUT_DIR = os.path.join(BASE_DIR, "models", "codebert_v2")

os.makedirs(OUT_DIR, exist_ok=True)

# ----------------------------------------------------------------------
# 1. Build Stratified Calibration Dataset from val_v3.jsonl
# ----------------------------------------------------------------------
def build_calibration_dataset() -> List[Dict[str, Any]]:
    print("[1/4] Extracting calibration dataset from val_v3.jsonl...")
    benign_samples = []
    sqli_samples = []
    rare_attacks = []
    
    with open(VAL_PATH, "r", encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            lbl = d["label"]
            cat = d.get("attack_category", "unknown")
            track = d.get("input_track", "")
            
            if lbl == 0:
                benign_samples.append(d)
            else:
                if cat == "sqli":
                    sqli_samples.append(d)
                elif cat in ["xss", "path-traversal", "path_traversal", "cmdi"]:
                    rare_attacks.append(d)
                else:
                    # other anomalies
                    rare_attacks.append(d)

    # Sample balanced calibration set
    # All rare attacks
    cal_malicious = list(rare_attacks)
    # 500 SQLi
    k_sqli = min(500, len(sqli_samples))
    cal_malicious.extend(random.sample(sqli_samples, k_sqli))
    
    # 700 Benign samples
    k_ben = min(700, len(benign_samples))
    cal_benign = random.sample(benign_samples, k_ben)
    
    cal_samples = cal_benign + cal_malicious
    random.shuffle(cal_samples)
    
    cats = Counter(s.get("attack_category", "unknown") for s in cal_samples)
    labels = Counter(s["label"] for s in cal_samples)
    print(f"  Calibration set size: {len(cal_samples)} samples")
    print(f"  Labels: {dict(labels)}")
    print(f"  Categories: {dict(cats)}")
    
    cal_path = os.path.join(OUT_DIR, "codebert_calibration_set.json")
    with open(cal_path, "w", encoding="utf-8") as f:
        json.dump(cal_samples, f, indent=2)
    print(f"  Saved calibration set to: {cal_path}")
    
    return cal_samples

# ----------------------------------------------------------------------
# 2. Run Inference & Compute Probabilities
# ----------------------------------------------------------------------
def collect_probabilities(model, tokenizer, samples: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    model.eval()
    results = []
    t0 = time.perf_counter()
    
    for idx, s in enumerate(samples):
        txt = s.get("content", s.get("text", ""))
        yt = s["label"]
        inputs = tokenizer(txt, return_tensors="pt", truncation=True, max_length=128)
        with torch.no_grad():
            outputs = model(**inputs)
            logits = outputs.logits[0]
            probs = torch.softmax(logits, dim=-1).tolist()
        
        prob_malicious = probs[1]
        results.append({
            "id": s.get("sample_id", s.get("id", f"s_{idx}")),
            "content": txt[:100],
            "ground_truth": yt,
            "category": s.get("attack_category", s.get("category", "unknown")),
            "modality": s.get("input_track", s.get("modality", "unknown")),
            "prob_malicious": prob_malicious,
            "prob_benign": probs[0],
            "logits": [round(float(l), 4) for l in logits.tolist()]
        })
        
    elapsed = time.perf_counter() - t0
    print(f"  Inference completed in {elapsed:.2f}s ({len(samples)/elapsed:.1f} samples/sec)")
    return results

def compute_metrics_at_threshold(results: List[Dict[str, Any]], threshold: float) -> Dict[str, Any]:
    y_true = [r["ground_truth"] for r in results]
    y_pred = [1 if r["prob_malicious"] >= threshold else 0 for r in results]
    
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    total = len(y_true)
    
    acc = (tp + tn) / total if total > 0 else 0.0
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
    
    # Per-category recall
    cat_recalls = {}
    cats = sorted(list(set(r["category"] for r in results if r["ground_truth"] == 1)))
    for c in cats:
        sub = [r for r in results if r["category"] == c and r["ground_truth"] == 1]
        det = sum(1 for r in sub if r["prob_malicious"] >= threshold)
        cat_recalls[c] = {
            "total": len(sub),
            "detected": det,
            "recall": round(det / len(sub), 4) if sub else 0.0
        }
        
    return {
        "threshold": threshold,
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "fpr": round(fpr, 4),
        "f1": round(f1, 4),
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "category_recalls": cat_recalls
    }

# ----------------------------------------------------------------------
# 3. Main Calibration Sweep
# ----------------------------------------------------------------------
def main():
    print("=" * 80)
    print("CODEBERT V2 THRESHOLD CALIBRATION & FALSE POSITIVE REDUCTION")
    print("=" * 80)
    
    cal_samples = build_calibration_dataset()
    
    print("\n[2/4] Loading CodeBERT v2 model from checkpoint...")
    tokenizer = AutoTokenizer.from_pretrained(V2_MODEL_DIR, local_files_only=True)
    model = AutoModelForSequenceClassification.from_pretrained(V2_MODEL_DIR, local_files_only=True)
    
    cal_results = collect_probabilities(model, tokenizer, cal_samples)
    
    # Threshold sweep
    thresholds = [0.50, 0.60, 0.70, 0.80, 0.85, 0.90, 0.95, 0.98, 0.99, 0.995, 0.999, 0.9995, 0.9999]
    print(f"\n[3/4] Sweeping {len(thresholds)} classification thresholds on calibration data...")
    print(f"{'Threshold':<10} | {'Acc (%)':<8} | {'Prec (%)':<9} | {'Rec (%)':<8} | {'FPR (%)':<8} | {'F1':<7} | {'[TN, FP, FN, TP]'}")
    print("-" * 75)
    
    sweep_records = []
    best_candidate = None
    best_tradeoff_score = -1.0
    
    for tau in thresholds:
        m = compute_metrics_at_threshold(cal_results, tau)
        sweep_records.append(m)
        cm_str = f"[{m['tn']}, {m['fp']}, {m['fn']}, {m['tp']}]"
        print(f"{tau:<10.4f} | {m['accuracy']*100:<8.2f} | {m['precision']*100:<9.2f} | {m['recall']*100:<8.2f} | {m['fpr']*100:<8.2f} | {m['f1']:<7.4f} | {cm_str}")
        
        # Trade-off selection: We require Recall >= 90% and FPR <= 10%
        # Score = Recall - 2 * FPR (penalizes FPR heavily)
        if m["recall"] >= 0.90 and m["fpr"] <= 0.10:
            tradeoff_score = m["recall"] - 1.5 * m["fpr"]
            if tradeoff_score > best_tradeoff_score:
                best_tradeoff_score = tradeoff_score
                best_candidate = m
                
    if best_candidate is None:
        # Fallback to closest point with max F1 and Recall >= 90%
        candidates = [m for m in sweep_records if m["recall"] >= 0.90]
        if candidates:
            best_candidate = min(candidates, key=lambda x: x["fpr"])
        else:
            best_candidate = max(sweep_records, key=lambda x: x["f1"])
            
    selected_threshold = best_candidate["threshold"]
    print(f"\n[*] Selected Optimal Calibration Threshold: tau* = {selected_threshold:.4f}")
    print(f"    Calibration Acc: {best_candidate['accuracy']*100:.2f}%")
    print(f"    Calibration Precision: {best_candidate['precision']*100:.2f}%")
    print(f"    Calibration Recall: {best_candidate['recall']*100:.2f}%")
    print(f"    Calibration FPR: {best_candidate['fpr']*100:.2f}%")
    print(f"    Calibration F1: {best_candidate['f1']:.4f}")
    print(f"    Per-Category Recall:")
    for cat, rec_info in best_candidate["category_recalls"].items():
        print(f"      - {cat}: {rec_info['recall']*100:.1f}% ({rec_info['detected']}/{rec_info['total']})")

    # ------------------------------------------------------------------
    # 4. Independent Verification on the Untouched 90-Sample Benchmark
    # ------------------------------------------------------------------
    print("\n[4/4] Verifying Calibrated Threshold on the Untouched 90-Sample Benchmark...")
    with open(BENCHMARK_PATH, "r", encoding="utf-8") as f:
        benchmark_samples = json.load(f)
        
    bench_results = collect_probabilities(model, tokenizer, benchmark_samples)
    
    # Metrics at default threshold (0.50) vs calibrated threshold (selected_threshold)
    default_bench_m = compute_metrics_at_threshold(bench_results, 0.50)
    calibrated_bench_m = compute_metrics_at_threshold(bench_results, selected_threshold)
    
    # Modality breakdown on benchmark
    def modality_metrics(tau: float):
        inj_results = [r for r in bench_results if r["modality"] == "injection_payload"]
        code_results = [r for r in bench_results if r["modality"] == "source_code"]
        return {
            "injection_payloads": compute_metrics_at_threshold(inj_results, tau),
            "source_code": compute_metrics_at_threshold(code_results, tau)
        }
        
    default_mod = modality_metrics(0.50)
    calibrated_mod = modality_metrics(selected_threshold)
    
    print("\n" + "=" * 85)
    print("UNTOUCHED 90-SAMPLE BENCHMARK: DEFAULT (0.50) VS. CALIBRATED THRESHOLD")
    print("=" * 85)
    print(f"{'Metric':<25} | {'Default (tau=0.50)':<20} | {'Calibrated (tau=' + str(selected_threshold) + ')':<25} | {'Delta':<10}")
    print("-" * 85)
    
    for k, name in [
        ("accuracy", "Overall Accuracy"),
        ("precision", "Overall Precision"),
        ("recall", "Overall Recall"),
        ("fpr", "Overall FPR"),
        ("f1", "Overall F1-Score"),
    ]:
        v_def = default_bench_m[k] * 100
        v_cal = calibrated_bench_m[k] * 100
        diff = v_cal - v_def
        sign = "+" if diff > 0 else ""
        print(f"{name:<25} | {v_def:<19.2f}% | {v_cal:<24.2f}% | {sign}{diff:.2f}%")
        
    print("\n--- Injection Payloads Modality (DAST Target Domain, 50 samples) ---")
    for k, name in [
        ("accuracy", "Payload Accuracy"),
        ("precision", "Payload Precision"),
        ("recall", "Payload Recall"),
        ("fpr", "Payload FPR"),
        ("f1", "Payload F1-Score"),
    ]:
        v_def = default_mod["injection_payloads"][k] * 100
        v_cal = calibrated_mod["injection_payloads"][k] * 100
        diff = v_cal - v_def
        sign = "+" if diff > 0 else ""
        print(f"{name:<25} | {v_def:<19.2f}% | {v_cal:<24.2f}% | {sign}{diff:.2f}%")

    print("\n--- Per-Category Malicious Recall on Benchmark ---")
    print(f"{'Attack Category':<20} | {'Total':<6} | {'Default (0.50)':<18} | {'Calibrated':<18} | {'Delta':<10}")
    print("-" * 80)
    for cat in sorted(default_bench_m["category_recalls"].keys()):
        tot = default_bench_m["category_recalls"][cat]["total"]
        r_def = default_bench_m["category_recalls"][cat]["recall"] * 100
        r_cal = calibrated_bench_m["category_recalls"][cat]["recall"] * 100
        diff = r_cal - r_def
        sign = "+" if diff > 0 else ""
        print(f"{cat:<20} | {tot:<6} | {r_def:<17.1f}% | {r_cal:<17.1f}% | {sign}{diff:.1f}%")

    # Save full calibration audit report JSON
    final_report = {
        "calibration_set": {
            "source": VAL_PATH,
            "total_samples": len(cal_samples),
            "labels": dict(Counter(s["label"] for s in cal_samples)),
        },
        "threshold_sweep_calibration": sweep_records,
        "selected_threshold": selected_threshold,
        "calibration_metrics_at_selected": best_candidate,
        "untouched_benchmark_verification": {
            "benchmark_path": BENCHMARK_PATH,
            "default_threshold_0_50": default_bench_m,
            "calibrated_threshold": calibrated_bench_m,
            "modality_breakdown_default": default_mod,
            "modality_breakdown_calibrated": calibrated_mod,
        }
    }
    
    out_json = os.path.join(OUT_DIR, "calibration_report.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(final_report, f, indent=2)
    print(f"\n[✓] Calibration report saved to: {out_json}")

if __name__ == "__main__":
    main()
