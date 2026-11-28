#!/usr/bin/env python3
"""
BaseeraSec — DistilRoBERTa V2 20K Rigorous Evaluation & Baseline Benchmark
Evaluates the fine-tuned DistilRoBERTa V2 Multi-Task Security Classifier
and compares it side-by-side with the baseline DistilRoBERTa model
on the untouched, held-out independent test set (3,000 full HTTP requests).
"""

import os
import sys
import json
import time
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import Dataset, DataLoader
from transformers import AutoTokenizer, RobertaModel, RobertaForSequenceClassification
from sklearn.metrics import (
    accuracy_score, precision_recall_fscore_support,
    confusion_matrix, roc_auc_score, precision_recall_curve, auc
)
from collections import defaultdict, Counter

torch.set_num_threads(6)

CATEGORIES = [
    "SQLI",
    "XSS",
    "CMDI",
    "PATH_TRAVERSAL",
    "SSRF",
    "XXE",
    "DESERIALIZATION",
    "AUTH_ATTACK",
    "HEADER_INJECTION",
    "PROTOCOL_ATTACK",
    "OTHER"
]
CAT2IDX = {c: i for i, c in enumerate(CATEGORIES)}

class DistilRobertaMultiTaskSecurityClassifier(nn.Module):
    def __init__(self, base_model_path, num_categories=len(CATEGORIES)):
        super().__init__()
        self.roberta = RobertaModel.from_pretrained(base_model_path, add_pooling_layer=False)
        hidden_size = self.roberta.config.hidden_size
        self.binary_head = nn.Sequential(
            nn.Linear(hidden_size, 256),
            nn.GELU(),
            nn.Dropout(0.2),
            nn.Linear(256, 2)
        )
        self.category_head = nn.Sequential(
            nn.Linear(hidden_size, 256),
            nn.GELU(),
            nn.Dropout(0.2),
            nn.Linear(256, num_categories)
        )

    def forward(self, input_ids, attention_mask):
        outputs = self.roberta(input_ids=input_ids, attention_mask=attention_mask)
        cls_token = outputs.last_hidden_state[:, 0, :]
        bin_logits = self.binary_head(cls_token)
        cat_logits = self.category_head(cls_token)
        return bin_logits, cat_logits

def load_test_samples(test_path):
    samples = []
    with open(test_path, 'r', encoding='utf-8') as f:
        for line in f:
            samples.append(json.loads(line))
    return samples

def evaluate_v2_model(model, tokenizer, samples, device, batch_size=32):
    model.eval()
    all_bin_probs = []
    all_bin_preds = []
    all_cat_probs = []
    
    start_time = time.time()
    
    with torch.no_grad():
        for i in range(0, len(samples), batch_size):
            batch_samples = samples[i:i + batch_size]
            texts = [s['structured_text'] for s in batch_samples]
            encoded = tokenizer(texts, padding=True, truncation=True, max_length=180, return_tensors='pt').to(device)
            bin_logits, cat_logits = model(encoded['input_ids'], encoded['attention_mask'])
            
            bin_p = F.softmax(bin_logits, dim=-1)[:, 1].cpu().tolist()
            bin_pred = torch.argmax(bin_logits, dim=-1).cpu().tolist()
            cat_p = torch.sigmoid(cat_logits).cpu().tolist()
            
            all_bin_probs.extend(bin_p)
            all_bin_preds.extend(bin_pred)
            all_cat_probs.extend(cat_p)
            
    eval_time = time.time() - start_time
    return all_bin_probs, all_bin_preds, all_cat_probs, eval_time

def evaluate_baseline_model(baseline_model_dir, samples, device, batch_size=32):
    print("Evaluating Baseline DistilRoBERTa model...")
    tokenizer = AutoTokenizer.from_pretrained(baseline_model_dir)
    model = RobertaForSequenceClassification.from_pretrained(baseline_model_dir).to(device)
    model.eval()
    
    all_bin_probs = []
    all_bin_preds = []
    
    start_time = time.time()
    with torch.no_grad():
        for i in range(0, len(samples), batch_size):
            batch_samples = samples[i:i + batch_size]
            # Baseline was trained on raw or structured text
            texts = [s['structured_text'] for s in batch_samples]
            encoded = tokenizer(texts, padding=True, truncation=True, max_length=180, return_tensors='pt').to(device)
            logits = model(**encoded).logits
            bin_p = F.softmax(logits, dim=-1)[:, 1].cpu().tolist()
            bin_pred = torch.argmax(logits, dim=-1).cpu().tolist()
            all_bin_probs.extend(bin_p)
            all_bin_preds.extend(bin_pred)
            
    eval_time = time.time() - start_time
    return all_bin_probs, all_bin_preds, eval_time

def compute_full_metrics(targets, preds, probs):
    acc = accuracy_score(targets, preds)
    p, r, f1, _ = precision_recall_fscore_support(targets, preds, average='binary', zero_division=0)
    tn, fp, fn, tp = confusion_matrix(targets, preds, labels=[0, 1]).ravel()
    
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    
    try:
        roc_auc = roc_auc_score(targets, probs)
    except Exception:
        roc_auc = 0.5
        
    try:
        p_curve, r_curve, _ = precision_recall_curve(targets, probs)
        pr_auc = auc(r_curve, p_curve)
    except Exception:
        pr_auc = 0.5
        
    return {
        "accuracy": round(float(acc), 4),
        "precision": round(float(p), 4),
        "recall": round(float(r), 4),
        "f1_score": round(float(f1), 4),
        "specificity": round(float(specificity), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "roc_auc": round(float(roc_auc), 4),
        "pr_auc": round(float(pr_auc), 4),
        "confusion_matrix": {
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp)
        }
    }

def main():
    print("=== BaseeraSec DistilRoBERTa V2 20K Independent Evaluation ===")
    
    test_file = "data/distilroberta_20k/test.jsonl"
    print(f"Loading test samples from {test_file}...")
    samples = load_test_samples(test_file)
    print(f"Total test samples: {len(samples)}")
    
    targets = [s['threat_label'] for s in samples]
    print(f"Test label distribution: Benign={targets.count(0)}, Malicious={targets.count(1)}")
    
    device = torch.device("cpu")
    v2_model_dir = "core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2"
    base_model_dir = "core/ai/models/Nazzoor_Models/distilroberta_nazzoor"
    
    # 1. Evaluate DistilRoBERTa V2
    print("\nLoading DistilRoBERTa V2 best model...")
    tokenizer_v2 = AutoTokenizer.from_pretrained(v2_model_dir)
    model_v2 = DistilRobertaMultiTaskSecurityClassifier(base_model_dir, num_categories=len(CATEGORIES)).to(device)
    
    best_weights_path = os.path.join(v2_model_dir, "best_model.pt")
    model_v2.load_state_dict(torch.load(best_weights_path, map_location=device))
    print(f"Loaded weights from {best_weights_path}")
    
    v2_probs, v2_preds, v2_cat_probs, v2_time = evaluate_v2_model(model_v2, tokenizer_v2, samples, device)
    v2_metrics = compute_full_metrics(targets, v2_preds, v2_probs)
    print("\n=== DistilRoBERTa V2 Test Metrics ===")
    for k, v in v2_metrics.items():
        print(f"  {k}: {v}")
        
    # 2. Evaluate Baseline Model on EXACT same test set
    base_probs, base_preds, base_time = evaluate_baseline_model(base_model_dir, samples, device)
    base_metrics = compute_full_metrics(targets, base_preds, base_probs)
    print("\n=== Baseline DistilRoBERTa Test Metrics ===")
    for k, v in base_metrics.items():
        print(f"  {k}: {v}")

    # 3. Category-level performance for V2
    print("\n--- Attack Category Breakdown (V2) ---")
    cat_metrics = {}
    for cat in CATEGORIES:
        cat_indices = [i for i, s in enumerate(samples) if cat in s.get('attack_categories', [])]
        if not cat_indices:
            continue
        cat_targets = [targets[i] for i in cat_indices]
        cat_preds = [v2_preds[i] for i in cat_indices]
        cat_correct = sum(1 for t, p in zip(cat_targets, cat_preds) if t == p)
        cat_recall = cat_correct / len(cat_indices)
        cat_metrics[cat] = {
            "total_samples": len(cat_indices),
            "recall": round(float(cat_recall), 4),
            "correct_detected": cat_correct
        }
        print(f"  Category: {cat:20s} | Samples: {len(cat_indices):4d} | Recall: {cat_recall*100:.2f}%")

    # 4. Method-level performance
    print("\n--- HTTP Method Breakdown (V2) ---")
    method_metrics = {}
    methods = sorted(list(set(s['http_metadata']['method'] for s in samples)))
    for m in methods:
        m_indices = [i for i, s in enumerate(samples) if s['http_metadata']['method'] == m]
        m_targets = [targets[i] for i in m_indices]
        m_preds = [v2_preds[i] for i in m_indices]
        m_acc = accuracy_score(m_targets, m_preds)
        method_metrics[m] = {
            "total_samples": len(m_indices),
            "accuracy": round(float(m_acc), 4)
        }
        print(f"  Method: {m:8s} | Samples: {len(m_indices):4d} | Accuracy: {m_acc*100:.2f}%")

    # 5. Hard Negatives Specific Performance
    hn_indices = [i for i, s in enumerate(samples) if s.get('source_id') == 'SRC-HARD-NEGATIVES']
    if hn_indices:
        hn_targets = [targets[i] for i in hn_indices]
        hn_preds_v2 = [v2_preds[i] for i in hn_indices]
        hn_preds_base = [base_preds[i] for i in hn_indices]
        
        hn_fp_v2 = sum(1 for p in hn_preds_v2 if p == 1)
        hn_fpr_v2 = hn_fp_v2 / len(hn_indices)
        
        hn_fp_base = sum(1 for p in hn_preds_base if p == 1)
        hn_fpr_base = hn_fp_base / len(hn_indices)
        
        hn_analysis = {
            "total_hard_negatives": len(hn_indices),
            "v2_fpr": round(float(hn_fpr_v2), 4),
            "v2_false_positives": hn_fp_v2,
            "baseline_fpr": round(float(hn_fpr_base), 4),
            "baseline_false_positives": hn_fp_base,
            "fpr_reduction": round(float(hn_fpr_base - hn_fpr_v2), 4)
        }
        print("\n--- Hard Negatives Specific Performance ---")
        print(f"  Total Hard Negatives in Test: {len(hn_indices)}")
        print(f"  DistilRoBERTa V2 FPR on Hard Negatives: {hn_fpr_v2*100:.2f}% ({hn_fp_v2}/{len(hn_indices)})")
        print(f"  Baseline Model FPR on Hard Negatives:  {hn_fpr_base*100:.2f}% ({hn_fp_base}/{len(hn_indices)})")
        print(f"  Net FPR Reduction on Deceptive Benign:  {((hn_fpr_base - hn_fpr_v2)/hn_fpr_base)*100:.2f}%")
    else:
        hn_analysis = {}

    # 6. Save full evaluation artifacts
    results_report = {
        "evaluation_timestamp": "2026-11-28T18:20:00Z",
        "dataset_evaluated": test_file,
        "total_test_samples": len(samples),
        "distilroberta_v2_metrics": v2_metrics,
        "baseline_model_metrics": base_metrics,
        "category_breakdown": cat_metrics,
        "method_breakdown": method_metrics,
        "hard_negatives_audit": hn_analysis,
        "speed_benchmark": {
            "v2_eval_time_seconds": round(v2_time, 2),
            "v2_throughput_samples_per_sec": round(len(samples) / v2_time, 2)
        }
    }
    
    out_eval_path = "data/distilroberta_20k/evaluation_results.json"
    with open(out_eval_path, 'w', encoding='utf-8') as f:
        json.dump(results_report, f, indent=2)
    print(f"\nSaved comprehensive evaluation report to {out_eval_path}")

if __name__ == '__main__':
    main()
