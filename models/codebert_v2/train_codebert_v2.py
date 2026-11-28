"""
BaseeraSec Phase 5.1 - CodeBERT Fine-Tuning & Evaluation Script
Implements:
1. Stratified, balanced sampling from train_v3.jsonl (isolated_parameter) preserving all rare attacks
2. Stratified validation on val_v3.jsonl
3. Class-weighted CrossEntropyLoss & AdamW optimization
4. Early stopping with best checkpoint tracking
5. Standalone checkpoint export to core/ai/models/Nazzoor_Models/codebert_nazzoor_v2/
6. Apple-to-apple comparative evaluation against original CodeBERT on the untouched 90-sample benchmark
"""
import os
import sys
import json
import time
import random
import shutil
import hashlib
from collections import defaultdict, Counter
from typing import List, Dict, Any, Tuple

import torch
from torch.utils.data import Dataset, DataLoader
from transformers import (
    AutoConfig,
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_linear_schedule_with_warmup
)
from safetensors.torch import save_file

# Set seeds for strict reproducibility
SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)
if torch.cuda.is_available():
    torch.cuda.manual_seed_all(SEED)

torch.set_num_threads(8)

# Paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TRAIN_DATA_PATH = os.path.join(BASE_DIR, "data", "lightgbm_v3", "splits", "train_v3.jsonl")
VAL_DATA_PATH = os.path.join(BASE_DIR, "data", "lightgbm_v3", "splits", "val_v3.jsonl")
BENCHMARK_PATH = os.path.join(BASE_DIR, "data", "codebert_evaluation", "codebert_benchmark_dataset.json")

ORIGINAL_MODEL_DIR = os.path.join(BASE_DIR, "core", "ai", "models", "Nazzoor_Models", "codebert_nazzoor")
NEW_MODEL_DIR = os.path.join(BASE_DIR, "core", "ai", "models", "Nazzoor_Models", "codebert_nazzoor_v2")
RUN_DIR = os.path.join(BASE_DIR, "models", "codebert_v2")

os.makedirs(NEW_MODEL_DIR, exist_ok=True)
os.makedirs(RUN_DIR, exist_ok=True)

# ----------------------------------------------------------------------
# 1. Dataset Loading and Stratified Sampling
# ----------------------------------------------------------------------
def load_and_stratify_training_data() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    print("[1/6] Loading and stratifying training data from train_v3.jsonl...")
    
    benign_by_bucket = defaultdict(list)
    sqli_by_bucket = defaultdict(list)
    rare_attacks = []
    
    with open(TRAIN_DATA_PATH, "r", encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            if d.get("input_track") != "isolated_parameter":
                continue
            
            lbl = d["label"]
            cat = d.get("attack_category", "unknown")
            grp = d.get("group_id", "")
            
            if lbl == 0:
                benign_by_bucket[grp].append(d)
            else:
                if cat == "sqli":
                    sqli_by_bucket[grp].append(d)
                else:
                    # Rare attacks: xss, path-traversal, cmdi
                    rare_attacks.append(d)
                    
    print(f"  Found {sum(len(v) for v in benign_by_bucket.values())} benign samples across {len(benign_by_bucket)} buckets.")
    print(f"  Found {sum(len(v) for v in sqli_by_bucket.values())} SQLi samples across {len(sqli_by_bucket)} buckets.")
    print(f"  Found {len(rare_attacks)} rare attack samples (XSS, Path Traversal, CMDi).")
    
    # Sampling strategy:
    # 1. Keep 100% of all rare attacks (no duplication)
    selected_samples = list(rare_attacks)
    
    # 2. Sample 30 samples per SQLi bucket (up to 1,500 samples)
    sampled_sqli = []
    for grp, items in sqli_by_bucket.items():
        sample_k = min(30, len(items))
        sampled_sqli.extend(random.sample(items, sample_k))
    selected_samples.extend(sampled_sqli)
    
    # 3. Sample 50 samples per Benign bucket (up to 2,500 samples)
    sampled_benign = []
    for grp, items in benign_by_bucket.items():
        sample_k = min(50, len(items))
        sampled_benign.extend(random.sample(items, sample_k))
    selected_samples.extend(sampled_benign)
    
    random.shuffle(selected_samples)
    
    train_cats = Counter(s.get("attack_category", "unknown") for s in selected_samples)
    train_labels = Counter(s["label"] for s in selected_samples)
    print(f"  -> Total Stratified Train Samples: {len(selected_samples)}")
    print(f"     Labels: {dict(train_labels)} (0=Benign: {train_labels[0]}, 1=Malicious: {train_labels[1]})")
    print(f"     Categories: {dict(train_cats)}")
    
    # Prepare Validation Set (from val_v3.jsonl, isolated_parameter)
    print("\n[2/6] Loading validation data from val_v3.jsonl...")
    val_benign = []
    val_malicious = []
    with open(VAL_DATA_PATH, "r", encoding="utf-8") as f:
        for line in f:
            d = json.loads(line)
            if d.get("input_track") != "isolated_parameter":
                continue
            if d["label"] == 0:
                val_benign.append(d)
            else:
                val_malicious.append(d)
                
    # Sample balanced validation subset (500 benign, 500 malicious)
    k_val_ben = min(500, len(val_benign))
    k_val_mal = min(500, len(val_malicious))
    val_samples = random.sample(val_benign, k_val_ben) + random.sample(val_malicious, k_val_mal)
    random.shuffle(val_samples)
    
    val_cats = Counter(s.get("attack_category", "unknown") for s in val_samples)
    val_labels = Counter(s["label"] for s in val_samples)
    print(f"  -> Total Stratified Val Samples: {len(val_samples)}")
    print(f"     Labels: {dict(val_labels)}")
    print(f"     Categories: {dict(val_cats)}")
    
    stats = {
        "train_total": len(selected_samples),
        "train_labels": dict(train_labels),
        "train_categories": dict(train_cats),
        "val_total": len(val_samples),
        "val_labels": dict(val_labels),
        "val_categories": dict(val_cats),
    }
    
    return selected_samples, val_samples, stats

# ----------------------------------------------------------------------
# 2. PyTorch Dataset & DataLoader
# ----------------------------------------------------------------------
class ParamDataset(Dataset):
    def __init__(self, data: List[Dict[str, Any]], tokenizer, max_length: int = 128):
        self.texts = [d["content"] for d in data]
        self.labels = [int(d["label"]) for d in data]
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self):
        return len(self.texts)

    def __getitem__(self, idx):
        return self.texts[idx], self.labels[idx]

def make_collate_fn(tokenizer, max_length: int = 128):
    def collate_fn(batch):
        texts, labels = zip(*batch)
        enc = tokenizer(
            list(texts),
            padding=True,
            truncation=True,
            max_length=max_length,
            return_tensors="pt"
        )
        enc["labels"] = torch.tensor(labels, dtype=torch.long)
        return enc
    return collate_fn

# ----------------------------------------------------------------------
# 3. Model Fine-Tuning Execution
# ----------------------------------------------------------------------
def compute_metrics(y_true: List[int], y_pred: List[int]) -> Dict[str, float]:
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 1)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 0)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 0 and yp == 1)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt == 1 and yp == 0)
    total = len(y_true)

    acc = (tp + tn) / total if total > 0 else 0.0
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "accuracy": round(acc, 4),
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "fpr": round(fpr, 4),
        "tp": tp, "tn": tn, "fp": fp, "fn": fn
    }

def evaluate_on_dataset(model, dataloader) -> Tuple[float, Dict[str, float]]:
    model.eval()
    total_loss = 0.0
    y_true = []
    y_pred = []
    criterion = torch.nn.CrossEntropyLoss()

    with torch.no_grad():
        for batch in dataloader:
            labels = batch["labels"]
            input_ids = batch["input_ids"]
            attention_mask = batch["attention_mask"]
            outputs = model(input_ids=input_ids, attention_mask=attention_mask)
            logits = outputs.logits
            loss = criterion(logits, labels)
            total_loss += loss.item() * len(labels)
            preds = torch.argmax(logits, dim=-1).tolist()
            y_pred.extend(preds)
            y_true.extend(labels.tolist())

    avg_loss = total_loss / len(y_true) if y_true else 0.0
    metrics = compute_metrics(y_true, y_pred)
    return avg_loss, metrics

def train_codebert(train_samples: List[Dict[str, Any]], val_samples: List[Dict[str, Any]]):
    print("\n[3/6] Initializing CodeBERT fine-tuning pipeline...")
    tokenizer = AutoTokenizer.from_pretrained(ORIGINAL_MODEL_DIR, local_files_only=True)
    config = AutoConfig.from_pretrained(ORIGINAL_MODEL_DIR, local_files_only=True)
    config.id2label = {0: "BENIGN", 1: "MALICIOUS"}
    config.label2id = {"BENIGN": 0, "MALICIOUS": 1}
    
    model = AutoModelForSequenceClassification.from_pretrained(
        ORIGINAL_MODEL_DIR,
        config=config,
        local_files_only=True
    )
    
    # Class weights calculation
    train_labels = [s["label"] for s in train_samples]
    count_0 = sum(1 for l in train_labels if l == 0)
    count_1 = sum(1 for l in train_labels if l == 1)
    # Balanced loss weighting: N / (2 * count_c)
    w0 = len(train_labels) / (2.0 * count_0)
    w1 = len(train_labels) / (2.0 * count_1)
    class_weights = torch.tensor([w0, w1], dtype=torch.float32)
    print(f"  Class counts: 0={count_0}, 1={count_1}")
    print(f"  Class weights for CrossEntropyLoss: [w0={w0:.4f}, w1={w1:.4f}]")
    criterion = torch.nn.CrossEntropyLoss(weight=class_weights)

    # DataLoaders
    batch_size = 32
    max_length = 128
    collate_fn = make_collate_fn(tokenizer, max_length=max_length)
    
    train_ds = ParamDataset(train_samples, tokenizer, max_length=max_length)
    val_ds = ParamDataset(val_samples, tokenizer, max_length=max_length)
    
    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, collate_fn=collate_fn)
    val_loader = DataLoader(val_ds, batch_size=batch_size, shuffle=False, collate_fn=collate_fn)

    # Optimizer & Scheduler
    epochs = 3
    lr = 2e-5
    weight_decay = 0.01
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=weight_decay)
    total_steps = len(train_loader) * epochs
    warmup_steps = int(0.1 * total_steps)
    scheduler = get_linear_schedule_with_warmup(optimizer, num_warmup_steps=warmup_steps, num_training_steps=total_steps)

    print(f"\n  Hyperparameters:")
    print(f"    Epochs: {epochs}")
    print(f"    Batch Size: {batch_size}")
    print(f"    Max Length: {max_length}")
    print(f"    Learning Rate: {lr}")
    print(f"    Weight Decay: {weight_decay}")
    print(f"    Total Steps: {total_steps} (Warmup: {warmup_steps})")
    print(f"    Optimizer: AdamW")

    history = []
    best_val_f1 = -1.0
    best_weights = None
    patience = 2
    no_improve = 0

    print("\n[4/6] Starting Training on CPU (8 threads)...")
    for epoch in range(1, epochs + 1):
        model.train()
        train_loss = 0.0
        t0 = time.perf_counter()

        for step, batch in enumerate(train_loader, 1):
            optimizer.zero_grad()
            input_ids = batch["input_ids"]
            attention_mask = batch["attention_mask"]
            labels = batch["labels"]

            outputs = model(input_ids=input_ids, attention_mask=attention_mask)
            loss = criterion(outputs.logits, labels)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.0)
            optimizer.step()
            scheduler.step()

            train_loss += loss.item() * len(labels)
            if step % 30 == 0 or step == len(train_loader):
                elapsed = time.perf_counter() - t0
                print(f"  Epoch {epoch}/{epochs} | Step {step:3d}/{len(train_loader)} | Loss: {loss.item():.4f} | Elapsed: {elapsed:.1f}s")

        epoch_time = time.perf_counter() - t0
        avg_train_loss = train_loss / len(train_samples)
        
        # Validation
        val_loss, val_metrics = evaluate_on_dataset(model, val_loader)
        
        epoch_record = {
            "epoch": epoch,
            "train_loss": round(avg_train_loss, 4),
            "val_loss": round(val_loss, 4),
            "val_accuracy": val_metrics["accuracy"],
            "val_precision": val_metrics["precision"],
            "val_recall": val_metrics["recall"],
            "val_f1": val_metrics["f1"],
            "val_fpr": val_metrics["fpr"],
            "epoch_duration_sec": round(epoch_time, 2)
        }
        history.append(epoch_record)
        
        print(f"--> Epoch {epoch} Complete ({epoch_time:.1f}s):")
        print(f"    Train Loss: {avg_train_loss:.4f} | Val Loss: {val_loss:.4f}")
        print(f"    Val Acc: {val_metrics['accuracy']*100:.2f}% | Val Rec: {val_metrics['recall']*100:.2f}% | Val F1: {val_metrics['f1']:.4f} | Val FPR: {val_metrics['fpr']*100:.2f}%")

        if val_metrics["f1"] > best_val_f1:
            best_val_f1 = val_metrics["f1"]
            best_weights = {k: v.cpu().clone() for k, v in model.state_dict().items()}
            no_improve = 0
            print(f"    [*] New Best Validation F1: {best_val_f1:.4f} - checkpoint saved in memory.")
        else:
            no_improve += 1
            if no_improve >= patience:
                print(f"    [!] Early stopping triggered at epoch {epoch}.")
                break

    # Load best weights
    model.load_state_dict(best_weights)

    # ------------------------------------------------------------------
    # 4. Save Fine-Tuned Checkpoint to codebert_nazzoor_v2
    # ------------------------------------------------------------------
    print(f"\n[5/6] Exporting new checkpoint to {NEW_MODEL_DIR}...")
    weights_path = os.path.join(NEW_MODEL_DIR, "model.safetensors")
    save_file(best_weights, weights_path)
    
    # Save config
    config.save_pretrained(NEW_MODEL_DIR)
    # Save tokenizer
    tokenizer.save_pretrained(NEW_MODEL_DIR)

    # Calculate SHA-256
    sha256 = hashlib.sha256()
    with open(weights_path, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)
    weights_hash = sha256.hexdigest()
    weights_size = os.path.getsize(weights_path)
    print(f"  Exported model.safetensors ({weights_size:,} bytes, SHA-256: {weights_hash})")

    metadata = {
        "model_name": "CodeBERT Nazzoor v2 (Fine-Tuned)",
        "base_model": "microsoft/codebert-base",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "architecture": "RobertaForSequenceClassification (12 layers, 12 heads, 768 hidden)",
        "num_labels": 2,
        "id2label": {"0": "BENIGN", "1": "MALICIOUS"},
        "training_dataset": "data/lightgbm_v3/splits/train_v3.jsonl (isolated_parameter stratified)",
        "training_samples": len(train_samples),
        "validation_samples": len(val_samples),
        "best_val_f1": best_val_f1,
        "weights_sha256": weights_hash,
        "hyperparameters": {
            "seed": SEED,
            "epochs_trained": len(history),
            "batch_size": batch_size,
            "learning_rate": lr,
            "weight_decay": weight_decay,
            "max_length": max_length,
            "class_weights": [round(w0, 4), round(w1, 4)]
        },
        "history": history
    }
    with open(os.path.join(NEW_MODEL_DIR, "model_metadata.json"), "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    return model, tokenizer, metadata, history

# ----------------------------------------------------------------------
# 5. Comparative Evaluation on 90-Sample Benchmark
# ----------------------------------------------------------------------
def run_benchmark_evaluation(model_v2, tokenizer_v2):
    print("\n[6/6] Running Apple-to-Apple Comparative Evaluation on 90-Sample Benchmark...")
    with open(BENCHMARK_PATH, "r", encoding="utf-8") as f:
        benchmark_samples = json.load(f)

    # Load original baseline model
    orig_config = AutoConfig.from_pretrained(ORIGINAL_MODEL_DIR, local_files_only=True)
    orig_tokenizer = AutoTokenizer.from_pretrained(ORIGINAL_MODEL_DIR, local_files_only=True)
    orig_model = AutoModelForSequenceClassification.from_pretrained(ORIGINAL_MODEL_DIR, local_files_only=True)
    orig_model.eval()

    model_v2.eval()

    def eval_model(model_obj, tok_obj):
        y_true = []
        y_pred = []
        latencies = []
        per_sample = []

        for s in benchmark_samples:
            txt = s["content"]
            yt = s["label"]
            t0 = time.perf_counter()
            inputs = tok_obj(txt, return_tensors="pt", truncation=True, max_length=512)
            with torch.no_grad():
                logits = model_obj(**inputs).logits[0]
                probs = torch.softmax(logits, dim=-1).tolist()
                yp = int(torch.argmax(logits).item())
            lat = (time.perf_counter() - t0) * 1000
            latencies.append(lat)

            y_true.append(yt)
            y_pred.append(yp)
            per_sample.append({
                "id": s["id"],
                "modality": s["modality"],
                "category": s.get("category", "unknown"),
                "ground_truth": yt,
                "pred": yp,
                "prob_0": round(probs[0], 4),
                "prob_1": round(probs[1], 4),
                "latency_ms": round(lat, 2)
            })

        overall = compute_metrics(y_true, y_pred)
        overall["avg_latency_ms"] = round(sum(latencies) / len(latencies), 2)

        # Injection Payloads breakdown
        inj_items = [item for item in per_sample if item["modality"] == "injection_payload"]
        inj_metrics = compute_metrics([it["ground_truth"] for it in inj_items], [it["pred"] for it in inj_items])

        # Source Code breakdown
        code_items = [item for item in per_sample if item["modality"] == "source_code"]
        code_metrics = compute_metrics([it["ground_truth"] for it in code_items], [it["pred"] for it in code_items])

        # Per Category Recall for Injection Payloads
        cat_recalls = {}
        cats = sorted(list(set(it["category"] for it in per_sample if it["ground_truth"] == 1)))
        for c in cats:
            sub = [it for it in per_sample if it["category"] == c and it["ground_truth"] == 1]
            det = sum(1 for it in sub if it["pred"] == 1)
            cat_recalls[c] = {
                "total": len(sub),
                "detected": det,
                "recall": round(det / len(sub), 4) if sub else 0.0
            }

        return {
            "overall": overall,
            "injection_payloads": inj_metrics,
            "source_code": code_metrics,
            "category_recalls": cat_recalls,
            "per_sample": per_sample
        }

    orig_results = eval_model(orig_model, orig_tokenizer)
    v2_results = eval_model(model_v2, tokenizer_v2)

    comparison = {
        "benchmark_file": BENCHMARK_PATH,
        "sample_count": len(benchmark_samples),
        "original_baseline": orig_results,
        "codebert_v2": v2_results
    }

    comp_file = os.path.join(RUN_DIR, "evaluation_comparison.json")
    with open(comp_file, "w", encoding="utf-8") as f:
        json.dump(comparison, f, indent=2)

    # Print comparative tables
    print("\n" + "=" * 80)
    print("COMPARATIVE EVALUATION RESULTS (90-Sample Benchmark)")
    print("=" * 80)
    print(f"{'Metric':<25} | {'Original CodeBERT':<20} | {'CodeBERT v2 (Fine-Tuned)':<25} | {'Diff':<10}")
    print("-" * 80)

    for m_key, m_name in [
        ("accuracy", "Overall Accuracy"),
        ("precision", "Overall Precision"),
        ("recall", "Overall Recall"),
        ("f1", "Overall F1-Score"),
        ("fpr", "Overall FPR"),
    ]:
        v_orig = orig_results["overall"][m_key] * 100
        v_new = v2_results["overall"][m_key] * 100
        diff = v_new - v_orig
        sign = "+" if diff > 0 else ""
        print(f"{m_name:<25} | {v_orig:<19.2f}% | {v_new:<24.2f}% | {sign}{diff:.2f}%")

    print("\n--- Injection Payloads Modality (50 samples: 25 Benign, 25 Malicious) ---")
    for m_key, m_name in [
        ("accuracy", "Payload Accuracy"),
        ("precision", "Payload Precision"),
        ("recall", "Payload Recall"),
        ("f1", "Payload F1-Score"),
        ("fpr", "Payload FPR"),
    ]:
        v_orig = orig_results["injection_payloads"][m_key] * 100
        v_new = v2_results["injection_payloads"][m_key] * 100
        diff = v_new - v_orig
        sign = "+" if diff > 0 else ""
        print(f"{m_name:<25} | {v_orig:<19.2f}% | {v_new:<24.2f}% | {sign}{diff:.2f}%")

    print("\n--- Per-Category Malicious Recall Comparison ---")
    print(f"{'Attack Category':<20} | {'Total':<6} | {'Original Recall':<18} | {'CodeBERT v2 Recall':<20} | {'Diff':<10}")
    print("-" * 80)
    all_cats = sorted(list(set(list(orig_results["category_recalls"].keys()) + list(v2_results["category_recalls"].keys()))))
    for c in all_cats:
        tot = orig_results["category_recalls"].get(c, {}).get("total", 0)
        rec_orig = orig_results["category_recalls"].get(c, {}).get("recall", 0.0) * 100
        rec_new = v2_results["category_recalls"].get(c, {}).get("recall", 0.0) * 100
        diff = rec_new - rec_orig
        sign = "+" if diff > 0 else ""
        print(f"{c:<20} | {tot:<6} | {rec_orig:<17.1f}% | {rec_new:<19.1f}% | {sign}{diff:.1f}%")

    return comparison

def main():
    print("=" * 80)
    print("BASEERASEC PHASE 5.1 — CODEBERT FINE-TUNING PIPELINE")
    print("=" * 80)

    train_samples, val_samples, stats = load_and_stratify_training_data()
    
    # Save training manifests for audit
    with open(os.path.join(RUN_DIR, "train_stratified_manifest.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2)

    model_v2, tokenizer_v2, metadata, history = train_codebert(train_samples, val_samples)
    
    comp_results = run_benchmark_evaluation(model_v2, tokenizer_v2)
    print("\n[✓] Pipeline execution finished successfully.")

if __name__ == "__main__":
    main()
