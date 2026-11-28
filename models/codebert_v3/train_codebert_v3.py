"""
BaseeraSec Phase 5.3 - CodeBERT v3 Hard-Negative Fine-Tuning & 3-Way Comparative Evaluation
Implements:
1. Gate 2 dataset construction: previous V2 training set (3,569) + validated hard negatives (488) = 4,057 samples
2. Gate 3 fine-tuning from CodeBERT v2 checkpoint
3. Export to core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/
4. Gate 4 3-way evaluation (Original vs V2 vs V3) on the pristine 120-sample independent benchmark
"""
import os
import sys
import json
import time
import random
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

SEED = 42
random.seed(SEED)
torch.manual_seed(SEED)
if torch.cuda.is_available():
    torch.cuda.manual_seed_all(SEED)

torch.set_num_threads(8)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TRAIN_DATA_PATH = os.path.join(BASE_DIR, "data", "lightgbm_v3", "splits", "train_v3.jsonl")
VAL_DATA_PATH = os.path.join(BASE_DIR, "data", "lightgbm_v3", "splits", "val_v3.jsonl")
HARD_NEG_PATH = os.path.join(BASE_DIR, "data", "hard_negatives", "codebert_targeted_hard_negatives_validated.json")
PRISTINE_BENCH_PATH = os.path.join(BASE_DIR, "data", "codebert_evaluation", "codebert_pristine_eval_benchmark.json")
LEGACY_BENCH_PATH = os.path.join(BASE_DIR, "data", "codebert_evaluation", "codebert_benchmark_dataset.json")

ORIGINAL_MODEL_DIR = os.path.join(BASE_DIR, "core", "ai", "models", "Nazzoor_Models", "codebert_nazzoor")
V2_MODEL_DIR = os.path.join(BASE_DIR, "core", "ai", "models", "Nazzoor_Models", "codebert_nazzoor_v2")
V3_MODEL_DIR = os.path.join(BASE_DIR, "core", "ai", "models", "Nazzoor_Models", "codebert_nazzoor_v3")
RUN_DIR = os.path.join(BASE_DIR, "models", "codebert_v3")

os.makedirs(V3_MODEL_DIR, exist_ok=True)
os.makedirs(RUN_DIR, exist_ok=True)

# ----------------------------------------------------------------------
# 1. Gate 2 Dataset Assembly
# ----------------------------------------------------------------------
def assemble_v3_training_data() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    print("[Gate 2] Assembling training dataset (V2 Base + Validated Hard Negatives)...")
    
    # 1. Reconstruct V2 stratified training samples exactly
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
                    rare_attacks.append(d)
                    
    v2_base_samples = list(rare_attacks)
    for grp, items in sqli_by_bucket.items():
        sample_k = min(30, len(items))
        v2_base_samples.extend(random.sample(items, sample_k))
    for grp, items in benign_by_bucket.items():
        sample_k = min(50, len(items))
        v2_base_samples.extend(random.sample(items, sample_k))
        
    print(f"  Loaded V2 base samples: {len(v2_base_samples)} (Benign: {sum(1 for s in v2_base_samples if s['label']==0)}, Malicious: {sum(1 for s in v2_base_samples if s['label']==1)})")
    
    # 2. Add Gate 1 validated hard negatives
    with open(HARD_NEG_PATH, "r", encoding="utf-8") as f:
        hard_negatives = json.load(f)
    print(f"  Loaded validated hard negatives: {len(hard_negatives)} samples.")
    
    # Standardize content field
    combined_train = list(v2_base_samples)
    for hn in hard_negatives:
        combined_train.append({
            "sample_id": hn["id"],
            "input_track": "hard_negative_benign",
            "source": "targeted_hard_negatives",
            "content": hn["content"],
            "label": 0,
            "label_semantic": "benign",
            "attack_category": hn.get("hard_negative_type", "benign_hard_negative"),
            "group_id": f"hn_{hn['id']}"
        })
        
    random.shuffle(combined_train)
    
    train_labels = Counter(s["label"] for s in combined_train)
    train_cats = Counter(s.get("attack_category", "unknown") for s in combined_train)
    print(f"  -> Total V3 Training Samples: {len(combined_train)}")
    print(f"     Labels: {dict(train_labels)} (Benign: {train_labels[0]}, Malicious: {train_labels[1]})")
    print(f"     Categories: {dict(train_cats)}")
    
    # Save training dataset to disk
    v3_train_path = os.path.join(RUN_DIR, "codebert_v3_train_dataset.json")
    with open(v3_train_path, "w", encoding="utf-8") as f:
        json.dump(combined_train, f, indent=2, ensure_ascii=False)
        
    # SHA-256 of training dataset
    h = hashlib.sha256()
    with open(v3_train_path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    train_hash = h.hexdigest()
    print(f"  Saved V3 training dataset to {v3_train_path} (SHA-256: {train_hash})")
    
    # Validation dataset (val_v3 balanced subset)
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
                
    k_val_ben = min(500, len(val_benign))
    k_val_mal = min(500, len(val_malicious))
    val_samples = random.sample(val_benign, k_val_ben) + random.sample(val_malicious, k_val_mal)
    random.shuffle(val_samples)
    
    stats = {
        "train_total": len(combined_train),
        "train_labels": dict(train_labels),
        "train_categories": dict(train_cats),
        "train_file": v3_train_path,
        "train_sha256": train_hash,
        "val_total": len(val_samples)
    }
    
    return combined_train, val_samples, stats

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

# ----------------------------------------------------------------------
# 3. Gate 3 Fine-Tuning Execution
# ----------------------------------------------------------------------
def train_codebert_v3(train_samples: List[Dict[str, Any]], val_samples: List[Dict[str, Any]]):
    print("\n[Gate 3] Initializing CodeBERT v3 Fine-Tuning from CodeBERT v2 checkpoint...")
    tokenizer = AutoTokenizer.from_pretrained(V2_MODEL_DIR, local_files_only=True)
    config = AutoConfig.from_pretrained(V2_MODEL_DIR, local_files_only=True)
    config.id2label = {0: "BENIGN", 1: "MALICIOUS"}
    config.label2id = {"BENIGN": 0, "MALICIOUS": 1}

    model = AutoModelForSequenceClassification.from_pretrained(
        V2_MODEL_DIR,
        config=config,
        local_files_only=True
    )

    # Class weights: 2,238 benign, 1,819 malicious
    count_0 = sum(1 for s in train_samples if s["label"] == 0)
    count_1 = sum(1 for s in train_samples if s["label"] == 1)
    total_n = len(train_samples)
    w0 = total_n / (2.0 * count_0)
    w1 = total_n / (2.0 * count_1)
    class_weights = torch.tensor([w0, w1], dtype=torch.float32)
    print(f"  Class counts: Benign={count_0}, Malicious={count_1}")
    print(f"  Calibrated Class Weights: [w0={w0:.4f}, w1={w1:.4f}]")
    criterion = torch.nn.CrossEntropyLoss(weight=class_weights)

    batch_size = 32
    max_length = 128
    collate_fn = make_collate_fn(tokenizer, max_length=max_length)

    train_ds = ParamDataset(train_samples, tokenizer, max_length=max_length)
    val_ds = ParamDataset(val_samples, tokenizer, max_length=max_length)

    train_loader = DataLoader(train_ds, batch_size=batch_size, shuffle=True, collate_fn=collate_fn)
    val_loader = DataLoader(val_ds, batch_size=batch_size, shuffle=False, collate_fn=collate_fn)

    # Hyperparameters for gentle hard-negative adaptation
    epochs = 3
    lr = 1.2e-5  # slightly gentler than v2
    weight_decay = 0.01
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=weight_decay)
    total_steps = len(train_loader) * epochs
    warmup_steps = int(0.1 * total_steps)
    scheduler = get_linear_schedule_with_warmup(optimizer, num_warmup_steps=warmup_steps, num_training_steps=total_steps)

    print(f"\n  Hyperparameters:")
    print(f"    Base Checkpoint: {V2_MODEL_DIR}")
    print(f"    Epochs: {epochs}")
    print(f"    Batch Size: {batch_size}")
    print(f"    Max Length: {max_length}")
    print(f"    Learning Rate: {lr}")
    print(f"    Weight Decay: {weight_decay}")
    print(f"    Total Steps: {total_steps} (Warmup: {warmup_steps})")

    history = []
    best_val_f1 = -1.0
    best_weights = None

    print("\n[Gate 3] Starting Training on CPU (8 threads)...")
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

        if val_metrics["f1"] >= best_val_f1:
            best_val_f1 = val_metrics["f1"]
            best_weights = {k: v.cpu().clone() for k, v in model.state_dict().items()}
            print(f"    [*] Best Validation Checkpoint updated in memory (F1: {best_val_f1:.4f}).")

    model.load_state_dict(best_weights)

    # Export Checkpoint
    print(f"\n[Export] Saving CodeBERT v3 checkpoint to {V3_MODEL_DIR}...")
    weights_path = os.path.join(V3_MODEL_DIR, "model.safetensors")
    save_file(best_weights, weights_path)
    config.save_pretrained(V3_MODEL_DIR)
    tokenizer.save_pretrained(V3_MODEL_DIR)

    sha256 = hashlib.sha256()
    with open(weights_path, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)
    weights_hash = sha256.hexdigest()
    weights_size = os.path.getsize(weights_path)
    print(f"  Exported model.safetensors ({weights_size:,} bytes, SHA-256: {weights_hash})")

    metadata = {
        "model_name": "CodeBERT Nazzoor v3 (Hard-Negative Fine-Tuned)",
        "base_model": "core/ai/models/Nazzoor_Models/codebert_nazzoor_v2",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "architecture": "RobertaForSequenceClassification (12 layers, 12 heads, 768 hidden)",
        "num_labels": 2,
        "id2label": {"0": "BENIGN", "1": "MALICIOUS"},
        "training_dataset": "models/codebert_v3/codebert_v3_train_dataset.json",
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
    with open(os.path.join(V3_MODEL_DIR, "model_metadata.json"), "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    return model, tokenizer, metadata

# ----------------------------------------------------------------------
# 4. Gate 4 3-Way Comparative Evaluation
# ----------------------------------------------------------------------
def run_three_way_evaluation(model_v3, tokenizer_v3):
    print("\n[Gate 4] Executing 3-Way Comparative Evaluation (Original vs V2 vs V3)...")
    
    # 1. Load Pristine 120-Sample Benchmark
    with open(PRISTINE_BENCH_PATH, "r", encoding="utf-8") as f:
        pristine_samples = json.load(f)
        
    # 2. Load Legacy 90-Sample Benchmark for Historical Contrast
    with open(LEGACY_BENCH_PATH, "r", encoding="utf-8") as f:
        legacy_samples = json.load(f)

    # Models to compare
    models_to_test = {
        "original_codebert": (ORIGINAL_MODEL_DIR, None, None),
        "codebert_v2": (V2_MODEL_DIR, None, None),
        "codebert_v3": (V3_MODEL_DIR, model_v3, tokenizer_v3)
    }

    eval_results = {}

    for name, (path, loaded_m, loaded_tok) in models_to_test.items():
        print(f"  Evaluating {name}...")
        if loaded_m is None:
            tok = AutoTokenizer.from_pretrained(path, local_files_only=True)
            mod = AutoModelForSequenceClassification.from_pretrained(path, local_files_only=True)
        else:
            mod = loaded_m
            tok = loaded_tok
        mod.eval()

        def evaluate_benchmark(samples: List[Dict[str, Any]]):
            y_true = []
            y_pred = []
            per_sample = []

            for s in samples:
                txt = s["content"]
                yt = s["label"]
                inputs = tok(txt, return_tensors="pt", truncation=True, max_length=128)
                with torch.no_grad():
                    logits = mod(**inputs).logits[0]
                    probs = torch.softmax(logits, dim=-1).tolist()
                    yp = int(torch.argmax(logits).item())
                y_true.append(yt)
                y_pred.append(yp)
                per_sample.append({
                    "id": s["id"],
                    "modality": s.get("modality", "unknown"),
                    "category": s.get("category", "unknown"),
                    "ground_truth": yt,
                    "pred": yp,
                    "prob_1": round(probs[1], 4)
                })

            overall = compute_metrics(y_true, y_pred)
            
            # Modality Breakdown
            modalities = sorted(list(set(s.get("modality", "unknown") for s in samples)))
            mod_metrics = {}
            for m in modalities:
                sub = [item for item in per_sample if item["modality"] == m]
                mod_metrics[m] = compute_metrics([it["ground_truth"] for it in sub], [it["pred"] for it in sub])

            # Category Recall for Malicious
            cat_recalls = {}
            cats = sorted(list(set(s.get("category", "unknown") for s in samples if s["label"] == 1)))
            for c in cats:
                sub = [item for item in per_sample if item["category"] == c and item["ground_truth"] == 1]
                det = sum(1 for it in sub if it["pred"] == 1)
                cat_recalls[c] = {
                    "total": len(sub),
                    "detected": det,
                    "recall": round(det / len(sub), 4) if sub else 0.0
                }

            return {
                "overall": overall,
                "modality_breakdown": mod_metrics,
                "category_recalls": cat_recalls,
                "per_sample": per_sample
            }

        eval_results[name] = {
            "pristine_120_benchmark": evaluate_benchmark(pristine_samples),
            "legacy_90_benchmark": evaluate_benchmark(legacy_samples)
        }

    # Save full results
    res_path = os.path.join(RUN_DIR, "three_way_evaluation_comparison.json")
    with open(res_path, "w", encoding="utf-8") as f:
        json.dump(eval_results, f, indent=2)
    print(f"  Saved 3-way evaluation results to {res_path}")

    # Print Summary Tables for Pristine Benchmark
    print("\n" + "=" * 95)
    print("GATE 4 INDEPENDENT EVALUATION: PRISTINE 120-SAMPLE BENCHMARK (0% OVERLAP)")
    print("=" * 95)
    print(f"{'Model Checkpoint':<22} | {'Acc (%)':<8} | {'Prec (%)':<9} | {'Rec (%)':<8} | {'FPR (%)':<8} | {'F1':<7} | {'[TN, FP, FN, TP]'}")
    print("-" * 95)

    for name in ["original_codebert", "codebert_v2", "codebert_v3"]:
        m = eval_results[name]["pristine_120_benchmark"]["overall"]
        cm_str = f"[{m['tn']}, {m['fp']}, {m['fn']}, {m['tp']}]"
        print(f"{name:<22} | {m['accuracy']*100:<8.2f} | {m['precision']*100:<9.2f} | {m['recall']*100:<8.2f} | {m['fpr']*100:<8.2f} | {m['f1']:<7.4f} | {cm_str}")

    print("\n--- Modality Breakdown on Pristine Benchmark ---")
    for name in ["original_codebert", "codebert_v2", "codebert_v3"]:
        print(f"[*] {name}:")
        mods = eval_results[name]["pristine_120_benchmark"]["modality_breakdown"]
        for mod_name, mm in mods.items():
            print(f"    - {mod_name:<20}: Acc={mm['accuracy']*100:5.1f}% | Rec={mm['recall']*100:5.1f}% | FPR={mm['fpr']*100:5.1f}% | F1={mm['f1']:.4f}")

    print("\n--- Per-Attack-Category Recall on Pristine Benchmark (15 samples each) ---")
    print(f"{'Attack Category':<18} | {'Original Recall':<18} | {'CodeBERT v2 Recall':<20} | {'CodeBERT v3 Recall':<20}")
    print("-" * 82)
    for cat in ["sqli", "xss", "cmdi", "path_traversal"]:
        r_orig = eval_results["original_codebert"]["pristine_120_benchmark"]["category_recalls"].get(cat, {}).get("recall", 0.0) * 100
        r_v2 = eval_results["codebert_v2"]["pristine_120_benchmark"]["category_recalls"].get(cat, {}).get("recall", 0.0) * 100
        r_v3 = eval_results["codebert_v3"]["pristine_120_benchmark"]["category_recalls"].get(cat, {}).get("recall", 0.0) * 100
        print(f"{cat:<18} | {r_orig:<17.1f}% | {r_v2:<19.1f}% | {r_v3:<19.1f}%")

    return eval_results

def main():
    print("=" * 80)
    print("BASEERASEC PHASE 5.3 — CODEBERT V3 HARD-NEGATIVE PIPELINE")
    print("=" * 80)

    train_samples, val_samples, stats = assemble_v3_training_data()
    model_v3, tokenizer_v3, metadata = train_codebert_v3(train_samples, val_samples)
    eval_results = run_three_way_evaluation(model_v3, tokenizer_v3)
    print("\n[✓] Phase 5.3 Pipeline Completed Successfully.")

if __name__ == "__main__":
    main()
