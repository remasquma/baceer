"""
Phase 4.2: LightGBM Model Retraining, Validation, and Independent Evaluation Script
Strict adherence to data splitting, threshold selection on validation data, and frozen evaluation.
"""
import os
import sys
import json
import time
import hashlib
import joblib
import numpy as np
import sklearn
import lightgbm as lgb
from sklearn.pipeline import FeatureUnion
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, roc_auc_score, balanced_accuracy_score
)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROCESSED_DIR = os.path.join(BASE_DIR, "datasets", "phase_4_2_lightgbm_processed")
OUTPUT_MODEL_DIR = os.path.join(BASE_DIR, "models", "lightgbm_v2")
os.makedirs(OUTPUT_MODEL_DIR, exist_ok=True)

def sha256_file(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()

def load_jsonl(filepath: str):
    records = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                records.append(json.loads(line.strip()))
    return records

def compute_detailed_metrics(y_true, y_probs, threshold=0.5):
    y_pred = (np.array(y_probs) >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    bal_acc = balanced_accuracy_score(y_true, y_pred)
    spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr = fp / (tn + fp) if (tn + fp) > 0 else 0.0
    
    try:
        auc = roc_auc_score(y_true, y_probs)
    except Exception:
        auc = None
        
    return {
        "threshold": round(threshold, 4),
        "total_samples": len(y_true),
        "TP": int(tp), "TN": int(tn), "FP": int(fp), "FN": int(fn),
        "accuracy": round(float(acc), 4),
        "precision": round(float(prec), 4),
        "recall": round(float(rec), 4),
        "specificity": round(float(spec), 4),
        "false_positive_rate": round(float(fpr), 4),
        "f1_score": round(float(f1), 4),
        "balanced_accuracy": round(float(bal_acc), 4),
        "roc_auc": round(float(auc), 4) if auc is not None else None,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]]
    }

def main():
    print("=== Step 1: Loading Processed Datasets ===")
    train_records = load_jsonl(os.path.join(PROCESSED_DIR, "train.jsonl"))
    val_records = load_jsonl(os.path.join(PROCESSED_DIR, "val.jsonl"))
    test_records = load_jsonl(os.path.join(PROCESSED_DIR, "internal_test.jsonl"))
    modsec_records = load_jsonl(os.path.join(PROCESSED_DIR, "external_modsec_test.jsonl"))
    
    print(f"Loaded Train: {len(train_records)}, Val: {len(val_records)}, Test: {len(test_records)}, ModSec: {len(modsec_records)}")
    
    X_train_raw = [r["content"][:2048] for r in train_records]
    y_train = np.array([r["label"] for r in train_records])
    
    X_val_raw = [r["content"][:2048] for r in val_records]
    y_val = np.array([r["label"] for r in val_records])
    
    X_test_raw = [r["content"][:2048] for r in test_records]
    y_test = np.array([r["label"] for r in test_records])
    
    X_modsec_raw = [r["content"][:2048] for r in modsec_records]
    y_modsec = np.array([r["label"] for r in modsec_records])
    
    print("\n=== Step 2: Fitting FeatureUnion Vectorizer (Training Data ONLY) ===")
    t0_vec = time.time()
    vectorizer = FeatureUnion([
        ('word', TfidfVectorizer(
            token_pattern=r'(?u)\S+',
            max_features=10000,
            ngram_range=(1, 2),
            sublinear_tf=True
        )),
        ('char', TfidfVectorizer(
            analyzer='char_wb',
            max_features=20000,
            ngram_range=(2, 5),
            sublinear_tf=True
        ))
    ])
    
    X_train = vectorizer.fit_transform(X_train_raw)
    dt_vec = time.time() - t0_vec
    print(f"Vectorizer fitted in {dt_vec:.2f}s. Feature dimensions: {X_train.shape[1]} features.")
    
    X_val = vectorizer.transform(X_val_raw)
    X_test = vectorizer.transform(X_test_raw)
    X_modsec = vectorizer.transform(X_modsec_raw)
    
    print("\n=== Step 3: Training LightGBM Classifier ===")
    t0_train = time.time()
    lgbm_params = {
        'n_estimators': 500,
        'learning_rate': 0.05,
        'num_leaves': 63,
        'max_depth': 12,
        'subsample': 0.8,
        'colsample_bytree': 0.8,
        'class_weight': 'balanced',
        'random_state': 42,
        'n_jobs': -1,
        'objective': 'binary',
        'verbose': -1
    }
    
    model = lgb.LGBMClassifier(**lgbm_params)
    model.fit(
        X_train, y_train,
        eval_set=[(X_val, y_val)],
        callbacks=[lgb.early_stopping(stopping_rounds=30, verbose=False)]
    )
    dt_train = time.time() - t0_train
    best_iteration = model.best_iteration_
    print(f"Model trained in {dt_train:.2f}s across {best_iteration} iterations (early stopping triggered).")
    
    print("\n=== Step 4: Threshold Selection on Validation Set ===")
    val_probs = model.predict_proba(X_val)[:, 1]
    
    thresholds = np.linspace(0.20, 0.80, 31)
    best_thresh = 0.50
    best_f1 = 0.0
    thresh_evals = []
    
    for th in thresholds:
        m = compute_detailed_metrics(y_val, val_probs, threshold=th)
        thresh_evals.append(m)
        # We want high balanced accuracy and low FPR (< 0.03)
        if m["f1_score"] > best_f1 and m["false_positive_rate"] <= 0.03:
            best_f1 = m["f1_score"]
            best_thresh = th
            
    print(f"Optimal Frozen Threshold Selected on Validation Data: {best_thresh:.2f} (F1={best_f1:.4f})")
    val_final_metrics = compute_detailed_metrics(y_val, val_probs, threshold=best_thresh)
    print("Validation Metrics @ Frozen Threshold:")
    print(json.dumps(val_final_metrics, indent=2))
    
    print("\n=== Step 5: Independent Evaluation on Frozen Internal Test Set ===")
    test_probs = model.predict_proba(X_test)[:, 1]
    test_final_metrics = compute_detailed_metrics(y_test, test_probs, threshold=best_thresh)
    print("Internal Test Metrics @ Frozen Threshold:")
    print(json.dumps(test_final_metrics, indent=2))
    
    # Stratified breakdown on Test Set
    print("\n--- Test Set Breakdown by Source & Input Type ---")
    sources = set(r["source"] for r in test_records)
    source_metrics = {}
    for src in sources:
        indices = [i for i, r in enumerate(test_records) if r["source"] == src]
        y_sub = y_test[indices]
        p_sub = test_probs[indices]
        source_metrics[src] = compute_detailed_metrics(y_sub, p_sub, threshold=best_thresh)
        print(f"Source [{src}] ({len(indices)} samples): Acc={source_metrics[src]['accuracy']}, Rec={source_metrics[src]['recall']}, Prec={source_metrics[src]['precision']}, FPR={source_metrics[src]['false_positive_rate']}")
        
    print("\n--- Test Set Breakdown by Attack Category ---")
    attack_cats = set(r["attack_category"] for r in test_records if r["label"] == 1)
    cat_metrics = {}
    for cat in sorted(attack_cats):
        indices = [i for i, r in enumerate(test_records) if r.get("attack_category") == cat]
        if not indices:
            continue
        y_sub = y_test[indices]
        p_sub = test_probs[indices]
        rec = float(np.mean((p_sub >= best_thresh).astype(int) == y_sub))
        cat_metrics[cat] = {
            "samples": len(indices),
            "recall": round(rec, 4),
            "detected": int(np.sum((p_sub >= best_thresh).astype(int) == 1))
        }
        print(f"Attack [{cat}] ({len(indices)} samples): Recall={rec*100:.2f}% ({cat_metrics[cat]['detected']}/{len(indices)})")
        
    print("\n=== Step 6: External Evaluation on ModSecurity Real-World Dataset ===")
    modsec_probs = model.predict_proba(X_modsec)[:, 1]
    modsec_detected = int(np.sum(modsec_probs >= best_thresh))
    modsec_recall = modsec_detected / len(y_modsec) if len(y_modsec) > 0 else 0.0
    modsec_metrics = {
        "dataset_name": "OWASP ModSecurity Real-World Traffic (Zenodo 17178461)",
        "total_external_samples": len(y_modsec),
        "detected_malicious": modsec_detected,
        "external_recall": round(float(modsec_recall), 4),
        "mean_anomaly_probability": round(float(np.mean(modsec_probs)), 4),
        "median_anomaly_probability": round(float(np.median(modsec_probs)), 4)
    }
    print(f"ModSecurity External Set: {modsec_detected} / {len(y_modsec)} blocked requests detected ({modsec_recall*100:.2f}% recall)")
    
    print("\n=== Step 7: Phase 3.1 Pilot Benchmark Re-Evaluation (Before vs After) ===")
    pilot_path = os.path.join(BASE_DIR, "phase_3_1_datasets", "lightgbm", "processed", "lightgbm_evaluation_dataset.json")
    with open(pilot_path, "r", encoding="utf-8") as f:
        pilot_data = json.load(f)
        
    pilot_texts = [s["content"][:2048] for s in pilot_data]
    pilot_labels = [s["label"] for s in pilot_data]
    pilot_feats = vectorizer.transform(pilot_texts)
    pilot_probs = model.predict_proba(pilot_feats)[:, 1]
    
    pilot_results = []
    for s, p in zip(pilot_data, pilot_probs):
        pred_c = int(p >= best_thresh)
        is_corr = (pred_c == s["label"])
        pilot_results.append({
            "sample_id": s["id"],
            "category": s.get("category"),
            "ground_truth": s["label"],
            "pred_class": pred_c,
            "prob_malicious": round(float(p), 4),
            "correct": is_corr
        })
        print(f"[{s['id']}] GT:{s['label']} -> Pred:{pred_c} (p={p:.4f}) Correct:{is_corr}")
        
    pilot_metrics = compute_detailed_metrics(pilot_labels, pilot_probs, threshold=best_thresh)
    print("Pilot Benchmark Metrics with Retrained Model:")
    print(json.dumps(pilot_metrics, indent=2))
    
    print("\n=== Step 8: Serializing Retrained Artifacts ===")
    vec_path = os.path.join(OUTPUT_MODEL_DIR, "tfidf_vectorizer_v2.pkl")
    model_path = os.path.join(OUTPUT_MODEL_DIR, "lgbm_model_v2.pkl")
    meta_path = os.path.join(OUTPUT_MODEL_DIR, "model_metadata.json")
    
    joblib.dump(vectorizer, vec_path)
    joblib.dump(model, model_path)
    
    vec_sha = sha256_file(vec_path)
    model_sha = sha256_file(model_path)
    
    metadata = {
        "model_name": "BaseeraSec LightGBM v2 (Retrained & Calibrated)",
        "version": "2.0.0-phase4.2",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "frameworks": {
            "lightgbm": lgb.__version__,
            "scikit_learn": sklearn.__version__,
            "python": sys.version
        },
        "artifacts": {
            "model_checkpoint": {
                "file": "lgbm_model_v2.pkl",
                "sha256": model_sha,
                "size_bytes": os.path.getsize(model_path),
                "n_estimators_trained": int(best_iteration),
                "n_features_in": int(model.n_features_in_)
            },
            "vectorizer": {
                "file": "tfidf_vectorizer_v2.pkl",
                "sha256": vec_sha,
                "size_bytes": os.path.getsize(vec_path),
                "total_features": int(X_train.shape[1]),
                "sublinear_tf": True
            }
        },
        "optimal_threshold": round(float(best_thresh), 4),
        "validation_metrics": val_final_metrics,
        "internal_test_metrics": test_final_metrics,
        "source_breakdown": source_metrics,
        "attack_category_breakdown": cat_metrics,
        "external_modsec_metrics": modsec_metrics,
        "pilot_benchmark_metrics": pilot_metrics,
        "pilot_sample_details": pilot_results
    }
    
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
        
    print(f"Saved artifacts to {OUTPUT_MODEL_DIR}")
    print(f"Model SHA-256: {model_sha}")
    print(f"Vectorizer SHA-256: {vec_sha}")
    print("\n=== Retraining & Evaluation Complete ===")

if __name__ == "__main__":
    main()
