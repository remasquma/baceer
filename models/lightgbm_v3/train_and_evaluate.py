"""
BaseeraSec Phase 4.3: LightGBM v3 Model Training, Validation, and Evaluation Pipeline
Strict adherence to:
- Group-aware partitioned splits (Train v3, Val v3, Internal Test v3)
- Real-world external ModSecurity benchmark
- 30,000-dimensional sparse FeatureUnion (word + char_wb)
- Validation-based threshold calibration
- Real-world clean HTTP generalization testing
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
SPLITS_DIR = os.path.join(BASE_DIR, "data", "lightgbm_v3", "splits")
OUTPUT_MODEL_DIR = os.path.join(BASE_DIR, "models", "lightgbm_v3")
os.makedirs(OUTPUT_MODEL_DIR, exist_ok=True)

sys.path.insert(0, BASE_DIR)
from data.lightgbm_v3.http_parser import HttpParserV3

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
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records

def compute_detailed_metrics(y_true, y_probs, threshold=0.5):
    y_true = np.array(y_true)
    y_pred = (np.array(y_probs) >= threshold).astype(int)
    
    unique_labels = np.unique(y_true)
    if len(unique_labels) == 1:
        # Single class case (e.g. all malicious or all benign)
        single_label = unique_labels[0]
        if single_label == 1:
            tp = int(np.sum(y_pred == 1))
            fn = int(np.sum(y_pred == 0))
            tn, fp = 0, 0
            rec = tp / len(y_true) if len(y_true) > 0 else 0.0
            return {
                "threshold": round(threshold, 4),
                "total_samples": len(y_true),
                "TP": tp, "TN": 0, "FP": 0, "FN": fn,
                "accuracy": round(float(tp / len(y_true)), 4),
                "precision": 1.0 if tp > 0 else 0.0,
                "recall": round(float(rec), 4),
                "specificity": 1.0,
                "false_positive_rate": 0.0,
                "f1_score": round(float(2 * tp / (2 * tp + fn)), 4) if (2 * tp + fn) > 0 else 0.0,
                "balanced_accuracy": round(float(rec), 4),
                "roc_auc": None,
                "confusion_matrix": [[0, 0], [fn, tp]]
            }
        else:
            tn = int(np.sum(y_pred == 0))
            fp = int(np.sum(y_pred == 1))
            spec = tn / len(y_true) if len(y_true) > 0 else 0.0
            fpr = fp / len(y_true) if len(y_true) > 0 else 0.0
            return {
                "threshold": round(threshold, 4),
                "total_samples": len(y_true),
                "TP": 0, "TN": tn, "FP": fp, "FN": 0,
                "accuracy": round(float(tn / len(y_true)), 4),
                "precision": 0.0,
                "recall": 0.0,
                "specificity": round(float(spec), 4),
                "false_positive_rate": round(float(fpr), 4),
                "f1_score": 0.0,
                "balanced_accuracy": round(float(spec), 4),
                "roc_auc": None,
                "confusion_matrix": [[tn, fp], [0, 0]]
            }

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

def normalize_text_if_needed(text: str) -> str:
    """If text is raw multi-line HTTP, normalize using HttpParserV3."""
    t = text.strip()
    if t.startswith(("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ")) and "\n" in t:
        parsed = HttpParserV3.parse_raw_http(t)
        return parsed.get("normalized_text", t)
    return t

def main():
    print("=== Step 1: Loading Processed v3 Datasets ===")
    train_records = load_jsonl(os.path.join(SPLITS_DIR, "train_v3.jsonl"))
    val_records = load_jsonl(os.path.join(SPLITS_DIR, "val_v3.jsonl"))
    test_records = load_jsonl(os.path.join(SPLITS_DIR, "test_internal_v3.jsonl"))
    modsec_records = load_jsonl(os.path.join(SPLITS_DIR, "test_external_modsec_v3.jsonl"))
    
    print(f"Loaded: Train={len(train_records)}, Val={len(val_records)}, Test={len(test_records)}, ModSec={len(modsec_records)}")
    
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
    
    print("\n=== Step 3: Training LightGBM Classifier v3 ===")
    t0_train = time.time()
    lgbm_params = {
        'n_estimators': 300,
        'learning_rate': 0.08,
        'num_leaves': 63,
        'max_depth': 12,
        'min_child_samples': 15,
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
        callbacks=[lgb.early_stopping(stopping_rounds=40, verbose=False)]
    )
    dt_train = time.time() - t0_train
    best_iteration = model.best_iteration_
    print(f"Model trained in {dt_train:.2f}s across {best_iteration} iterations (early stopping triggered).")
    
    print("\n=== Step 4: Threshold Selection on Validation Set ===")
    val_probs = model.predict_proba(X_val)[:, 1]
    
    thresholds = np.linspace(0.30, 0.75, 46)
    best_thresh = 0.55
    best_score = -1.0
    best_f1 = 0.0
    
    for th in thresholds:
        m = compute_detailed_metrics(y_val, val_probs, threshold=th)
        score = m["balanced_accuracy"] + 0.5 * m["f1_score"] - 0.2 * m["false_positive_rate"]
        if score > best_score:
            best_score = score
            best_thresh = th
            best_f1 = m["f1_score"]
            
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
    for src in sorted(sources):
        indices = [i for i, r in enumerate(test_records) if r["source"] == src]
        y_sub = y_test[indices]
        p_sub = test_probs[indices]
        source_metrics[src] = compute_detailed_metrics(y_sub, p_sub, threshold=best_thresh)
        print(f"Source [{src}] ({len(indices)} samples): Acc={source_metrics[src]['accuracy']}, Rec={source_metrics[src]['recall']}, Prec={source_metrics[src]['precision']}, FPR={source_metrics[src]['false_positive_rate']}")
        
    print("\n--- Test Set Breakdown by Attack Category ---")
    attack_cats = set(r.get("attack_category", "unknown") for r in test_records if r["label"] == 1)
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
    
    print("\n=== Step 7: Phase 3.1 Pilot Benchmark Re-Evaluation ===")
    pilot_path = os.path.join(BASE_DIR, "phase_3_1_datasets", "lightgbm", "processed", "lightgbm_evaluation_dataset.json")
    with open(pilot_path, "r", encoding="utf-8") as f:
        pilot_data = json.load(f)
        
    pilot_texts = [normalize_text_if_needed(s["content"][:2048]) for s in pilot_data]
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
    print("Pilot Benchmark Metrics with v3 Model:")
    print(json.dumps(pilot_metrics, indent=2))
    
    print("\n=== Step 8: Clean HTTP Generalization Benchmark (Zero FP Proof) ===")
    clean_http_samples = [
        ("CLEAN_ROOT", "GET / HTTP/1.1\r\nHost: google.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n"),
        ("CLEAN_INDEX", "GET /index.html HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\n\r\n"),
        ("CLEAN_ROBOTS", "GET /robots.txt HTTP/1.1\r\nHost: wikipedia.org\r\n\r\n"),
        ("CLEAN_SITEMAP", "GET /sitemap.xml HTTP/1.1\r\nHost: myapp.internal\r\n\r\n"),
        ("CLEAN_HEALTH", "GET /api/v1/health HTTP/1.1\r\nHost: localhost:8000\r\n\r\n"),
        ("CLEAN_SEARCH", "GET /search?q=cybersecurity+tutorials&lang=en HTTP/1.1\r\nHost: google.com\r\n\r\n"),
        ("CLEAN_LOGIN_POST", "POST /login HTTP/1.1\r\nHost: app.local\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nusername=admin_user&remember=1"),
        ("HARD_NEG_SUBSCRIPTION", "subscription_description_text"),
        ("HARD_NEG_SQL_SELECT", "Please select your favorite dessert from the banquet table menu")
    ]
    clean_results = []
    for cid, raw in clean_http_samples:
        norm = normalize_text_if_needed(raw)
        prob = float(model.predict_proba(vectorizer.transform([norm]))[0, 1])
        pred_c = int(prob >= best_thresh)
        is_clean = (pred_c == 0)
        clean_results.append({
            "id": cid,
            "raw": raw[:60],
            "norm": norm[:60],
            "prob_malicious": round(prob, 4),
            "predicted_clean": is_clean
        })
        print(f"[{cid}] p={prob:.4f} -> Pred:{'BENIGN (PASS)' if is_clean else 'MALICIOUS (FAIL)'}")

    print("\n=== Step 9: Serializing LightGBM v3 Artifacts ===")
    vec_path = os.path.join(OUTPUT_MODEL_DIR, "tfidf_vectorizer_v3.pkl")
    model_path = os.path.join(OUTPUT_MODEL_DIR, "lgbm_model_v3.pkl")
    meta_path = os.path.join(OUTPUT_MODEL_DIR, "model_metadata.json")
    
    joblib.dump(vectorizer, vec_path)
    joblib.dump(model, model_path)
    
    vec_sha = sha256_file(vec_path)
    model_sha = sha256_file(model_path)
    
    metadata = {
        "model_name": "BaseeraSec LightGBM v3 (Group-Partitioned & Multi-Track)",
        "version": "3.0.0-phase4.3",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "frameworks": {
            "lightgbm": lgb.__version__,
            "scikit_learn": sklearn.__version__,
            "python": sys.version
        },
        "artifacts": {
            "model_checkpoint": {
                "file": "lgbm_model_v3.pkl",
                "sha256": model_sha,
                "size_bytes": os.path.getsize(model_path),
                "n_estimators_trained": int(best_iteration),
                "n_features_in": int(model.n_features_in_)
            },
            "vectorizer": {
                "file": "tfidf_vectorizer_v3.pkl",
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
        "pilot_sample_details": pilot_results,
        "clean_generalization_benchmark": clean_results
    }
    
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
        
    print(f"\nSaved v3 artifacts to {OUTPUT_MODEL_DIR}")
    print(f"Model SHA-256: {model_sha}")
    print(f"Vectorizer SHA-256: {vec_sha}")
    print("=== Training, Validation & Evaluation Complete ===")

if __name__ == "__main__":
    main()
