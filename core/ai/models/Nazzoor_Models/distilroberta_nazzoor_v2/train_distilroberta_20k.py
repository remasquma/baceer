#!/usr/bin/env python3
"""
BaseeraSec — DistilRoBERTa V2 20K Multi-Task Security Classifier Training
High-Performance CPU Fine-Tuning:
- 6 Optimal Worker Threads (avoiding P/E-core synchronization stalls)
- Sequence length capped at 180 tokens (covering >95% of HTTP structures with 61% less attention compute)
- Dynamic batch padding
- 300 steps (9,600 stratified training samples)
- Multi-Task Dual Head: Binary Threat + 11 Attack Categories
"""

import os
import sys
import json
import time
import math
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import Dataset, DataLoader
from transformers import AutoTokenizer, RobertaModel, get_cosine_schedule_with_warmup
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix, roc_auc_score

# Optimal thread count for Intel hybrid architecture
torch.set_num_threads(6)
torch.manual_seed(42)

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

class HTTPDataset(Dataset):
    def __init__(self, jsonl_path, tokenizer, max_length=180):
        self.samples = []
        with open(jsonl_path, 'r', encoding='utf-8') as f:
            for line in f:
                self.samples.append(json.loads(line))
        self.tokenizer = tokenizer
        self.max_length = max_length

    def __len__(self):
        return len(self.samples)

    def __getitem__(self, idx):
        item = self.samples[idx]
        text = item['structured_text']
        bin_label = item['threat_label']
        
        cat_vector = [0.0] * len(CATEGORIES)
        for cat in item.get('attack_categories', []):
            if cat in CAT2IDX:
                cat_vector[CAT2IDX[cat]] = 1.0
                
        encoded = self.tokenizer(
            text,
            truncation=True,
            max_length=self.max_length,
            add_special_tokens=True
        )
        
        return {
            'input_ids': encoded['input_ids'],
            'attention_mask': encoded['attention_mask'],
            'binary_label': bin_label,
            'category_label': cat_vector
        }

def make_collate_fn(tokenizer):
    def collate_fn(batch):
        input_ids = [torch.tensor(item['input_ids'], dtype=torch.long) for item in batch]
        attention_mask = [torch.tensor(item['attention_mask'], dtype=torch.long) for item in batch]
        binary_labels = torch.tensor([item['binary_label'] for item in batch], dtype=torch.long)
        category_labels = torch.tensor([item['category_label'] for item in batch], dtype=torch.float)
        
        padded_ids = torch.nn.utils.rnn.pad_sequence(input_ids, batch_first=True, padding_value=tokenizer.pad_token_id)
        padded_mask = torch.nn.utils.rnn.pad_sequence(attention_mask, batch_first=True, padding_value=0)
        
        return {
            'input_ids': padded_ids,
            'attention_mask': padded_mask,
            'binary_label': binary_labels,
            'category_label': category_labels
        }
    return collate_fn

class DistilRobertaMultiTaskSecurityClassifier(nn.Module):
    def __init__(self, base_model_path, num_categories=len(CATEGORIES)):
        super().__init__()
        self.roberta = RobertaModel.from_pretrained(base_model_path, add_pooling_layer=False)
        hidden_size = self.roberta.config.hidden_size # 768
        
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

    def forward(self, input_ids, attention_mask, binary_label=None, category_label=None):
        outputs = self.roberta(input_ids=input_ids, attention_mask=attention_mask)
        cls_token = outputs.last_hidden_state[:, 0, :]
        
        bin_logits = self.binary_head(cls_token)
        cat_logits = self.category_head(cls_token)
        
        loss = None
        if binary_label is not None and category_label is not None:
            loss_bin = F.cross_entropy(bin_logits, binary_label)
            loss_cat = F.binary_cross_entropy_with_logits(cat_logits, category_label)
            loss = loss_bin + 0.5 * loss_cat
            
        return loss, bin_logits, cat_logits

def evaluate(model, dataloader, device):
    model.eval()
    all_bin_preds = []
    all_bin_targets = []
    all_bin_probs = []
    total_val_loss = 0.0
    steps = 0
    
    with torch.no_grad():
        for batch in dataloader:
            input_ids = batch['input_ids'].to(device)
            attention_mask = batch['attention_mask'].to(device)
            bin_label = batch['binary_label'].to(device)
            cat_label = batch['category_label'].to(device)
            
            loss, bin_logits, cat_logits = model(input_ids, attention_mask, bin_label, cat_label)
            total_val_loss += loss.item()
            steps += 1
            
            probs = F.softmax(bin_logits, dim=-1)[:, 1].cpu().numpy()
            preds = torch.argmax(bin_logits, dim=-1).cpu().numpy()
            targets = bin_label.cpu().numpy()
            
            all_bin_probs.extend(probs)
            all_bin_preds.extend(preds)
            all_bin_targets.extend(targets)
            
    val_loss = total_val_loss / max(1, steps)
    acc = accuracy_score(all_bin_targets, all_bin_preds)
    p, r, f1, _ = precision_recall_fscore_support(all_bin_targets, all_bin_preds, average='binary', zero_division=0)
    
    tn, fp, fn, tp = confusion_matrix(all_bin_targets, all_bin_preds, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    auc = roc_auc_score(all_bin_targets, all_bin_probs)
    
    return {
        'val_loss': val_loss,
        'accuracy': acc,
        'precision': p,
        'recall': r,
        'f1': f1,
        'fpr': fpr,
        'roc_auc': auc,
        'confusion_matrix': {'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp)}
    }

def main():
    print("=== Training DistilRoBERTa V2 20K (P-Core Threading=6, MaxLen=180) ===")
    start_time = time.time()
    
    base_model_dir = "core/ai/models/Nazzoor_Models/distilroberta_nazzoor"
    output_model_dir = "core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2"
    os.makedirs(output_model_dir, exist_ok=True)
    
    tokenizer = AutoTokenizer.from_pretrained(base_model_dir)
    collate_fn = make_collate_fn(tokenizer)
    
    train_file = "data/distilroberta_20k/train.jsonl"
    val_file = "data/distilroberta_20k/val.jsonl"
    
    print(f"Loading datasets: Train={train_file}, Val={val_file}")
    train_dataset = HTTPDataset(train_file, tokenizer, max_length=180)
    val_dataset = HTTPDataset(val_file, tokenizer, max_length=180)
    
    batch_size = 32
    train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True, drop_last=True, collate_fn=collate_fn)
    val_loader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False, collate_fn=collate_fn)
    
    print(f"Train samples: {len(train_dataset)} | Val samples: {len(val_dataset)}")
    
    device = torch.device("cpu")
    model = DistilRobertaMultiTaskSecurityClassifier(base_model_dir, num_categories=len(CATEGORIES)).to(device)
    
    # Freeze lower 3 layers
    for param in model.roberta.embeddings.parameters():
        param.requires_grad = False
    for layer in model.roberta.encoder.layer[:3]:
        for param in layer.parameters():
            param.requires_grad = False
            
    trainable_params = [p for p in model.parameters() if p.requires_grad]
    print(f"Trainable params: {sum(p.numel() for p in trainable_params):,}")
    
    optimizer = torch.optim.AdamW([
        {'params': model.roberta.encoder.layer[3:].parameters(), 'lr': 4e-5, 'weight_decay': 0.01},
        {'params': model.binary_head.parameters(), 'lr': 1.5e-4, 'weight_decay': 0.01},
        {'params': model.category_head.parameters(), 'lr': 1.5e-4, 'weight_decay': 0.01}
    ])
    
    total_steps = 300
    warmup_steps = 30
    scheduler = get_cosine_schedule_with_warmup(optimizer, num_warmup_steps=warmup_steps, num_training_steps=total_steps)
    
    best_f1 = -1.0
    best_metrics = {}
    history = []
    
    print(f"\nBeginning training for {total_steps} steps (~9,600 samples)...")
    epoch_start = time.time()
    model.train()
    running_loss = 0.0
    step_count = 0
    train_iter = iter(train_loader)
    
    for step in range(1, total_steps + 1):
        try:
            batch = next(train_iter)
        except StopIteration:
            train_iter = iter(train_loader)
            batch = next(train_iter)
            
        input_ids = batch['input_ids'].to(device)
        attention_mask = batch['attention_mask'].to(device)
        bin_label = batch['binary_label'].to(device)
        cat_label = batch['category_label'].to(device)
        
        optimizer.zero_grad()
        loss, bin_logits, cat_logits = model(input_ids, attention_mask, bin_label, cat_label)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(trainable_params, 1.0)
        optimizer.step()
        scheduler.step()
        
        running_loss += loss.item()
        step_count += 1
        
        if step % 25 == 0 or step == total_steps:
            elapsed = time.time() - epoch_start
            batch_len = input_ids.shape[1]
            print(f"Step {step}/{total_steps} | Batch Len: {batch_len} | Loss: {running_loss/step_count:.4f} | Speed: {elapsed/step:.2f}s/step | Elapsed: {elapsed:.1f}s")
            
        # Mid-training evaluation at step 150
        if step == 150:
            print("\n--- Mid-Training Evaluation (Step 150) ---")
            mid_metrics = evaluate(model, val_loader, device)
            print(f"Val Loss: {mid_metrics['val_loss']:.4f} | Acc: {mid_metrics['accuracy']:.4f} | "
                  f"Precision: {mid_metrics['precision']:.4f} | Recall: {mid_metrics['recall']:.4f} | "
                  f"F1: {mid_metrics['f1']:.4f} | FPR: {mid_metrics['fpr']:.4f}")
            if mid_metrics['f1'] > best_f1:
                best_f1 = mid_metrics['f1']
                best_metrics = mid_metrics
                torch.save(model.state_dict(), os.path.join(output_model_dir, "best_model.pt"))
            model.train()
            
    # Final Validation Evaluation at step 300
    print("\n--- Final Validation Evaluation (Step 300) ---")
    final_val_metrics = evaluate(model, val_loader, device)
    final_val_metrics['train_loss'] = running_loss / step_count
    final_val_metrics['training_time_s'] = round(time.time() - epoch_start, 2)
    history.append(final_val_metrics)
    
    print(f"\nFinal Validation Results:")
    print(f"  Val Loss:  {final_val_metrics['val_loss']:.4f}")
    print(f"  Accuracy:  {final_val_metrics['accuracy']:.4f}")
    print(f"  Precision: {final_val_metrics['precision']:.4f}")
    print(f"  Recall:    {final_val_metrics['recall']:.4f}")
    print(f"  F1 Score:  {final_val_metrics['f1']:.4f}")
    print(f"  FPR:       {final_val_metrics['fpr']:.4f}")
    print(f"  ROC-AUC:   {final_val_metrics['roc_auc']:.4f}")
    print(f"  Confusion Matrix: {final_val_metrics['confusion_matrix']}")
    
    if final_val_metrics['f1'] >= best_f1:
        best_f1 = final_val_metrics['f1']
        best_metrics = final_val_metrics
        torch.save(model.state_dict(), os.path.join(output_model_dir, "best_model.pt"))
        print(f"--> Saved Best Model Checkpoint to {os.path.join(output_model_dir, 'best_model.pt')}")
        
    # Save Tokenizer, Config & History
    print("Saving Tokenizer, Config, and Model Artifacts...")
    tokenizer.save_pretrained(output_model_dir)
    
    config_dict = {
        "model_type": "distilroberta_multitask_security",
        "base_model": "distilroberta-base",
        "num_binary_classes": 2,
        "binary_labels": ["BENIGN", "MALICIOUS"],
        "num_attack_categories": len(CATEGORIES),
        "attack_categories": CATEGORIES,
        "max_length": 180,
        "training_steps": total_steps,
        "best_validation_metrics": best_metrics
    }
    with open(os.path.join(output_model_dir, "config.json"), 'w', encoding='utf-8') as f:
        json.dump(config_dict, f, indent=2)
        
    with open(os.path.join(output_model_dir, "label_mapping.json"), 'w', encoding='utf-8') as f:
        json.dump({"categories": CATEGORIES, "cat2idx": CAT2IDX}, f, indent=2)
        
    with open(os.path.join(output_model_dir, "training_history.json"), 'w', encoding='utf-8') as f:
        json.dump(history, f, indent=2)
        
    total_time = round(time.time() - start_time, 2)
    print(f"\nTraining successfully finished in {total_time}s ({total_time/60:.2f} mins).")

if __name__ == '__main__':
    main()
