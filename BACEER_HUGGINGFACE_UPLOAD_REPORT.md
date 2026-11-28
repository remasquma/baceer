# BACEER — HUGGING FACE MODEL REPOSITORIES AUDIT & UPLOAD REPORT

**تاريخ التقرير:** 2026-11-28  
**المستخدم المسؤول:** `remasquma`  
**الحالة العامة:** ✅ **مكتمل ومتحقق منه 100% (ALL VERIFIED & PUBLIC)**  
**طبيعة المستودعات:** عامة (Public Repositories) — متاحة للتحميل المباشر والاستدلال دون الحاجة لأي Token أو مصادقة.

---

## 1. ملخص المستودعات المنشأة على Hugging Face

| # | اسم المستودع (Repo ID) | الرابط المباشر على Hugging Face | نوع ومهمة النموذج | الحجم الإجمالي للملفات | حالة الوصول العام |
|---|---|---|---|---|---|
| **1** | `remasquma/baceer-lightgbm` | [baceer-lightgbm](https://huggingface.co/remasquma/baceer-lightgbm) | فحص وتصنيف معلمات وبارامترات الـ HTTP والـ Payloads السريعة (LightGBM V3) | ~2.38 MB | ✅ **Public HTTP 200** |
| **2** | `remasquma/baceer-codebert` | [baceer-codebert](https://huggingface.co/remasquma/baceer-codebert) | تصنيف حقن الأكواد والثغرات المعقدة (CodeBERT V3) | ~502.17 MB | ✅ **Public HTTP 200** |
| **3** | `remasquma/baceer-distilroberta` | [baceer-distilroberta](https://huggingface.co/remasquma/baceer-distilroberta) | تصنيف طلبات HTTP الكاملة والـ 11 فئة هجومية (DistilRoBERTa V2) | ~331.30 MB | ✅ **Public HTTP 200** |

---

## 2. التدقيق التفصيلي لكل مستودع (Files, Sizes, SHA256, Public Access)

### أولاً: مستودع `remasquma/baceer-lightgbm`
- **الرابط:** [https://huggingface.co/remasquma/baceer-lightgbm](https://huggingface.co/remasquma/baceer-lightgbm)
- **المصدر المحلي:** `/home/remas/Desktop/shera/baseera_sec_release/models/lightgbm_v3/`
- **التوثيق وملف التعريف:** `README.md` مزود بالوسوم ومعلومات النموذج.

| الملف في المستودع | الحجم الفعلي (Bytes) | SHA256 Hash | التوافق مع الملف المحلي | حالة التحميل العام بدون Token |
|---|---|---|---|---|
| `lgbm_model_v3.pkl` | 1,044,244 | `2dd79e57442ec661960569b0d1cfe72d4dda0730d01148d5b2d323deba1d92d9` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `lgbm_model.pkl` *(alias)* | 1,044,244 | `2dd79e57442ec661960569b0d1cfe72d4dda0730d01148d5b2d323deba1d92d9` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `tfidf_vectorizer_v3.pkl` | 1,339,372 | `134a9fb2612c5a845e09feca584de7135a6397c01261759378d540bb6eace2dd` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `tfidf_vectorizer.pkl` *(alias)* | 1,339,372 | `134a9fb2612c5a845e09feca584de7135a6397c01261759378d540bb6eace2dd` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `model_metadata.json` | 10,208 | `22839b853e02c2f628ccb2a2bc080923756c3984607341eadb1d0279899fb675` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `README.md` | 645 | N/A (Model Card) | ✅ مرفوع | ✅ HTTP 200 OK |

---

### ثانياً: مستودع `remasquma/baceer-codebert`
- **الرابط:** [https://huggingface.co/remasquma/baceer-codebert](https://huggingface.co/remasquma/baceer-codebert)
- **المصدر المحلي:** `/home/remas/Desktop/shera/baseera_sec_release/core/ai/models/Nazzoor_Models/codebert_nazzoor_v3/`
- **التوثيق وملف التعريف:** `README.md` مزود بالوسوم والخصائص المعمارية ومصفوفة التصنيف (`0: BENIGN`, `1: MALICIOUS`).

| الملف في المستودع | الحجم الفعلي (Bytes) | SHA256 Hash | التوافق مع الملف المحلي | حالة التحميل العام بدون Token |
|---|---|---|---|---|
| `model.safetensors` | 498,612,792 | `a8f344163992c7c9924603a70562064281656af78fce131e4145375c09114d0d` | ✅ مطابق 100% | ✅ HTTP 200 OK (Git LFS) |
| `config.json` | 881 | `efb62ff4c8ef9bbd0e32a19637bbee32c3589185dbb3d691e6624a1132e9dc7f` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `tokenizer.json` | 3,558,901 | `b1e7b05ad9606acdd38e8aa32f10bb5f7d8a35eba76905075677f0c86ab6ec5c` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `tokenizer_config.json` | 577 | `1e7c06d9ac41a4753a9ad9b5797c8b2b4453b9390d11591e9cece5e4a5c4e222` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `model_metadata.json` | 1,581 | `df8cfea5bfde460cf7fd312a3ff755ab29011872902a5f78a4ff75e262667680` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `README.md` | 758 | N/A (Model Card) | ✅ مرفوع | ✅ HTTP 200 OK |

---

### ثالثاً: مستودع `remasquma/baceer-distilroberta`
- **الرابط:** [https://huggingface.co/remasquma/baceer-distilroberta](https://huggingface.co/remasquma/baceer-distilroberta)
- **المصدر المحلي:** `/home/remas/Desktop/shera/baseera_sec_release/core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2/`
- **التوثيق وملف التعريف:** `README.md` مزود بتفاصيل الـ Multi-Task Head والـ 11 فئة هجومية وتفاصيل الـ 20K HTTP dataset.

| الملف في المستودع | الحجم الفعلي (Bytes) | SHA256 Hash | التوافق مع الملف المحلي | حالة التحميل العام بدون Token |
|---|---|---|---|---|
| `best_model.pt` | 327,743,294 | `c01682bd36e376f8fdb0d54476bb3ca45feabf1807922bbb41208af9d73e7e00` | ✅ مطابق 100% | ✅ HTTP 200 OK (Git LFS) |
| `config.json` | 1,445 | `a4f5e075b25b8451183b21127e678b1cda4aba3748adffa9ba0624338b4328f7` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `label_mapping.json` | 441 | `b46776d155eb20f05e9e94871b7310deb1534a55126c45541e90f8cb1dbb197c` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `tokenizer.json` | 3,558,907 | `4341bad76b2695122e89199d147e0b7f5c341644dc004b3bc4c426e5a8e36a8f` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `tokenizer_config.json` | 578 | `c760fa2a550f9ab4bcf3a93f33abdd952c54715ed230a23ad327af4d5ec9ad7e` | ✅ مطابق 100% | ✅ HTTP 200 OK |
| `README.md` | 1,069 | N/A (Model Card) | ✅ مرفوع | ✅ HTTP 200 OK |

---

## 3. التحقق من القيود والشروط المطلوبة

1. **استبعاد الملفات غير الضرورية (Sanitization):**
   - تم استبعاد ملفات التدريب والتقييم (`train_*.py` و `evaluate_*.py`) بالكامل من جميع المستودعات.
   - تم استبعاد ملفات الـ Datasets والـ Backups تماماً.
   - اقتصر الرفع على الأوزان الأصلية والملفات الضرورية للتشغيل والاستدلال (Inference).

2. **الحفاظ على الأصول القديمة:**
   - لم يتم حذف أو لمس المستودعات السابقة على Hugging Face (`baseera-models` وغيرها).
   - تم الحفاظ على المستودع المحلي الأساسي `baseera_sec_clean` دون أي تعديل غير مقصود.

3. **التحقق من التنزيل بدون Token (Zero-Auth Verification):**
   - أُجريت اختبارات HTTP طلبات خام (Raw GET Requests) باستخدام عميل مستقل بدون أي ترويسة مصادقة `Authorization: Bearer`.
   - أعادت جميع الروابط الحالة `HTTP 200 OK` واستقبلت الـ Headers وحمولات البيانات المباشرة بدون أي قيود صلاحيات.

---

## 4. الخطوة التالية (Next Step Recommendation)

المستودعات الثلاثة جاهزة تماماً ومعلنة وتعمل بكفاءة. عند الانتقال لمرحلة ربط وتحميل هذه الأوزان تلقائياً في بيئة Render أو الكلاود:
- يكفي استخدام معرفات المستودعات الجديدة:
  - `remasquma/baceer-lightgbm`
  - `remasquma/baceer-codebert`
  - `remasquma/baceer-distilroberta`
- لن يحتاج خادم Render إلى تمرير أي `HF_TOKEN` لأن المستودعات مفتوحة وعامة بالكامل.
