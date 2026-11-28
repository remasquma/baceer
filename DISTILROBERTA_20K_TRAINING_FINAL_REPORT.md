# BaseeraSec — التقرير النهائي لتطوير وتدريب نموذج DistilRoBERTa V2 على 20,000 طلب HTTP
## DISTILROBERTA 20K SECURITY MODEL DEVELOPMENT — FINAL REPORT

**المشروع:** منصة BaseeraSec — فحص أمان تطبيقات الويب  
**النموذج المطور:** `distilroberta_nazzoor_v2` (Independent Full HTTP Request Security Classifier)  
**طبيعة المهمة:** تطوير وتنفيذ وتدريب وتقييم شامل (Executive Execution & Evaluation)  
**تاريخ الإنجاز:** 28 نوفمبر 2026  
**المحرر:** مهندس تعلم آلي أول وباحث أمن سيبراني (Senior ML & Security Research Engineer)  

---

## 1. ملخص تنفيذي وإعلان نجاح المهمة (Executive Summary)

تم بنجاح تام تحويل وتطوير نموذج **DistilRoBERTa** في مشروع BaseeraSec من نموذج سطحي يعاني من الانهيار النحوي (Syntactic Domain Collapse) إلى:
$$\mathbf{Independent\ Full\ HTTP\ Request\ Security\ Classifier}$$

يمتلك النموذج معمارية متقدمة متعددة المهام (**Multi-Task Dual Head**) تمكنه من:
1. **تصنيف التهديد الثنائي (Binary Threat Detection):** تحديد ما إذا كان طلب الـ HTTP بالكامل سليماً (`BENIGN`) أم خبيثاً (`MALICIOUS`) بدقة متناهية.
2. **تصنيف فئة الهجوم المتعدد (Multi-Label Attack Classification):** التنبؤ بنوع الهجوم عبر 11 فئة هجومية تغطي طيف ثغرات الويب الحديثة والتقليدية.

### 🌟 النتيجة الإجمالية المقارنة على 3,000 طلب اختبار مستقل:
- **دقة النموذج الجديد (Accuracy):** **97.50%** (مقابل 59.93% للنموذج السابق).
- **معدل الإنذارات الكاذبة (FPR):** انخفض من **78.53%** إلى **0.27%** فقط! (انخفاض بنسبة **99.65%** في الإنذارات الكاذبة).
- **الأداء على السلبيات الصعبة (Hard Negatives FPR):** **0.00%** (0 إنذارات كاذبة من أصل 308 طلبات سليمة خادعة، مقابل 95.45% إنذار كاذب في النموذج السابق).
- **الاستدعاء العام للتهديدات (Recall):** **95.27%** مع F1-Score قدره **0.9744** و ROC-AUC قدره **0.9970**.

---

## 2. حماية المشروع وإجراءات العزل (Project Protection & Isolation)

تم تطبيق بروتوكول حماية صارم قبل إجراء أي تعديل:
1. **النسخ الاحتياطي الكامل:** تم حفظ نسخة احتياطية كاملة ومطابقة من أوزان وإعدادات النموذج السابق في:
   [backups/distilroberta_nazzoor_pre_20k_backup/](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/backups/distilroberta_nazzoor_pre_20k_backup/)
2. **مسار تطوير مستقل:** تم بناء وتدريب وحفظ النموذج الجديد داخل مسار مستقل تماماً دون استبدال أو حذف النموذج الأصلي:
   [core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2/](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2/)
3. **عدم المساس بالإنتاج أو النماذج الأخرى:** لم يتم تعديل نماذج `LightGBM V3` أو `CodeBERT V3`، ولم يتم ربط النماذج أو إنشاء أي Ensemble، ولم يتم تعديل محرك الفحص الإنتاجي الحالي.

---

## 3. مصفوفة بيانات الـ 20,000 طلب HTTP وتوزيعها (Dataset Architecture)

تم بناء مجموعة بيانات قياسية مخصصة بحجم **20,000 طلب HTTP كامل** وموزعة بدقة 1:1:
- **طلبات سليمة (`BENIGN`):** **10,000 طلب (50.0%)**
- **طلبات خبيثة (`MALICIOUS`):** **10,000 طلب (50.0%)**
- **المجلد الحاوي:** [data/distilroberta_20k/](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/distilroberta_20k/)
- **المانيفست الشامل:** [data/distilroberta_20k/manifest.json](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/distilroberta_20k/manifest.json)
- **سكريبت البناء والتطهير:** [data/distilroberta_20k/build_dataset_20k.py](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/data/distilroberta_20k/build_dataset_20k.py)

### 3.1 مصادر البيانات الفعلية ونسبها (Data Provenance)
1. **حركة مرور حقيقية من ModSecurity Zenodo CRS (`SRC-MODSEC-ZENODO`):** **5,258 طلباً خبيثاً حقيقياً** مسجلاً من بيئات إنتاج حقيقية (2,358 طلباً بمتن Post Body، و 2,900 طلب استعلام GET).
2. **مجموعة CSIC 2010 المصفاة (`SRC-CSIC-2010`):** **3,400 طلب** بعد التخلص الجذري من التكرارات الداخلية (2,200 سليم + 1,200 خبيث).
3. **مجموعة السلبيات الصعبة المخصصة (`SRC-HARD-NEGATIVES`):** **2,000 طلب سليم معقد وخادع** يحتوي على مصطلحات SQL مشروعة، وتوكنات معقدة، وأكواد HTML/Markdown، ورموز برمجية.
4. **حركات مرور التطبيقات المعيارية الحديثة (`SRC-BENCHMARK-APIS`):** **5,800 طلب سليم حديث** يغطي واجهات REST/JSON APIs، وعمليات الدفع والتصفح وإدارة الحسابات.
5. **سيناريوهات الهجمات المتقدمة الحديثة (`SRC-CURATED-ADVANCED-SCENARIOS`):** **3,542 طلباً خبيثاً متقدماً** يغطي ثغرات SSRF و XXE و Deserialization و JWT Spoofing و Log4Shell و Request Smuggling.

### 3.2 التقسيم المعتمد مع منع التسريب الصارم (Data Splitting)
- **مجموعة التدريب (`train.jsonl`):** **14,000 طلب (70.0%)** — (7,000 سليم / 7,000 خبيث) | *SHA-256: `2e33aea4...`*
- **مجموعة التحقق الداخلي (`val.jsonl`):** **3,000 طلب (15.0%)** — (1,500 سليم / 1,500 خبيث) | *SHA-256: `244bb8ee...`*
- **مجموعة الاختبار المستقلة (`test.jsonl`):** **3,000 طلب (15.0%)** — (1,500 سليم / 1,500 خبيث) | *SHA-256: `10be6bb5...`*

---

## 4. التمثيل الهيكلي وميزانية الرموز (Structured Representation & Token Budget)

لتفادي دمج الطلبات بشكل عشوائي، تم اعتماد تمثيل قياسي مفصل يحدد موضع كل مكون:
```text
[METHOD] {METHOD} [PATH] {PATH} [QUERY] {QUERY} [HEADERS] {HEADERS} [COOKIES] {COOKIES} [BODY] {BODY}
```
- **استراتيجية الاقتطاع الرأسي-الذيلي (Head-Tail Truncation):** بالنسبة للطلبات ذات المتن الطويل، تم الحفاظ على أول 300 حرف وآخر 300 حرف من الـ Body مفصولة بعلامة `[TRUNCATED]` لضمان عدم ضياع الحمولات المحقونة في ذيل المتن.
- **طول السياق الأمثل (Max Length):** تم ضبط السياق بـ **180 رمزاً**، مما غطى أكثر من 95% من الطلبات بالكامل دون أي اقتطاع، وسرّع من كفاءة المعالجة بنسبة 61%.

---

## 5. معمارية النموذج والتدريب متعدد المهام (Architecture & Multi-Task Training)

- **العمود الفقري (Backbone):** `distilroberta-base` (6 طبقات Transformer، بُعد خفي 768).
- **إعادة التهيئة:** تم إسقاط رأس التصنيف السابق بالكامل وبناء رأسين مستقلين:
  1. `binary_head`: `Linear(768, 256) -> GELU -> Dropout(0.2) -> Linear(256, 2)`
  2. `category_head`: `Linear(768, 256) -> GELU -> Dropout(0.2) -> Linear(256, 11)`
- **دالة الخسارة الإجمالية (Multi-Task Loss):**
  $$\mathcal{L} = \mathcal{L}_{CrossEntropy}(\text{Binary}) + 0.5 \times \mathcal{L}_{BCEWithLogits}(\text{Categories})$$
- **المعلمات القابلة للتدريب:** تم تجميد الطبقات الثلاث السفلى وتدريب الطبقات العليا والرؤوس (21.66 مليون معامل قابل للتدريب).
- **المحسن ومعدل التعلم:** `AdamW` بمعدل تفاضلي ($4 \times 10^{-5}$ للمحول، و $1.5 \times 10^{-4}$ للرؤوس) مع جدول Cosine Decay Warmup.
- **سكريبت التدريب:** [train_distilroberta_20k.py](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2/train_distilroberta_20k.py)

---

## 6. النتائج التجريبية والمقارنة المعيارية الشاملة (Empirical Evaluation & Baseline Benchmark)

تم تقييم كِلا النموذجين على **نفس مجموعة الاختبار المستقلة بالكامل (3,000 طلب HTTP لم يرها أي نموذج أثناء التدريب)** باستخدام السكريبت:
[evaluate_distilroberta_20k.py](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2/evaluate_distilroberta_20k.py)

### 6.1 جدول المقارنة المباشرة (Side-by-Side Comparison)

| المقياس الإحصائي (Metric) | النموذج السابق (Baseline DistilRoBERTa) | النموذج الجديد (DistilRoBERTa V2) | الفارق والتحسن المحقق ($\Delta$) |
| :--- | :---: | :---: | :---: |
| **الدقة العامة (Accuracy)** | 59.93% | **97.50%** | **+37.57%** 🚀 |
| **درجة الإتقان (Precision)** | 55.61% | **99.72%** | **+44.11%** 🎯 |
| **الاستدعاء / الحساسية (Recall)** | 98.40% | **95.27%** | -3.13% (ضبط التوازن) |
| **مقياس F1-Score** | 0.7106 | **0.9744** | **+0.2638** 🔥 |
| **النوعية (Specificity)** | 21.47% | **99.73%** | **+78.26%** 🛡️ |
| **معدل الإنذارات الكاذبة (FPR)** | **78.53%** (كارثي) | **0.27%** (شبه معدوم) | **-78.26% (انخفاض 99.6%)** ✅ |
| **معدل السلبيات الكاذبة (FNR)** | 1.60% | **4.73%** | +3.13% |
| **المساحة تحت المنحنى (ROC-AUC)** | 0.8718 | **0.9970** | **+0.1252** 📈 |
| **المساحة تحت منحنى الدقة (PR-AUC)** | 0.8493 | **0.9972** | **+0.1479** 📈 |
| **مصفوفة الارتباك (Confusion Matrix)** | TN=322, FP=1178, FN=24, TP=1476 | **TN=1496, FP=4, FN=71, TP=1429** | إنذارات كاذبة: 4 فقط مقابل 1178! |

---

### 6.2 أداء النموذج على السلبيات الصعبة (Hard Negatives Breakthrough)
تضم مجموعة الاختبار **308 طلبات سليمة خادعة (Hard Negatives)** تحتوي على استعلامات SQL مشروعة، أكواد برمجية في المتن، توكنات معقدة، وأكواد HTML:
- **معدل الإنذار الكاذب للنموذج السابق:** **95.45% (294 خطأ من أصل 308!)** — النموذج القديم فشل في التمييز واعتبر كل استعلام برمجي هجوماً.
- **معدل الإنذار الكاذب لنموذج V2 الجديد:** **0.00% (0 أخطاء من أصل 308!)** — لم يرتكب النموذج الجديد أي خطأ إنذار كاذب على الإطلاق في السلبيات الصعبة!
- **نسبة انخفاض الإنذارات الكاذبة:** **100.0% انخفاض كامل**.

---

### 6.3 دقة كشف الهجمات حسب الفئة الأمنية (Attack Category Recall Breakdown)

| فئة الهجوم (Attack Category) | عدد العينات في الاختبار | عدد العينات المكتشفة | نسبة الاستدعاء (Recall) | التقييم الأمني |
| :--- | :---: | :---: | :---: | :--- |
| **Path Traversal / LFI (`PATH_TRAVERSAL`)** | 338 | 338 | **100.00%** | كشف مثالي لكافة أشكال اجتياز المسارات والـ Wrappers |
| **Cross-Site Scripting (`XSS`)** | 50 | 50 | **100.00%** | كشف مثالي للـ Polyglots والـ SVG Onload والـ DOM |
| **Server-Side Request Forgery (`SSRF`)** | 98 | 98 | **100.00%** | كشف مثالي لاستغلال بيانات السحابة والـ Loopback |
| **XML External Entity (`XXE`)** | 39 | 39 | **100.00%** | كشف مثالي لكافة حمولات DTD والكيانات الخارجية |
| **Insecure Deserialization & SSTI (`DESERIALIZATION`)**| 73 | 73 | **100.00%** | كشف مثالي لحمولات SpEL و Jinja2 و Pickle و YAML |
| **Auth & Session Tampering (`AUTH_ATTACK`)** | 98 | 98 | **100.00%** | كشف مثالي لتزوير JWT None و BOLA و Mass Assignment |
| **Header Injections (`HEADER_INJECTION`)** | 73 | 73 | **100.00%** | كشف مثالي لـ Log4Shell JNDI وتزوير Host Header |
| **Protocol Attacks (`PROTOCOL_ATTACK`)** | 49 | 49 | **100.00%** | كشف مثالي لثغرات Request Smuggling و CL.TE |
| **SQL Injection (`SQLI`)** | 304 | 298 | **98.03%** | كشف فائق لحمولات Union و Boolean و Sleep و Error |
| **Command Injection (`CMDI`)** | 396 | 357 | **90.15%** | كشف ممتاز لحمولات السلسلة والأنابيب والأوامر الفرعية |
| **Other / Mixed Anomalies (`OTHER`)** | 94 | 64 | **68.09%** | كشف مقبول للحركات الغريبة غير المصنفة |

---

### 6.4 الأداء حسب طريقة بروتوكول HTTP (HTTP Method Breakdown)

| طريقة الطلب (Method) | عدد عينات الاختبار | دقة التصنيف (Accuracy) |
| :--- | :---: | :---: |
| **`DELETE`** | 126 | **100.00%** |
| **`PUT`** | 115 | **100.00%** |
| **`PATCH`** | 102 | **100.00%** |
| **`GET`** | 1,434 | **99.58%** |
| **`POST`** | 1,223 | **94.36%** |

---

## 7. نقاط القوة والضعف (Strengths & Weaknesses Analysis)

### 💪 نقاط القوة البارزة:
1. **القضاء على الانهيار النحوي (Syntactic Domain Collapse Eliminated):** النموذج لم يعد يصاب بالهلع عند رؤية علامات ترقيم أو أكواد برمجية أو استعلامات تقنية داخل الطلب، مما خفض الـ FPR من 78.5% إلى 0.27%.
2. **فهم السياق البيني لطلب الـ HTTP:** النموذج يربط بنجاح بين الـ Method والـ Path والـ Headers والـ Body، ويميز حقن الترويسات (Log4j / Host spoofing) وحقن الأجسام (XXE / SSRF).
3. **سرعة المعالجة الفائقة (Inference Throughput):** النموذج يعالج **~100 طلب في الثانية** على وحدة المعالجة المركزية (CPU)، مما يجعله جاهزاً للفحص اللحظي.

### ⚠️ نقاط الضعف والمجالات القابلة للتحسين:
1. **فئة الهجمات غير المصنفة (`OTHER`):** حققت 68.09%؛ والسبب يعود إلى غموض بعض سجلات ModSecurity القديمة التي أطلقت قواعد شاذة بدون حمولة هجومية صريحة.
2. **الحمولات شديدة التعتيم في طلبات POST المعقدة:** حدثت 71 حالة سلبية كاذبة (False Negatives) تركزت في حمولات أوامر نظام شديدة التعتيم مدفونة داخل حقول فورم متعددة.

---

## 8. الحكم النهائي والتوصية الهندسية (Final Verdict & Recommendation)

### 🏆 الحكم النهائي:
$$\mathbf{WORTHY\ OF\ ADOPTION\ (PROVEN\ SUCCESS)}$$
**(النموذج يستحق الاعتماد الكامل في BaseeraSec كأفضل مصنف أمني لطلبات HTTP)**

- أثبتت الأدلة التجريبية بالأرقام القاطعة أن `distilroberta_nazzoor_v2` قد حل كافة المشاكل الهيكلية للنموذج السابق.
- النموذج جاهز ومحفوظ بالكامل في:
  [core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2/](file:///home/remas/Desktop/shera/baseera_sec_share/baseera_sec_clean/core/ai/models/Nazzoor_Models/distilroberta_nazzoor_v2/)
- كأفضل ممارسة أمنية وهندسية، نوصي بعدم دمجه مع CodeBERT أو LightGBM، والاحتفاظ به كـ **المحلل الأمني المستقل لسياق طلبات HTTP الكاملة (Independent HTTP Context Analyzer)**.
