<p align="center">
  <img src="docs/assets/logo.svg" alt="Qalaa" width="300">
</p>

<p align="center"><b>A modern, open-source, self-hosted PaaS written 100% in Rust.</b></p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL_3.0-blue"></a>
  <a href="https://github.com/robustusforeal/qalaa/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/robustusforeal/qalaa/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Rust" src="https://img.shields.io/badge/rust-2024_edition-orange?logo=rust">
  <img alt="Status: pre-alpha" src="https://img.shields.io/badge/status-pre_alpha-red">
  <a href="CONTRIBUTING.md"><img alt="PRs welcome" src="https://img.shields.io/badge/PRs-welcome-brightgreen"></a>
</p>

<p align="center"><a href="README.md">English</a></p>

<p align="center"><a href="https://qalaa.cloud">qalaa.cloud</a></p>

<div dir="rtl">

> **الحالة: pre-alpha.** اللوحة مكتملة في المرحلتين 1 و2 من حيث الشيفرة والاختبارات، لكنها لم تُجرَّب زمنًا طويلًا في بيئة حقيقية. لا تشغّلها على خادم مهم حتى الآن.

Qalaa موجّهة لمن يشغّل خوادم Docker خاصة به ويريد لوحة ويب للنشر والتراجع والنسخ الاحتياطي ومراقبة التطبيقات، دون تثبيت وكيل على تلك الخوادم ودون تسليم السيطرة لخدمة مستضافة. اللوحة والبروكسي العكسي مكتوبان بلغة Rust.

<p align="center">
  <img src="docs/assets/demo/home-en.webp" alt="الصفحة الرئيسية: الخوادم والحمل والخدمات والنسخ الاحتياطية" width="49%">
  <img src="docs/assets/demo/home-ar.webp" alt="الصفحة الرئيسية بالعربية بتخطيط من اليمين إلى اليسار" width="49%">
</p>
<p align="center">
  <img src="docs/assets/demo/servers-en.webp" alt="جدول الخوادم مع الحمل والخدمات وآخر نسخة احتياطية" width="49%">
  <img src="docs/assets/demo/search-en.webp" alt="البحث السريع في الخوادم والتطبيقات والنطاقات" width="49%">
</p>
<p align="center"><sub>لقطات من وضع العرض التجريبي للقراءة فقط ببيانات مختلقة (انظر <a href="docs/demo.md">docs/demo.md</a>).</sub></p>

## لماذا Qalaa

- **لغة واحدة.** اللوحة وعميل SSH والبروكسي جميعها بلغة Rust، فلا حاجة إلى خدمات Node تحتاج إلى ترقيع.
- **لا وكيل (agent) على خوادمك.** تتحكم Qalaa في Docker عبر SSH عادي، وتُثبَّت بصمة مفتاح الخادم عند إضافته. وتُرفَض أي بصمة مجهولة أو متغيّرة.
- **محمية افتراضيًا.** تحقق بخطوتين لكل الأدوار، وسجل تدقيق للإضافة فقط (append-only)، ولا تظهر الأسرار في argv ولا في السجلات.
- **العربية والإنجليزية منذ اليوم الأول**، بتخطيط RTL حقيقي وفحص في CI يفشل إذا نقص مفتاح ترجمة.
- **مفتوحة المصدر فعلًا.** ترخيص AGPL-3.0، والتطوير علني، والمساهمات بنظام DCO.

## المزايا

مُنجزة في الشيفرة ومغطاة باختبارات الوحدة (لم تُجرَّب بعد على خادم إنتاج حقيقي):

- [x] واجهة JSON API برموز وصول لأنظمة CI/CD، وGitHub Action للنشر بالـ digest ([docs/api.md](docs/api.md))
- [x] دخول بتحقق ثنائي إلزامي، وأدوار Owner وAdmin وViewer، ودعوات، وسجل تدقيق للإضافة فقط
- [x] إضافة الخوادم عبر SSH مع تثبيت بصمة المضيف، وتُرفَض البصمة المجهولة أو المتغيّرة
- [x] نشر بالـ digest مع فحوصات صحة وتحويل بلا توقف وتراجع
- [x] بروكسي عكسي مُدار (Pingora) بإعدادات مرقّمة الإصدارات وكشف الانحراف
- [x] أسرار مشفّرة لا تظهر في argv ولا في السجلات
- [x] بناء من مستودع Git، وسجلات صور خاصة، وقوالب خدمات
- [x] نسخ احتياطي على القرص وعلى مخزن متوافق مع S3 مع تجارب استرجاع، وتصدير مشفّر لسجل التدقيق
- [x] مراقبة وتنبيهات (بريد وwebhook وقنوات دردشة) وعرض السجلات
- [x] terminal داخل الحاوية للمالك (Owner) فقط، وتُسجَّل كل جلسة
- [x] تسجيل حاوية تعمل على الخادم كتطبيق. تسجيل فقط: لا تُوقَف الحاوية ولا يتغير اسمها ولا تُقرأ متغيرات بيئتها، وأول نشر يستبدلها
- [x] صفحة حالة عامة اختيارية للتطبيقات التي تختارها: الحالة ونسبة التوفر خلال 90 يومًا وأحدث الحوادث، دون تسجيل دخول ودون أي تفاصيل داخلية ([docs/monitoring.md](docs/monitoring.md#public-status-page))
- [x] استيراد التطبيقات من ملف تصدير لوحة أخرى: معاينة أولًا، وتسجيل فقط (لا نشر ولا طلبات شبكة)، وقيم المتغيرات مشفّرة، وإعادة الاستيراد آمنة ([docs/import.md](docs/import.md))
- [x] العربية (RTL) والإنجليزية، مع فحص في CI لمفاتيح الترجمة الناقصة
- [x] أداة سطر الأوامر `qalaa` للـ API: `login` و`apps` و`status` و`deploy` و`rollback` ([docs/cli.md](docs/cli.md))
- [x] عرض جلساتك وإنهاؤها: قائمة تميّز الجلسة الحالية، وإنهاء جلسة أو كل الجلسات الأخرى ([docs/sessions.md](docs/sessions.md))

مساحة العمل كشيفرة (workspace as code): ملف تصريحي مع خطة تُراجع قبل التطبيق ([docs/workspace.md](docs/workspace.md)). الخطة والتطبيق موجودان، والحذف والتصدير غير موجودين بعد.

## البنية

```
  المتصفح (ar / en)
       |  HTTPS + جلسة + 2FA
       v
  qalaa-web  (Leptos SSR فوق Axum)
  qalaa-core (النماذج، سجل التدقيق، Runtime trait)   <-> Postgres
  qalaa-ssh  (russh، تثبيت بصمة المضيف)
       |  SSH
       v
  خوادمك: Docker + qalaa-proxy (Pingora)
```

التفاصيل في [docs/DESIGN.md](docs/DESIGN.md) و[docs/threat-model.md](docs/threat-model.md).

## خريطة الطريق

| المرحلة | الهدف |
|---------|-------|
| 0 | المستودع والهيكل وCI وسجل التدقيق وتثبيت بصمة SSH (منجزة) |
| 1 | أول نسخة قابلة للاستخدام: دخول بـ 2FA، وإضافة خادم، ونشر بالـ digest، وتراجع (مكتوبة، بانتظار تجربة على خادم حقيقي) |
| 2 | استكمال النواة: بناء وregistry، ونسخ احتياطي مع تجارب استرجاع، ومراقبة (مكتوبة، بانتظار تجربة على خادم حقيقي) |
| 3 | التثبيت: تشغيل طويل فعلي على خادم مخصص، ومراجعة أمنية خارجية |
| 4 | الإعلان العام، وتثبيت بسطر واحد، وإصدارات موقّعة |

مخطط له أو بدأ خارج المراحل: الحذف والتصدير في [مساحة العمل كملف](docs/workspace.md)، و[فحص الصور قبل النشر](docs/image-scanning.md).

## التثبيت

> لم يُنشر أي إصدار موقّع بعد، فخط الإصدار مكتوب لكنه لم يُشغَّل على وسم حقيقي. تصف الخطوات التالية الإصدار الأول.

```bash
curl -fsSL https://raw.githubusercontent.com/robustusforeal/qalaa/main/install.sh | sudo sh
```

يتحقق المثبّت من بصمة SHA-256، ومن توقيع Sigstore إذا كانت أداة `cosign` مثبتة. وينشئ مستخدم `qalaa` ووحدة systemd والملف `/etc/qalaa/qalaa.env` فيه مفتاح `QALAA_SECRET_KEY` جديد. احتفظ بنسخة من هذا المفتاح خارج الخادم، فبدونه لا يمكن قراءة الأسرار المخزنة ولا النسخ الاحتياطية.

- [docs/install.md](docs/install.md): المتطلبات، والتثبيت اليدوي، وDocker (`ghcr.io/robustusforeal/qalaa`)، والترقية، والإزالة، ونسخ المفتاح احتياطيًا (بالإنجليزية)
- [docs/configuration.md](docs/configuration.md): كل متغيرات البيئة (بالإنجليزية)
- [docs/release.md](docs/release.md): كيف يُنشر إصدار، وكيف يُتحقق من التواقيع وقائمة المكونات SBOM (بالإنجليزية)

## بدء سريع (للتطوير)

المتطلبات: Rust (stable) وPostgres 14 أو أحدث.

```bash
cargo install cargo-leptos
rustup target add wasm32-unknown-unknown

# رابط القاعدة سر: ضعه في ملف لا في سطر الأوامر
echo 'postgres://USER:PASSWORD@localhost/qalaa' > .qalaa-db-url   # متجاهَل في git
export QALAA_DATABASE_URL_FILE=$PWD/.qalaa-db-url

cargo leptos watch -p qalaa-web     # http://127.0.0.1:3000 (الإنجليزية على /en)
```

جميع متغيرات البيئة مذكورة في [docs/configuration.md](docs/configuration.md).
إعداد Postgres المحلي وأوامر الاختبار موثّقة في [docs/development.md](docs/development.md).

تنبيه بريدي اختياري (رسالة واحدة عند فشل نشر أو تراجع، وبحد أقصى رسالة لكل تطبيق كل 10 دقائق). تُضبط هذه المتغيرات في البيئة فقط ولا تُضبط من الواجهة:

| المتغير | المعنى |
|---------|--------|
| `QALAA_SMTP_URL` | خادم SMTP، مثل `smtps://user:pass@host:465`. يحتوي على كلمة سر، فالأفضل استخدام `QALAA_SMTP_URL_FILE`. |
| `QALAA_ALERT_TO` | المستلمون، مفصولون بفواصل. تبقى التنبيهات متوقفة ما لم يُضبط هذا المتغير مع الرابط. |
| `QALAA_ALERT_FROM` | عنوان المرسِل، اختياري. الافتراضي هو أول مستلم. |
| `QALAA_PUBLIC_URL` | عنوان اللوحة، اختياري، مثل `https://qalaa.example.com`، ويُستخدم في الرابط داخل الرسالة. |
| `QALAA_ALERT_LANG` | رمز لغة رسائل التنبيه، اختياري: `ar` (الافتراضي) أو `en`. |

يستطيع Owner إرسال تنبيه تجريبي من صفحة التنبيهات.

البناء المدمج وسجل الصور والترقية المشروطة وتجربة الترحيل موصوفة في [docs/builds.md](docs/builds.md). متغير بيئة واحد يخصها:

| المتغير | المعنى |
|---------|--------|
| `QALAA_BUILD_CONCURRENCY` | عدد عمليات البناء التي تعمل معًا عبر كل التطبيقات، من 1 إلى 8. الافتراضي 2. |

النسخ الاحتياطي المجدول وتجارب الاسترجاع وتصدير سجل التدقيق موصوفة في [docs/backups.md](docs/backups.md). لا تضيف متغيرات بيئة: يُضبط مخزن S3 والأهداف والجداول من اللوحة، وتُشفَّر مفاتيح المخزن بالمفتاح `QALAA_SECRET_KEY`. احتفظ بنسخة من هذا المفتاح بعيدًا عن اللوحة، لأنه بدونه لا يمكن قراءة أي نسخة احتياطية.

المراقبة وقواعد التنبيه وwebhook التنبيهات والـ terminal المسجَّل للحاوية موصوفة في [docs/monitoring.md](docs/monitoring.md). ولا تضيف متغيرات بيئة كذلك: تستخدم التنبيهات البريدية الإعدادات أعلاه، ويُضبط عنوان webhook ومفتاح توقيعه من اللوحة ويُشفَّران بالمفتاح `QALAA_SECRET_KEY`.

الفحوصات التي يشغّلها CI (التفاصيل في [CONTRIBUTING.md](CONTRIBUTING.md)):

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --include-ignored   # يحتاج QALAA_TEST_DATABASE_URL
```

ولا يُبنى `qalaa-proxy` إلا على Linux، لأن Pingora لا تدعم Windows؛ وعلى Windows أضف `--exclude qalaa-proxy`.

## التوثيق

[التثبيت](docs/install.md)، [الإعداد](docs/configuration.md)، [البناء](docs/builds.md)، [النسخ الاحتياطي](docs/backups.md)، [المراقبة](docs/monitoring.md)، [API](docs/api.md)، [سطر الأوامر](docs/cli.md)، [العرض التجريبي](docs/demo.md)، [نموذج التهديدات](docs/threat-model.md) (بالإنجليزية).

دليل عربي من التثبيت إلى نطاق بشهادة: [docs/tutorial.ar.md](docs/tutorial.ar.md). فهرس كل الوثائق: [docs/README.md](docs/README.md).

## المساهمة

المساهمات مرحّب بها. يجب أن يحمل كل commit سطر `Signed-off-by` (نظام DCO)، ويكفي استخدام `git commit -s`. التفاصيل في [CONTRIBUTING.md](CONTRIBUTING.md).

## الإبلاغ عن الثغرات

أبلِغ عن الثغرات بشكل خاص، لا في issues عامة. التفاصيل في [SECURITY.md](SECURITY.md).

## الترخيص

[AGPL-3.0](LICENSE). يغطي الترخيص Qalaa نفسها، ولا يفرض ترخيصًا على التطبيقات التي تنشرها بها.

</div>
