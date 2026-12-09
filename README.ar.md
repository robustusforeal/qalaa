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

<div dir="rtl">

> **الحالة: pre-alpha.** المرحلة 0 مجرد هيكل. ما تشغّلهاش على سيرفر مهم لحد دلوقتي.

## ليه Qalaa

- **لغة واحدة.** اللوحة وعميل SSH والبروكسي كلهم Rust. مفيش خدمات Node تحتاج ترقيع.
- **مفيش وكيل (agent) على سيرفراتك.** Qalaa بتتحكم في Docker عن طريق SSH عادي، وبصمة مفتاح السيرفر بتتثبّت وقت إضافته. أي بصمة مجهولة أو متغيّرة بتتقابل برفض.
- **آمنة افتراضياً.** تحقق بخطوتين لكل الأدوار، وسجل تدقيق append-only، والأسرار ما بتظهرش في argv ولا في السجلات.
- **عربي وإنجليزي من أول يوم**، بتخطيط RTL حقيقي وفحص في CI بيفشل لو مفتاح ترجمة ناقص.
- **مفتوحة المصدر فعلاً.** ترخيص AGPL-3.0، والتطوير علني، والمساهمات بنظام DCO.

## المزايا

اتعمل (المرحلة 0):

- [x] مساحة عمل Cargo فيها `qalaa-core` و`qalaa-ssh` و`qalaa-web` و`qalaa-proxy`
- [x] مخطط Postgres فيه `audit_log` بيمنع التعديل والحذف عن طريق trigger
- [x] عميل SSH بيشغّل `docker version` ويرفض بصمات المضيف المجهولة أو المتغيّرة
- [x] صفحة لوحة بـ Leptos SSR بتعرض السيرفرات من القاعدة، بالعربي (RTL) والإنجليزي
- [x] فحص تطابق مفاتيح الترجمة في CI
- [x] بروكسي Pingora بسيط (stub) فيه مسار صحة (Unix فقط)

مخطط له:

- [ ] تسجيل دخول بـ 2FA إجباري، وأدوار Owner وAdmin وViewer
- [ ] إضافة السيرفرات وإدارتها من الواجهة
- [ ] نشر بالـ digest، وفحوصات صحة، وتحويل بدون توقف، وتراجع
- [ ] بروكسي عكسي مُدار بإعداد مرقّم وكشف انحراف
- [ ] أسرار مشفّرة
- [ ] pg_dump يومي على القرص ومخزن متوافق مع S3، مع تجارب استرجاع
- [ ] مراقبة وتنبيهات
- [ ] terminal جوه الحاوية للـ Owner فقط وكل جلسة بتتسجل
- [ ] قوالب خدمات فوق Docker Compose

## المعمارية

```
  المتصفح (ar / en)
       |  HTTPS + جلسة + 2FA
       v
  qalaa-web  (Leptos SSR فوق Axum)
  qalaa-core (النماذج، سجل التدقيق، Runtime trait)   <-> Postgres
  qalaa-ssh  (russh، تثبيت بصمة المضيف)
       |  SSH
       v
  سيرفراتك: Docker + qalaa-proxy (Pingora)
```

التفاصيل في [docs/DESIGN.md](docs/DESIGN.md) و[docs/threat-model.md](docs/threat-model.md).

## خريطة الطريق

| المرحلة | الهدف |
|---------|-------|
| 0 | المستودع والهيكل وCI وسجل التدقيق وتثبيت بصمة SSH (الحالة دلوقتي) |
| 1 | أول نسخة قابلة للاستخدام: دخول بـ 2FA، إضافة سيرفر، نشر بالـ digest، تراجع |
| 2 | استكمال النواة: بناء وregistry، نسخ احتياطي مع تجارب استرجاع، مراقبة |
| 3 | التثبيت: تجربة طويلة حقيقية على سيرفر مخصص ومراجعة أمنية خارجية |
| 4 | الإعلان العام وتثبيت بسطر واحد وإصدارات موقّعة |

## بدء سريع (للتطوير)

المتطلبات: Rust (stable) وPostgres 14 أو أحدث.

```bash
cargo install cargo-leptos
rustup target add wasm32-unknown-unknown

# رابط القاعدة سر: حطه في ملف مش في سطر الأوامر
echo 'postgres://USER:PASSWORD@localhost/qalaa' > .qalaa-db-url   # متجاهَل في git
export QALAA_DATABASE_URL_FILE=$PWD/.qalaa-db-url

cargo leptos watch -p qalaa-web     # http://127.0.0.1:3000 (الإنجليزي على /en)
```

الفحوصات اللي بيشغّلها CI:

```bash
cargo fmt --all --check
cargo clippy --workspace --exclude qalaa-proxy -- -D warnings
cargo test --workspace --exclude qalaa-proxy
```

اختبار سجل التدقيق محتاج Postgres حقيقي: حدد `QALAA_TEST_DATABASE_URL` وشغّل الاختبارات المتجاهَلة (ignored).
`qalaa-proxy` بيبني على Linux بس (Pingora مابتدعمش Windows).

## المساهمة

المساهمات مرحّب بيها. كل commit لازم يحمل سطر `Signed-off-by` (نظام DCO): استخدم `git commit -s`. التفاصيل في [CONTRIBUTING.md](CONTRIBUTING.md).

## الأمان

بلّغ عن الثغرات بشكل خاص، مش في issues عامة. التفاصيل في [SECURITY.md](SECURITY.md).

## الترخيص

[AGPL-3.0](LICENSE). الترخيص بيغطي Qalaa نفسها، وما بيفرضش ترخيصاً على التطبيقات اللي بتنشرها بيها.

</div>
