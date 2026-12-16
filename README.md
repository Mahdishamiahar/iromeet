# iromeet — Irovan Meet

وب‌سایت و اپلیکیشن اندروید جلسه‌ی تصویری ایرانی (وبRTC روی Cloudflare Workers) با پشتیبانی تماس‌های تصویری، چت، ادغام کامل با سیستم تماس اندروید.

- وب‌سایت: https://irovanai.cv
- بسته‌ی اندروید: `ir.irovan.meet`
- **نسخه‌ی 3.0 به بعد: سیستم اشتراک و پرداخت مایکت به‌طور کامل حذف شده است — همه‌ی امکانات رایگان است (جلسات نامحدود، ظرفیت تا ۵۰ نفر).**

## ساختار مخزن

```
app/AndroidManifest.xml            مانیفست برنامه (اجازه‌ها، سرویس‌ها، Telecom)
app/java/ir/irovan/meet/           سورس جاوا
  MainActivity.java                WebView اصلی + پل JavaScript + ثبت CallLog
  CallService.java                 اتصال Telecom (ConnectionService)
  IncomingCallActivity.java        صفحه‌ی تماس ورودی تمام‌صفحه
  MeetingService.java              سرویس پیش‌زمینه‌ی جلسه (mic/camera)
  CallLogger.java                  نوشتن/به‌روزرسانی رکورد تماس در CallLog
app/res/                           آیکون‌های لانچر
scripts/build_apk.sh               اسکریپت ساخت APK بدون Gradle
```

## ساخت APK بدون Gradle

زنجیره‌ی ساخت: `aapt2` (کامپایل و لینک منابع) → `ecj` (کامپایل جاوا) → `d8` (دکس) → `zipalign` → `apksigner`.

پیش‌نیازها:
- SDK اندروید (platform android-34، build-tools 34.0.0)
- `ecj.jar` (Eclipse Compiler for Java)
- keystore اختصاصی خودتان (فایل keystore به‌دلیل امنیت در مخزن نیست؛ حتماً همیشه با یک keystore ثابت امضا کنید تا به‌روزرسانی ممکن باشد)

مسیرها را در ابتدای `scripts/build_apk.sh` مطابق سیستم خودتان ویرایش کنید و سپس:

```bash
bash scripts/build_apk.sh
```

## مجوزهای اصلی

- `CAMERA` / `RECORD_AUDIO` — جلسه‌ی تصویری
- `READ_CALL_LOG` / `WRITE_CALL_LOG` — ثبت جلسه در تماس‌های گوشی
- `MANAGE_OWN_CALLS` — اتصال Telecom
- `FOREGROUND_SERVICE_MICROPHONE` / `FOREGROUND_SERVICE_CAMERA` — ادامه‌ی جلسه در پس‌زمینه
- `POST_NOTIFICATIONS` — اعلان تماس ورودی و «تماس در حال انجام»

## امنیت

- keystore امضا هرگز نباید در مخزن عمومی قرار گیرد.
- کد پرداخت/اشتراک (مایکت IAB) از نسخه‌ی 3.0 به بعد کاملاً حذف شده است؛ مسیرهای `/api/premium/*` در سرور هم به‌عنوان سازگاری با نسخه‌های قدیمی، وضعیت «همه‌چیز رایگان» را برمی‌گردانند.
