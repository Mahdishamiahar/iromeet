# iromeet — Irovan Meet

وب‌سایت و اپلیکیشن اندروید جلسه‌ی تصویری ایرانی (وبRTC روی Cloudflare Workers) با پشتیبانی تماس‌های تصویری، چت، پرداخت اشتراک از طریق مایکت و ادغام کامل با سیستم تماس اندروید.

- وب‌سایت: https://irovanai.cv
- بسته‌ی اندروید: `ir.irovan.meet`
- اشتراک ویژه: ظرفیت جلسه تا ۵۰ نفر و جلسات نامحدود (حساب رایگان: تا ۱۰ نفر و ۴۰ دقیقه)

## ساختار مخزن

```
app/AndroidManifest.xml            مانیفست برنامه (اجازه‌ها، سرویس‌ها، Telecom)
app/java/ir/irovan/meet/           سورس جاوا
  MainActivity.java                WebView اصلی + پل JavaScript + ثبت CallLog + مجوزها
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

## پرداخت اشتراک (مایکت IAB)

اشتراک با «خرید مستقیم وب» مایکت پیاده شده است (همان کانال Web Payment که SDK اندروید مایکت هم به‌عنوان جایگزین استفاده می‌کند) و در هر دو بستر وب و اپلیکیشن کار می‌کند:

1. کاربر در صفحه‌ی `/premium` پلن را انتخاب می‌کند (`Plan1` یک‌ماهه، `Plan2` سه‌ماهه).
2. سرور `POST https://developer.myket.ir/api/partners/applications/{package}/purchases/iap/start` را با هدر `X-Access-Token` فراخوانی می‌کند و URL پرداخت می‌گیرد.
3. در مرورگر (در اپ با `openExternal` در مرورگر سیستم) به URL مایکت هدایت می‌شود و پرداخت را انجام می‌دهد.
4. مایکت نتیجه را به `POST /api/premium/callback` ارسال می‌کند؛ سرور توکن خرید را با API صحت‌سنجی مایکت بررسی می‌کند (`purchaseState=0`)، روزهای اشتراک را روی حساب کاربر فعال می‌کند و محصول را مصرف (consume) می‌کند تا خرید مجدد پس از پایان اعتبار ممکن باشد.
5. جلوگیری از اعطای تکراری با کلید یکتای `purchaseToken` در دیتابیس انجام می‌شود.

نکته: طبق مستندات فعلی مایکت، محصول اشتراکی (recurring subscription) پشتیبانی نمی‌شود؛ بنابراین پلن‌ها به‌صورت محصول یک‌بارمصرف با اعتبار روزانه پیاده شده‌اند.

## مجوزهای اصلی

- `CAMERA` / `RECORD_AUDIO` — جلسه‌ی تصویری
- `READ_CALL_LOG` / `WRITE_CALL_LOG` — ثبت جلسه در تماس‌های گوشی
- `MANAGE_OWN_CALLS` — اتصال Telecom
- `FOREGROUND_SERVICE_MICROPHONE` / `FOREGROUND_SERVICE_CAMERA` — ادامه‌ی جلسه در پس‌زمینه
- `POST_NOTIFICATIONS` — اعلان تماس ورودی و «تماس در حال انجام»

## امنیت

- keystore امضا و توکن دسترسی مایکت (`X-Access-Token`) هرگز نباید در مخزن عمومی قرار گیرند.
- توکن مایکت فقط در سرور (Worker secret) استفاده می‌شود؛ هیچ‌گاه به کلاینت فرستاده نمی‌شود.
- صحت‌سنجی پرداخت فقط سرور-به-سرور انجام می‌شود؛ کال‌بک مرورگر به‌تنهایی ملاک تحویل محصول نیست.
