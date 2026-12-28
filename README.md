# iromeet — Irovan Meet

وب‌سایت و اپلیکیشن اندروید جلسه‌ی تصویری ایرانی (وبRTC روی Cloudflare Workers) با پشتیبانی تماس‌های تصویری، چت، ادغام کامل با سیستم تماس اندروید.

- وب‌سایت: https://irovanai.cv
- بسته‌ی اندروید: `ir.irovan.meet`
- **نسخه‌ی 3.0 به بعد: سیستم اشتراک و پرداخت مایکت به‌طور کامل حذف شده است — همه‌ی امکانات رایگان است (جلسات نامحدود، ظرفیت تا ۵۰ نفر).**
- **نسخه‌ی 3.13: اعلان‌های لحظه‌ای در اپلیکیشن — سرویس پیش‌زمینه‌ی دائمی `AdPushService` یک WebSocket به هاب سرور (`wss://irovanai.cv/ws-hub/`) نگه می‌دارد؛ اعلان اداری با عکس در همان ثانیه به اپ می‌رسد، چه اپ باز باشد چه بسته (با اینترنت روشن). بعد از ری‌استارت گوشی هم `BootReceiver` سرویس را دوباره راه می‌اندازد. سرعت اتصال با backoff نمایی (۳ تا ۶۰ ثانیه) بازیابی می‌شود. اعلان‌های تکراری بین سه مسیر (سرویس بومی، سوکت WebView، پول ۵ دقیقه‌ای) با `adLastId` حذف می‌شوند. `WsClient.java` کلاینت WebSocket بدون کتابخانه‌ی خارجی است (RFC6455 کامل: handshake، mask، fragmentation، ping/pong).**
- **وب هم با Web Push (VAPID) حتی وقتی سایت بسته است اعلان واقعی می‌گیرد.**

## ساختار مخزن

```
app/AndroidManifest.xml            مانیفست برنامه (اجازه‌ها، سرویس‌ها، Telecom)
app/java/ir/irovan/meet/           سورس جاوا
  MainActivity.java                WebView اصلی + پل JavaScript + ثبت CallLog
  CallService.java                 اتصال Telecom (ConnectionService)
  IncomingCallActivity.java        صفحه‌ی تماس ورودی تمام‌صفحه
  MeetingService.java              سرویس پیش‌زمینه‌ی جلسه (mic/camera)
  CallLogger.java                  نوشتن/به‌روزرسانی رکورد تماس در CallLog
  LivePollReceiver.java            پول ۵ دقیقه‌ای اعلان‌های اداری (وقتی اپ بسته است) + postAd بومی
  AdPushService.java               سرویس پیش‌زمینه‌ی دائمی اعلان لحظه‌ای (WebSocket به هاب)
  WsClient.java                    کلاینت WebSocket بدون وابستگی (RFC6455)
  BootReceiver.java                راه‌اندازی دوباره‌ی سرویس بعد از ری‌استارت گوشی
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

## ورود با گوگل (Credential Manager / SiWG)

از نسخه‌ی 3.9 دکمه‌ی «ورود با گوگل» در اپلیکیشن ابتدا مسیر **بومی Credential Manager** را امتحان می‌کند (account picker داخل خود اپ، بدون مرورگر) و در صورت نبود Google Play services یا لغو کاربر، به جریان OAuth مرورگر سیستم برمی‌گردد.

تنظیمات Google Cloud Console (پروژه‌ی `irovan-meet`):

| کلاینت OAuth | نوع | شناسه | کاربرد |
|---|---|---|---|
| کلاینت وب | Web application | `585968616857-bp9ahkm4cdr8i31s65f2jd2v04hm5h78.apps.googleusercontent.com` | `serverClientId` در `GoogleNativeSignIn.java` و هم‌چنین مقدار Secret های `GOOGLE_CLIENT_ID` در Worker؛ `aud` توکن ID همین است |
| کلاینت اندروید | Android | `585968616857-a089nacig0poho3iskh2jm169s5u06u5.apps.googleusercontent.com` | فقط ثبت‌نام مجوز فراخوانی Credential Manager؛ package: `ir.irovan.meet` + SHA-1 گواهی امضا. در کد جایی استفاده نمی‌شود |

- SHA-1 گواهی امضا: `18:A0:85:8C:FE:57:60:DA:D9:53:BA:81:A4:5D:4B:F6:0B:EC:98:6E`
- SHA-256 گواهی امضا: `30:44:E5:0A:B4:77:33:1D:F2:8F:30:5F:FF:4A:E7:94:42:86:AF:CD:CD:CC:64:FF:20:25:A7:EC:03:4B:24:8E`
- بدون ثبت کلاینت اندروید (package + SHA-1) در همان پروژه‌ی GCP، account picker بومی با خطای `NoCredentialException` باز نمی‌شود.

جریان تأیید سمت سرور (`POST /api/auth/google/idtoken` در Worker): امضای RS256 در برابر JWKS گوگل (کش ۲۴ ساعته در KV)، `iss`، `aud` (کلاینت وب)، `exp` و `email_verified` بررسی می‌شود و همان سشن ۷ روزه‌ی جریان مرورگر صادر می‌گردد. `GOOGLE_CLIENT_ID` و `GOOGLE_CLIENT_SECRET` در Worker از نوع `secret_text` (Secret) هستند، نه متن ساده.

## امنیت

- keystore امضا هرگز نباید در مخزن عمومی قرار گیرد.
- کد پرداخت/اشتراک (مایکت IAB) از نسخه‌ی 3.0 به بعد کاملاً حذف شده است؛ مسیرهای `/api/premium/*` در سرور هم به‌عنوان سازگاری با نسخه‌های قدیمی، وضعیت «همه‌چیز رایگان» را برمی‌گردانند.

## نسخه 3.37 — رفع رد شدن کافه‌بازار («برنامه روی Splash Screen در حالت بارگذاری می‌ماند»)

کافه‌بازار نسخه ۳.۳۳ (versionCode 39) را روی Galaxy A26 / اندروید ۱۶ رد کرد چون برنامه روی صفحه بارگذاری می‌ماند. APK فقط یک پوسته WebView است و برنامه را زنده از Worker می‌گیرد؛ صفحه اول برای مرورگرها یک «لودر محافظت‌شده» است (کوکی `spk` ← اسکریپت `/k` ← بازکردن فشرده‌سازی ← `document.write`) که در چند مسیر بدون هیچ پیام خطا متوقف می‌شود. تغییرات:

- **Worker**: درخواست‌های APK (User-Agent حاوی `IromeetApp/` یا نشان WebView `; wv)`، یا هدر `X-Iromeet-App`) مستقیماً HTML واقعی را می‌گیرند — بدون لودر، بدون `/k`. این تغییر فوراً روی نسخه‌های نصب‌شده قبلی هم اثر می‌گذارد.
- **Worker (لودر وب)**: ضدگیر — خطای بازکردن فشرده‌سازی و `_dec` به مسیر تلاش مجدد می‌روند، زمان‌سنج ۱۲ ثانیه‌ای، پاسخ ۴۲۹ مسیر `/k` هم `_kfail` را صدا می‌زند؛ نام کش Service Worker به `irovan-shell-v9` رسید و کش‌های قدیمی در activate حذف می‌شوند.
- **Worker (تشخیص)**: `GET /api/app-launch?stage=ready|timeout|error&v=&model=&os=` بیکن راه‌اندازی APK را در جدول D1 `app_launches` ثبت می‌کند؛ خواندن با `GET /api/admin/launches` (فقط ادمین، ۱۰۰ ردیف آخر).
- **اندروید**: پسوند User-Agent ` IromeetApp/<versionCode>` و هدر `X-Iromeet-App` روی هر بارگذاری؛ پل جدید `AndroidIromeet.appReady()` که وب‌اپ بعد از اولین `render()` صدا می‌زند؛ «سگ نگهبان» بومی — اگر صفحه تا ۱۵ ثانیه آماده نشود کارت «ارتباط برقرار نشد / تلاش دوباره» نشان داده می‌شود (حداکثر ۳ بارگذاری خودکار)؛ مجوزها و پیام باتری دیگر در `onCreate` نیستند و فقط بعد از رندر صفحه پرسیده می‌شوند؛ بیکن `timeout`/`error` از سمت بومی.
- versionCode 43.

## نسخه 3.36 — حالت هوشمند اینترنت ضعیف (NetSentry) + پایدارسازی تماس

- **NetSentry (اولویت اصلی)**: موتور تشخیص اینترنت ضعیف بر پایه‌ی آمار واقعی WebRTC (RTT، درصد پکت‌لاس و نرخ فریم انکودر خروجی). روی لینک ضعیف، ویدیوی خروجی پله‌پله پایین می‌آید (HD 720p → SD → کم‌مصرف → فقط صدا) و با بهتر شدن اتصال به‌تدریج برمی‌گردد؛ هیچ‌وقت بالاتر از سقف انتخابی کاربر نمی‌رود. هاپ‌استرزیس (۲ نمونه بد برای پایین آمدن، ۵ نمونه خوب برای بالا رفتن) + کول‌داون ۸ ثانیه جلوی لرزش کیفیت را می‌گیرد.
- **حالت فقط صدا**: در اینترنت خیلی ضعیف فقط تصویر خاموش می‌شود (اتصال و صدا حفظ می‌شود، خروج از جلسه اتفاق نمی‌افتد)؛ روی کاشی محلی پیام «اینترنت ضعیف — فقط صدا» نمایش داده می‌شود.
- **بنر وضعیت**: بنر زنده‌ی بالای صفحه — زرد «کیفیت تصویر خودکار کاهش یافت» / قرمز «ویدیو خاموش شد» با دکمه‌ی «بازگشت تصویر» و میان‌بر تنظیمات کیفیت.
- **تنظیمات دستی کیفیت**: منوی «بیشتر» → «کیفیت اینترنت»: خودکار / HD / عادی SD / کم‌مصرف / فقط صدا + کلید «کم‌مصرف کردن اینترنت» (سقف SD، شروع از SD). انتخاب در localStorage ذخیره می‌شود.
- **اتصال مجدد هوشمند**: هنگام قطع موقت اینترنت، کلاینت منتظر رویداد `online` می‌ماند و همان لحظه به صندلی همان جلسه برمی‌گردد (به‌جای سوزاندن تلاش‌های ناموفق در حین آفلاین بودن). همتای تازه‌وارد هم بلافاصله تنظیمات تیر فعلی را می‌گیرد.
- **اندروید**: اعلان «جلسه در جریان» حالا مدت‌زمان زنده (chronometer) + وضعیت میکروفن را نشان می‌دهد (پل جدید `micState`). صفحه‌ی تماس ورودی تماس دوم را در حین زنگ خوردن تماس اول نمی‌اندازد (onNewIntent + singleTop). versionCode 42.

## نسخه 3.10 — پیام تبلیغاتی زنده با عکس (Broadcast Ads)

- پنل ارسال اعلان داخل سایت (Admin Panel → «ارسال اعلان تبلیغاتی»): عنوان، متن، آدرس عکس https، لینک بعد از ضربه و مخاطب (همه / فقط اندروید / فقط وب) + تاریخچه ۲۰ ارسال آخر.
- مسیر تحویل: برنامه/سایت باز → WebSocket هاب (`UserHub` Durable Object با Hibernation، بایند `HUB`) آنی؛ برنامه بسته → اپ هر ۵ دقیقه `/api/broadcasts?after=<id>` را با توکن ذخیره‌شده چک می‌کند (`LivePollReceiver`)؛ سایت بسته → هنگام باز شدن آخرین اعلان‌ها pull می‌شود.
- اندروید: اعلان بومی با `BigPictureStyle` (عکس بزرگ)، ضربه = ورود به لینک؛ دیتوپ جلوگیری از تکرار در `localStorage`/`SharedPreferences`.
- کد مرتبط: `worker/irovan-meet.js` (routes: `POST /api/admin/broadcast`، `GET /api/admin/broadcasts`، `GET /api/broadcasts`، `WS /ws-hub/`)، `app/java/ir/irovan/meet/LivePollReceiver.java`.
- APKهای امضاشده این نسخه در `dist/` قرار دارند (کلیک بازار/مایکت — هر کدام با SDK فروشگاه خودش).

## نسخه دسکتاپ (Windows / Linux / macOS)

اپ دسکتاپ آیرومیت با Electron ساخته می‌شود و به همان سرور Worker متصل است. کد: پوشه `desktop/`.

| فایل | سیستم‌عامل | توضیح |
|---|---|---|
| `IroMeet-Setup-x.y.z.exe` | ویندوز 10/11 (64bit) | نصب‌کننده با شورتکات دسکتاپ و منوی استارت |
| `IroMeet-Portable-x.y.z.exe` | ویندوز | بدون نصب، اجرای مستقیم |
| `IroMeet-x.y.z-x86_64.AppImage` | لینوکس | اجرای مستقیم (chmod +x و اجرا) |
| `IroMeet-x.y.z-x64.dmg` / `arm64.dmg` | مک | ایمیج نصب |

رابط کاربری پوسته دسکتاپ دوزبانه است (فارسی/انگلیسی، تشخیص خودکار از زبان سیستم؛ تغییر زبان از منوی برنامه → زبان رابط). دوربین، میکروفون و اعلان‌ها به‌صورت خودکار مجاز هستند.

### ساخت دستی

```bash
cd desktop
npm install
npx electron-builder --win --x64      # ویندوز (Setup + Portable) — روی لینوکس فقط Portable بدون wine ساخته می‌شود
npx electron-builder --linux AppImage --x64
npx electron-builder --mac --x64 --arm64   # فقط روی مک
```

### ساخت خودکار

با پوش کردن تگ `desktop-v*` (مثلاً `desktop-v3.36.0`) ورک‌فلو `.github/workflows/build-desktop.yml` خروجی هر سه سیستم‌عامل را می‌سازد و به همان Release در گیت‌هاب اضافه می‌کند.

نکته: برای ساخت Setup ویندوز روی لینوکس به wine نیاز است؛ بدون wine فقط Portable ساخته می‌شود (فایل `desktop/after-pack.js` آیکون و اطلاعات نسخه را بدون wine با `resedit` داخل exe جاسازی می‌کند).
