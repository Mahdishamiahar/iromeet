# ربات تلگرام آیرومیت (@iromeetbot)

ربات فارسی برای کاربران و مدیریت + وب‌اپ تلگرام (Mini App)، اجرا روی Cloudflare Workers + دیتابیس D1.

## امکانات
- **اتصال حساب**: کاربر با دکمه «وب‌اپ آیرومیت» باز می‌کند، با ایمیل و رمز خودش ثبت‌نام/ورود می‌کند و حسابش به تلگرام وصل می‌شود (تأیید Telegram initData با HMAC-SHA256).
- **ساخت جلسه**: از داخل وب‌اپ یا با دستور /new — جلسه روی سرور اصلی آیرومیت ساخته و لینک `irovanai.cv/j/<code>` داده می‌شود.
- کاربران: /start (منوی دکمه‌ای + وب‌اپ)، /new، /me، /unlink، /site، /app، /help
- مدیریت (بعد از یک‌بار `/admin <ADMIN_PASSWORD>`): /stats آمار، /broadcast متن — پیام به همه

## معماری
- وب‌اپ روی همان ورکر: `GET /app` (RTL فارسی، Telegram WebApp SDK)
- API وب‌اپ: `POST /api/status|auth|meeting|meetings|unlink`
- فراخوانی سرور جلسه با **Service Binding** (`MEET` → ورکر irovan-meet)؛ دقت کن ورکر جلسه هر درخواست `*.workers.dev` غیر-websocket را به `irovanai.cv` ریدایرکت می‌کند، پس درخواست binding با هاست خنثی (`https://meet-internal`) ساخته می‌شود.
- جداول D1: `users` (کاربران ربات)، `admins`، `accounts` (اتصال حساب)، `meetings` (گفتگوهای ساخته‌شده)

## استقرار
```bash
cd telegram-bot
npm i -g wrangler
wrangler d1 create iromeet-bot-db    # database_id را در wrangler.toml بگذارید
wrangler deploy
wrangler secret put TG_TOKEN        # توکن ربات
wrangler secret put HOOK_SECRET     # رشته تصادفی برای مسیر وب‌هوک
wrangler secret put ADMIN_PASSWORD  # رمز دستور /admin
# وب‌هوک و منوی ربات:
# curl "https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://iromeet-bot.vipzexnet.workers.dev/hook/<HOOK_SECRET>"
# curl "https://api.telegram.org/bot<TOKEN>/setChatMenuButton" -d '{"menu_button":{"type":"web_app","text":"آیرومیت","web_app":{"url":"https://iromeet-bot.vipzexnet.workers.dev/app"}}}'
```
Secret ها در مخزن نیستند.
