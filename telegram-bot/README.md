# ربات تلگرام آیرومیت (@iromeetbot)

ربات فارسی برای کاربران و مدیریت، اجرا روی Cloudflare Workers + KV.

## امکانات
- کاربران: /start (منوی دکمه‌ای)، /new جلسه جدید، /site وب‌سایت، /app دانلود اپ‌ها، /help
- مدیریت (بعد از یک‌بار `/admin <ADMIN_PASSWORD>`): /stats آمار کاربران، /broadcast متن — پیام به همه

## استقرار
```bash
cd telegram-bot
npm i -g wrangler   # یا npm i wrangler
wrangler kv namespace create BOT_KV   # id را در wrangler.toml بگذارید
wrangler deploy
wrangler secret put TG_TOKEN        # توکن ربات
wrangler secret put HOOK_SECRET     # رشته تصادفی برای مسیر وب‌هوک
wrangler secret put ADMIN_PASSWORD  # رمز دستور /admin
# وب‌هوک:
# curl "https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://iromeet-bot.vipzexnet.workers.dev/hook/<HOOK_SECRET>"
```
Secret ها در مخزن نیستند.
