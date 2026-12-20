/**
 * IroMeet Telegram Bot (@iromeetbot)
 * Persian bot for users + admin panel (stats / broadcast).
 * Runs on Cloudflare Workers with KV storage.
 *
 * Public commands:
 *   /start          welcome + menu
 *   /new            start a new meeting (link)
 *   /site           landing website
 *   /app            download desktop & Android apps
 *   /help           guide
 * Admin commands (after /admin <password> once):
 *   /stats          number of registered users
 *   /broadcast TEXT send a message to all users
 */

const API = 'https://api.telegram.org';
const SITE_URL = 'https://iromeet.irovanai.cv';
const MEET_URL = 'https://irovan-meet.vipzexnet.workers.dev/';
const APP_URL = 'https://github.com/Mahdishamiahar/iromeet/releases/latest';

function userMenu() {
  return {
    inline_keyboard: [
      [{ text: '🎥 جلسه جدید', url: MEET_URL }],
      [{ text: '🌐 وب‌سایت', url: SITE_URL }, { text: '💻 دانلود اپ‌ها', url: APP_URL }],
      [{ text: '❓ راهنما', callback_data: 'help' }],
    ],
  };
}

async function tg(env, method, payload) {
  const res = await fetch(`${API}/bot${env.TG_TOKEN}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return res.json();
}

async function sendMessage(env, chatId, text, extra = {}) {
  return tg(env, 'sendMessage', {
    chat_id: String(chatId),
    text,
    parse_mode: 'HTML',
    disable_web_page_preview: true,
    ...extra,
  });
}

const WELCOME =
  '👋 <b>سلام، به ربات آیرومیت خوش آمدی!</b>\n\n' +
  'آیرومیت سرویس جلسه تصویری ایرانی است: رایگان، نامحدود و تا ۵۰ نفر.\n\n' +
  'از دکمه‌های زیر استفاده کن:\n' +
  '🎥 <b>جلسه جدید</b> — ورود مستقیم به جلسه تصویری\n' +
  '🌐 <b>وب‌سایت</b> — صفحه معرفی آیرومیت\n' +
  '💻 <b>دانلود اپ‌ها</b> — ویندوز، لینوکس، مک و اندروید\n\n' +
  'دستورها: /new /site /app /help';

const HELP =
  '📖 <b>راهنمای آیرومیت</b>\n\n' +
  '• برای شروع جلسه روی «🎥 جلسه جدید» بزن یا به وب‌سایت برو.\n' +
  '• لینک جلسه را برای دیگران بفرست؛ با یک کلیک وارد می‌شوند.\n' +
  '• دوربین و میکروفون را یک‌بار اجازه بده.\n' +
  '• جلسات نامحدود و رایگان است (تا ۵۰ نفر).\n\n' +
  'دستورها:\n' +
  '/new — جلسه جدید\n/site — وب‌سایت\n/app — دانلود اپ‌ها\n/help — همین راهنما';

async function saveUser(env, from) {
  const key = `user:${from.id}`;
  const existing = await env.BOT_KV.get(key);
  if (!existing) {
    await env.BOT_KV.put(key, JSON.stringify({
      id: from.id,
      name: from.first_name || '',
      username: from.username || '',
      joined: new Date().toISOString().slice(0, 10),
    }));
  }
}

async function isAdmin(env, id) {
  return (await env.BOT_KV.get(`admin:${id}`)) !== null;
}

async function makeAdmin(env, id) {
  await env.BOT_KV.put(`admin:${id}`, '1');
}

async function broadcast(env, text) {
  const all = await env.BOT_KV.list({ prefix: 'user:' });
  let sent = 0, failed = 0;
  for (const key of all.keys) {
    const raw = await env.BOT_KV.get(key.name);
    if (!raw) continue;
    const u = JSON.parse(raw);
    const r = await sendMessage(env, u.id, text);
    if (r.ok) sent++; else failed++;
    await new Promise((res) => setTimeout(res, 60)); // ~15 msg/s, safely under the 30/s limit
  }
  return { sent, failed };
}

async function handleUpdate(env, update) {
  const msg = update.message || update.edited_message;
  const cb = update.callback_query;

  // Inline button presses
  if (cb) {
    const chatId = cb.message.chat.id;
    if (cb.data === 'help') {
      await tg(env, 'answerCallbackQuery', { callback_query_id: cb.id });
      await sendMessage(env, chatId, HELP);
    } else {
      await tg(env, 'answerCallbackQuery', { callback_query_id: cb.id });
    }
    return;
  }
  if (!msg || !msg.chat) return;
  const chatId = msg.chat.id;
  const text = (msg.text || '').trim();
  const from = msg.from || { id: chatId, first_name: '' };

  await saveUser(env, from);

  // /admin <password>
  if (text.startsWith('/admin')) {
    const parts = text.split(/\s+/);
    if (parts[1] && parts[1] === env.ADMIN_PASSWORD) {
      await makeAdmin(env, from.id);
      await sendMessage(env, chatId,
        '✅ <b>حالت مدیریت فعال شد.</b>\n\nدستورهای مدیریتی:\n/stats — تعداد کاربران\n/broadcast متن — پیام به همه کاربران');
    } else {
      await sendMessage(env, chatId, '❌ رمز مدیریت نادرست است.');
    }
    return;
  }

  // Admin-only commands
  if (text.startsWith('/stats')) {
    if (!(await isAdmin(env, from.id))) { await sendMessage(env, chatId, '⛔ این دستور فقط برای مدیران است.'); return; }
    const all = await env.BOT_KV.list({ prefix: 'user:' });
    await sendMessage(env, chatId, `📊 <b>آمار ربات</b>\n\nتعداد کاربران ثبت‌شده: <b>${all.keys.length}</b>`);
    return;
  }
  if (text.startsWith('/broadcast') || text.startsWith('/پیام')) {
    if (!(await isAdmin(env, from.id))) { await sendMessage(env, chatId, '⛔ این دستور فقط برای مدیران است.'); return; }
    const body = text.split(/\s+/).slice(1).join(' ');
    if (!body) { await sendMessage(env, chatId, 'روش استفاده: <code>/broadcast متن پیام</code>'); return; }
    const notice = `📢 <b>پیام از مدیریت آیرومیت:</b>\n\n${body}`;
    const { sent, failed } = await broadcast(env, notice);
    await sendMessage(env, chatId, `✅ ارسال انجام شد.\nموفق: ${sent} — ناموفق: ${failed}`);
    return;
  }

  // Public commands
  if (text.startsWith('/start')) {
    await sendMessage(env, chatId, WELCOME, { reply_markup: userMenu() });
    return;
  }
  if (text.startsWith('/new') || text.includes('جلسه')) {
    await sendMessage(env, chatId,
      '🎥 <b>جلسه جدید آیرومیت</b>\n\nروی دکمه بزن و جلسه را شروع کن — لینکش را برای دیگران بفرست:',
      { reply_markup: { inline_keyboard: [[{ text: 'شروع جلسه', url: MEET_URL }]] } });
    return;
  }
  if (text.startsWith('/site') || text.includes('وب')) {
    await sendMessage(env, chatId, '🌐 وب‌سایت آیرومیت:', {
      reply_markup: { inline_keyboard: [[{ text: 'iromeet.irovanai.cv', url: SITE_URL }]] },
    });
    return;
  }
  if (text.startsWith('/app') || text.includes('دانلود')) {
    await sendMessage(env, chatId,
      '💻 <b>دانلود اپ‌های آیرومیت</b>\n\nویندوز (نصب‌کننده و Portable)، لینوکس، مک و اندروید:',
      { reply_markup: { inline_keyboard: [[{ text: 'صفحه دانلود', url: APP_URL }]] } });
    return;
  }
  if (text.startsWith('/help')) {
    await sendMessage(env, chatId, HELP);
    return;
  }
  // Any other text → same menu
  await sendMessage(env, chatId, 'برای شروع از منوی زیر استفاده کن:', { reply_markup: userMenu() });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'GET' && url.pathname === '/') {
      return new Response('IroMeet bot is running.', { status: 200 });
    }
    if (request.method !== 'POST' || !url.pathname.startsWith('/hook/')) {
      return new Response('Not found', { status: 404 });
    }
    const secret = url.pathname.split('/')[2];
    if (!env.HOOK_SECRET || secret !== env.HOOK_SECRET) {
      return new Response('Forbidden', { status: 403 });
    }
    try {
      const update = await request.json();
      await handleUpdate(env, update);
    } catch (e) {
      console.error('update error', e);
    }
    return new Response('ok');
  },
};
