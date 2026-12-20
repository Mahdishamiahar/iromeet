/**
 * IroMeet Telegram Bot (@iromeetbot) — v2 with account linking + Mini App
 * Runs on Cloudflare Workers with D1 (SQLite) storage.
 *
 * Flow:
 *   1. User opens the Mini App (web app) from the bot -> Telegram initData is verified.
 *   2. Inside the app the user registers or logs in with their own IroMeet account
 *      (email + password, against the meeting worker API).
 *   3. The session token is stored in D1, linked to the Telegram user id.
 *   4. From then on the user can create meetings from the Mini App or with /new.
 *
 * Public commands:
 *   /start          welcome + menu (with Mini App button)
 *   /new            create a meeting (requires linked account)
 *   /me             linked account info
 *   /unlink         disconnect the IroMeet account
 *   /site           landing website
 *   /app            download desktop & Android apps
 *   /help           guide
 * Admin commands (after /admin <password> once):
 *   /stats          number of registered users
 *   /broadcast TEXT send a message to all users
 */

const API = 'https://api.telegram.org';
const MEET_API = 'https://irovanai.cv';
const MEET_URL = 'https://irovanai.cv/';
const SITE_URL = 'https://iromeet.irovanai.cv';
const APP_DL_URL = 'https://github.com/Mahdishamiahar/iromeet/releases/latest';
const BOT_URL = 'https://iromeet-bot.vipzexnet.workers.dev';
// The meeting worker redirects any *.workers.dev request to irovanai.cv, so
// service-binding requests must use a neutral non-workers.dev hostname.
const MEET_HOST = 'https://meet-internal';

/* ============================ D1 helpers ============================ */

let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady || !env.BOT_DB) return;
  const s = (sql) => env.BOT_DB.prepare(sql).run();
  await s("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT, username TEXT, joined TEXT)");
  await s("CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY)");
  await s("CREATE TABLE IF NOT EXISTS accounts (tg_id INTEGER PRIMARY KEY, meet_token TEXT, meet_user_id TEXT, meet_email TEXT, meet_name TEXT, linked_at INTEGER)");
  await s("CREATE TABLE IF NOT EXISTS meetings (id INTEGER PRIMARY KEY AUTOINCREMENT, tg_id INTEGER, room_id TEXT, title TEXT, created_at INTEGER)");
  schemaReady = true;
}

/* ============================ Telegram API ============================ */

async function tg(env, method, payload) {
  const res = await fetch(API + '/bot' + env.TG_TOKEN + '/' + method, {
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

function userMenu() {
  return {
    inline_keyboard: [
      [{ text: '🧩 وب‌اپ آیرومیت (حساب و جلسه)', web_app: { url: BOT_URL + '/app' } }],
      [{ text: '🎥 جلسه جدید', callback_data: 'new' }, { text: '👤 حساب من', callback_data: 'me' }],
      [{ text: '🌐 وب‌سایت', url: SITE_URL }, { text: '💻 دانلود اپ‌ها', url: APP_DL_URL }],
      [{ text: '❓ راهنما', callback_data: 'help' }],
    ],
  };
}

/* ============================ initData verification ============================ */

async function verifyInitData(env, initData) {
  if (!initData) return null;
  try {
    const params = new URLSearchParams(initData);
    const hash = params.get('hash');
    if (!hash) return null;
    params.delete('hash');
    const pairs = [...params.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, v]) => k + '=' + v);
    const checkStr = pairs.join('\n');
    const enc = new TextEncoder();
    const secretKey = await crypto.subtle.importKey('raw', enc.encode('WebAppData'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const secret = await crypto.subtle.sign('HMAC', secretKey, enc.encode(env.TG_TOKEN));
    const hmacKey = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', hmacKey, enc.encode(checkStr));
    const hex = [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
    if (hex !== hash) return null;
    const user = JSON.parse(params.get('user') || 'null');
    const authDate = Number(params.get('auth_date') || 0);
    if (!user || !authDate || Date.now() / 1000 - authDate > 86400) return null; // 24h freshness
    return user;
  } catch (e) {
    return null;
  }
}

/* ============================ meeting API proxy ============================ */
/* Uses a Service Binding (env.MEET) when available — free-plan Workers cannot
   fetch another workers.dev Worker of the same account (error 1042). */

async function meetCall(env, path, body, token) {
  const req = new Request(MEET_HOST + path, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: 'Bearer ' + token } : {}),
    },
    body: JSON.stringify(body),
  });
  const res = env.MEET ? await env.MEET.fetch(req) : await fetch(MEET_API + path, req);
  return res.json();
}

async function meetRegister(env, email, password, name) {
  return meetCall(env, '/api/auth/register', { email, password, name });
}

async function meetLogin(env, email, password) {
  return meetCall(env, '/api/auth/login', { email, password });
}

async function meetCreateRoom(env, token, title) {
  return meetCall(env, '/api/rooms/create', { title, capacity: 50, allow_guests: true }, token);
}

function fullRoomLink(link) {
  if (!link) return MEET_URL;
  if (link.indexOf('http') === 0) return link;
  return MEET_API + link;
}

/* ============================ account helpers ============================ */

async function getAccount(env, tgId) {
  return env.BOT_DB.prepare('SELECT * FROM accounts WHERE tg_id = ?').bind(tgId).first();
}

async function linkAccount(env, tgId, token, u) {
  await env.BOT_DB.prepare(
    "INSERT INTO accounts (tg_id, meet_token, meet_user_id, meet_email, meet_name, linked_at) VALUES (?, ?, ?, ?, ?, ?) " +
    "ON CONFLICT(tg_id) DO UPDATE SET meet_token = excluded.meet_token, meet_user_id = excluded.meet_user_id, meet_email = excluded.meet_email, meet_name = excluded.meet_name, linked_at = excluded.linked_at"
  ).bind(tgId, token, u.id || '', u.email || '', u.name || '', Date.now()).run();
}

async function saveUser(env, from) {
  await env.BOT_DB.prepare(
    'INSERT OR IGNORE INTO users (id, name, username, joined) VALUES (?, ?, ?, ?)'
  ).bind(from.id, from.first_name || '', from.username || '',
    new Date().toISOString().slice(0, 10)).run();
}

async function isAdmin(env, id) {
  const row = await env.BOT_DB.prepare('SELECT 1 AS ok FROM admins WHERE id = ?').bind(id).first();
  return row !== null;
}

async function makeAdmin(env, id) {
  await env.BOT_DB.prepare('INSERT OR IGNORE INTO admins (id) VALUES (?)').bind(id).run();
}

async function broadcast(env, text) {
  const { results } = await env.BOT_DB.prepare('SELECT id FROM users').all();
  let sent = 0, failed = 0;
  for (const row of results) {
    const r = await sendMessage(env, row.id, text);
    if (r.ok) sent++; else failed++;
    await new Promise((res) => setTimeout(res, 60));
  }
  return { sent, failed };
}

/* ============================ texts ============================ */

const WELCOME =
  '👋 <b>سلام، به ربات آیرومیت خوش آمدی!</b>\n\n' +
  'آیرومیت سرویس جلسه تصویری ایرانی است: رایگان، نامحدود و تا ۵۰ نفر.\n\n' +
  '🧩 <b>وب‌اپ آیرومیت</b> — ثبت‌نام / ورود با حساب خودت و ساخت جلسه\n' +
  '🎥 <b>جلسه جدید</b> — ساخت سریع جلسه تصویری\n' +
  '🌐 <b>وب‌سایت</b> — صفحه معرفی آیرومیت\n' +
  '💻 <b>دانلود اپ‌ها</b> — ویندوز، لینوکس، مک و اندروید\n\n' +
  'دستورها: /new /me /site /app /help';

const HELP =
  '📖 <b>راهنمای آیرومیت</b>\n\n' +
  '۱. با دکمه «🧩 وب‌اپ آیرومیت» باز کن و با ایمیل و رمز خودت ثبت‌نام کن (یا وارد شو).\n' +
  '۲. حساب تو به ربات وصل می‌شود — دیگر لازم نیست دوباره وارد شوی.\n' +
  '۳. داخل وب‌اپ یا با دستور /new جلسه بساز و لینک را برای دیگران بفرست.\n' +
  '۴. دوربین و میکروفون را یک‌بار اجازه بده. جلسات نامحدود و رایگان است (تا ۵۰ نفر).\n\n' +
  'دستورها:\n' +
  '/new — جلسه جدید\n/me — اطلاعات حساب\n/unlink — قطع اتصال حساب\n/site — وب‌سایت\n/app — دانلود اپ‌ها\n/help — همین راهنما';

/* ============================ bot update handler ============================ */

async function createMeetingFor(env, tgId, title) {
  const acc = await getAccount(env, tgId);
  if (!acc) return { error: 'no_account' };
  const r = await meetCreateRoom(env, acc.meet_token, title);
  if (!r.ok) {
    if (r.code === 'auth_required' || (r.error && String(r.error).indexOf('حساب') >= 0)) return { error: 'session_expired' };
    return { error: r.error || 'خطا در ساخت جلسه' };
  }
  const link = fullRoomLink(r.room.link);
  await env.BOT_DB.prepare('INSERT INTO meetings (tg_id, room_id, title, created_at) VALUES (?, ?, ?, ?)')
    .bind(tgId, r.room.id, r.room.title, Date.now()).run();
  return { link, roomId: r.room.id, title: r.room.title };
}

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

async function cmdNew(env, chatId, from) {
  const acc = await getAccount(env, chatId);
  if (!acc) {
    await sendMessage(env, chatId,
      '🎥 برای ساخت جلسه ابتدا حساب تو به ربات وصل شود.\n\nبا دکمه زیر وب‌اپ را باز کن، با ایمیل خودت ثبت‌نام کن (یا وارد شو) و بعد جلسه بساز:',
      { reply_markup: { inline_keyboard: [[{ text: '🧩 ثبت‌نام / ورود و ساخت جلسه', web_app: { url: BOT_URL + '/app' } }]] } });
    return;
  }
  const title = 'جلسه ' + (acc.meet_name || from.first_name || 'آیرومیت');
  const r = await createMeetingFor(env, chatId, title);
  if (r.error === 'no_account' || r.error === 'session_expired') {
    await sendMessage(env, chatId, 'نشست حساب منقضی شده است. لطفاً از وب‌اپ دوباره وارد شو.',
      { reply_markup: { inline_keyboard: [[{ text: '🧩 ورود دوباره', web_app: { url: BOT_URL + '/app' } }]] } });
    return;
  }
  if (r.error) { await sendMessage(env, chatId, '❌ خطا در ساخت جلسه: ' + esc(String(r.error))); return; }
  await sendMessage(env, chatId,
    '🎥 <b>جلسه ساخته شد!</b>\n\nعنوان: ' + esc(r.title) + '\nکد جلسه: <code>' + esc(r.roomId) + '</code>\nلینک:\n' + esc(r.link),
    { reply_markup: { inline_keyboard: [[{ text: 'ورود به جلسه', url: r.link }]] } });
}

async function handleUpdate(env, update) {
  const msg = update.message || update.edited_message;
  const cb = update.callback_query;

  if (cb) {
    const chatId = cb.message.chat.id;
    await tg(env, 'answerCallbackQuery', { callback_query_id: cb.id });
    if (cb.data === 'help') await sendMessage(env, chatId, HELP);
    else if (cb.data === 'me') {
      const acc = await getAccount(env, chatId);
      if (acc) await sendMessage(env, chatId,
        '👤 <b>حساب من</b>\n\nنام: ' + esc(acc.meet_name || '-') + '\nایمیل: ' + esc(acc.meet_email || '-') +
        '\n\nبرای ساخت جلسه: /new یا دکمه وب‌اپ');
      else await sendMessage(env, chatId, 'هنوز حسابی وصل نشده است.\nبا دکمه «🧩 وب‌اپ آیرومیت» ثبت‌نام یا وارد شو.');
    }
    else if (cb.data === 'new') await cmdNew(env, chatId, cb.from || { id: chatId, first_name: '' });
    return;
  }

  if (!msg || !msg.chat) return;
  const chatId = msg.chat.id;
  const text = (msg.text || '').trim();
  const from = msg.from || { id: chatId, first_name: '' };

  await saveUser(env, from);

  if (text.indexOf('/admin') === 0) {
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

  if (text.indexOf('/stats') === 0) {
    if (!(await isAdmin(env, from.id))) { await sendMessage(env, chatId, '⛔ این دستور فقط برای مدیران است.'); return; }
    const cnt = await env.BOT_DB.prepare('SELECT COUNT(*) AS n FROM users').first();
    const accCnt = await env.BOT_DB.prepare('SELECT COUNT(*) AS n FROM accounts').first();
    await sendMessage(env, chatId, '📊 <b>آمار ربات</b>\n\nکاربران ربات: <b>' + cnt.n + '</b>\nحساب‌های متصل‌شده: <b>' + accCnt.n + '</b>');
    return;
  }

  if (text.indexOf('/broadcast') === 0 || text.indexOf('/پیام') === 0) {
    if (!(await isAdmin(env, from.id))) { await sendMessage(env, chatId, '⛔ این دستور فقط برای مدیران است.'); return; }
    const body = text.split(/\s+/).slice(1).join(' ');
    if (!body) { await sendMessage(env, chatId, 'روش استفاده: <code>/broadcast متن پیام</code>'); return; }
    const notice = '📢 <b>پیام از مدیریت آیرومیت:</b>\n\n' + body;
    const { sent, failed } = await broadcast(env, notice);
    await sendMessage(env, chatId, '✅ ارسال انجام شد.\nموفق: ' + sent + ' — ناموفق: ' + failed);
    return;
  }

  if (text.indexOf('/start') === 0) {
    await sendMessage(env, chatId, WELCOME, { reply_markup: userMenu() });
    return;
  }

  if (text.indexOf('/new') === 0 || text === 'جلسه') {
    await cmdNew(env, chatId, from);
    return;
  }

  if (text.indexOf('/me') === 0) {
    const acc = await getAccount(env, from.id);
    if (acc) {
      const mCnt = await env.BOT_DB.prepare('SELECT COUNT(*) AS n FROM meetings WHERE tg_id = ?').bind(from.id).first();
      await sendMessage(env, chatId,
        '👤 <b>حساب من</b>\n\nنام: ' + esc(acc.meet_name || '-') + '\nایمیل: ' + esc(acc.meet_email || '-') +
        '\nجلسات ساخته‌شده: <b>' + mCnt.n + '</b>\nتاریخ اتصال: ' + new Date(acc.linked_at).toISOString().slice(0, 10) +
        '\n\nبرای ساخت جلسه: /new یا دکمه وب‌اپ');
    } else {
      await sendMessage(env, chatId, 'هنوز حسابی وصل نشده است.\nبا دکمه زیر ثبت‌نام یا وارد شو:',
        { reply_markup: { inline_keyboard: [[{ text: '🧩 باز کردن وب‌اپ', web_app: { url: BOT_URL + '/app' } }]] } });
    }
    return;
  }

  if (text.indexOf('/unlink') === 0) {
    const acc = await getAccount(env, from.id);
    if (!acc) { await sendMessage(env, chatId, 'حسابی وصل نیست.'); return; }
    await env.BOT_DB.prepare('DELETE FROM accounts WHERE tg_id = ?').bind(from.id).run();
    await sendMessage(env, chatId, '✅ اتصال حساب قطع شد. برای استفاده دوباره، از وب‌اپ وارد شو.');
    return;
  }

  if (text.indexOf('/site') === 0 || text.indexOf('وب') >= 0) {
    await sendMessage(env, chatId, '🌐 وب‌سایت آیرومیت:', {
      reply_markup: { inline_keyboard: [[{ text: 'iromeet.irovanai.cv', url: SITE_URL }]] },
    });
    return;
  }

  if (text.indexOf('/app') === 0 || text.indexOf('دانلود') >= 0) {
    await sendMessage(env, chatId,
      '💻 <b>دانلود اپ‌های آیرومیت</b>\n\nویندوز (نصب‌کننده و Portable)، لینوکس، مک و اندروید:',
      { reply_markup: { inline_keyboard: [[{ text: 'صفحه دانلود', url: APP_DL_URL }]] } });
    return;
  }

  if (text.indexOf('/help') === 0) {
    await sendMessage(env, chatId, HELP);
    return;
  }

  await sendMessage(env, chatId, 'برای شروع از منوی زیر استفاده کن:', { reply_markup: userMenu() });
}

/* ============================ Mini App (web app) ============================ */
/* NOTE: this is a single-quoted JS string in the worker. Inside it:
   - `"` is written raw
   - any literal `'` is written as \'                                       */

const APP_HTML = '<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover"/><title>آیرومیت — وب‌اپ</title><link rel="preconnect" href="https://telegram.org"/><script src="https://telegram.org/js/telegram-web-app.js"><\/script><style>*{box-sizing:border-box;margin:0;padding:0;font-family:Vazirmatn,Tahoma,system-ui,sans-serif}body{background:#0e1230;color:#eef1ff;min-height:100vh;padding:16px 16px 40px;background-image:radial-gradient(900px 400px at 50% -100px,#22307a55,transparent)}header{text-align:center;padding:18px 0 8px}.logo{font-size:30px;font-weight:800;background:linear-gradient(90deg,#4c6fff,#8a5cff);-webkit-background-clip:text;background-clip:text;color:transparent}.sub{font-size:13px;color:#9aa6d8;margin-top:4px}main{max-width:440px;margin:0 auto}.card{background:#171c46;border:1px solid #2a3170;border-radius:16px;padding:16px;margin-top:14px}.tabs{display:flex;gap:8px;margin-top:14px}.tab{flex:1;text-align:center;padding:10px;border-radius:12px;background:#171c46;border:1px solid #2a3170;color:#9aa6d8;cursor:pointer;font-weight:700}.tab.on{background:linear-gradient(90deg,#4c6fff,#8a5cff);color:#fff;border-color:transparent}label{display:block;font-size:13px;color:#9aa6d8;margin:12px 2px 6px}input{width:100%;padding:12px 14px;border-radius:12px;border:1px solid #2a3170;background:#10143a;color:#eef1ff;font-size:15px;outline:none}input:focus{border-color:#4c6fff}.btn{display:block;width:100%;padding:13px;border-radius:14px;border:0;background:linear-gradient(90deg,#4c6fff,#8a5cff);color:#fff;font-size:16px;font-weight:800;margin-top:16px;cursor:pointer}.btn.gray{background:#2a3170}.btn[disabled]{opacity:.6}#msg{font-size:14px;margin-top:12px;padding:10px 12px;border-radius:12px;display:none}#msg.err{display:block;background:#3a1d2e;color:#ff9db0;border:1px solid #6e2b3f}#msg.ok{display:block;background:#153426;color:#8fe3b0;border:1px solid #256e48}.who{display:flex;align-items:center;gap:10px}.who b{font-size:16px}.who small{color:#9aa6d8;display:block;margin-top:2px}a{color:#7ea2ff}.link{word-break:break-all;font-size:14px;background:#10143a;border:1px solid #2a3170;border-radius:12px;padding:10px 12px;margin-top:10px}.row{display:flex;gap:8px;margin-top:10px}.row .btn{margin-top:0}.meet{border-top:1px solid #2a3170;padding:10px 0}.meet:first-child{border-top:0}.meet .t{font-weight:700;font-size:14px}.meet .d{font-size:12px;color:#9aa6d8;margin-top:2px}.h2{font-size:15px;font-weight:800;margin-top:16px}.hint{font-size:12px;color:#9aa6d8;margin-top:10px;line-height:1.8}.center{text-align:center}</style></head><body><header><div class="logo">آیرومیت</div><div class="sub">جلسه تصویری ایرانی — رایگان و نامحدود</div></header><main><div id="auth" style="display:none"><div class="tabs"><div class="tab on" id="tabIn" onclick="showTab(\'in\')">ورود</div><div class="tab" id="tabUp" onclick="showTab(\'up\')">ثبت‌نام</div></div><div class="card"><div id="fName" style="display:none"><label>نام و نام خانوادگی</label><input id="name" placeholder="مثلاً علی رضایی"/></div><label>ایمیل</label><input id="email" type="email" dir="ltr" placeholder="you@example.com"/><label>رمز عبور (حداقل ۶ کاراکتر)</label><input id="pass" type="password" dir="ltr"/><button class="btn" id="goBtn" onclick="go()">ورود به آیرومیت</button><div id="msg"></div></div><div class="card center hint">با ثبت‌نام، حساب تو به تلگرام وصل می‌شود و از همین‌جا می‌توانی جلسه بسازی.</div></div><div id="main" style="display:none"><div class="card who"><div><b id="wName">-</b><small id="wEmail">-</small></div></div><div class="card"><div class="h2">🎥 ایجاد جلسه جدید</div><label>عنوان جلسه</label><input id="mTitle" placeholder="مثلاً جلسه هفتگی تیم"/><button class="btn" id="mBtn" onclick="createMeet()">ایجاد جلسه</button><div id="mOut"></div></div><div class="h2">📅 جلسات اخیر</div><div class="card" id="mList"></div><button class="btn gray" onclick="logout()">قطع اتصال حساب از ربات</button></div></main><script>var TG=window.Telegram&&window.Telegram.WebApp;if(TG){TG.ready();TG.expand();}var MODE="in",LAST="",MEETS=[];function showTab(m){MODE=m;document.getElementById("tabIn").className="tab"+(m=="in"?" on":"");document.getElementById("tabUp").className="tab"+(m=="up"?" on":"");document.getElementById("fName").style.display=(m=="up"?"block":"none");document.getElementById("goBtn").textContent=(m=="up"?"ثبت‌نام و اتصال به ربات":"ورود به آیرومیت");msg("");}function msg(t,ok){var m=document.getElementById("msg");if(!t){m.className="";m.style.display="none";return;}m.className=ok?"ok":"err";m.style.display="block";m.textContent=t;}function idata(){return TG?TG.initData:"";}async function api(p,b){var r=await fetch("/api/"+p,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(b||{})});return r.json();}async function boot(){var st=await api("status",{initData:idata()});if(st&&st.linked){showMain(st.user);}else{document.getElementById("auth").style.display="block";}}async function go(){var e=document.getElementById("email").value.trim(),p=document.getElementById("pass").value,n=document.getElementById("name").value.trim();if(!e||!p){msg("ایمیل و رمز را وارد کن.");return;}if(MODE=="up"&&p.length<6){msg("رمز حداقل ۶ کاراکتر است.");return;}msg("در حال پردازش...");var r=await api("auth",{initData:idata(),mode:MODE,email:e,password:p,name:n});if(r&&r.ok){msg("✅ حساب متصل شد!",true);setTimeout(function(){showMain(r.user);},600);}else{msg((r&&r.error)||"خطا؛ دوباره امتحان کن.");}}function showMain(u){document.getElementById("auth").style.display="none";document.getElementById("main").style.display="block";document.getElementById("wName").textContent=u.name||"کاربر آیرومیت";document.getElementById("wEmail").textContent=u.email||"";loadList();}async function createMeet(){var t=document.getElementById("mTitle").value.trim()||("جلسه "+(document.getElementById("wName").textContent||"آیرومیت"));document.getElementById("mBtn").disabled=true;msg("");var r=await api("meeting",{initData:idata(),title:t});document.getElementById("mBtn").disabled=false;var out=document.getElementById("mOut");if(r&&r.ok){LAST=r.link;out.innerHTML=\'<div class="link">\'+esc(r.link)+\'</div><div class="row"><a class="btn" href="\'+esc(r.link)+\'" target="_blank">ورود به جلسه</a><button class="btn gray" onclick="copyLast()">کپی لینک</button></div>\';loadList();}else{out.innerHTML=\'\';msg((r&&r.error)||"خطا در ساخت جلسه");}}function copyLast(){if(navigator.clipboard)navigator.clipboard.writeText(LAST);if(TG)TG.showAlert("لینک کپی شد");}function openMeet(i){var l=MEETS[i].link;if(TG&&TG.openLink)TG.openLink(l);else window.open(l,"_blank");}function copyMeet(i){if(navigator.clipboard)navigator.clipboard.writeText(MEETS[i].link);if(TG)TG.showAlert("لینک کپی شد");}async function loadList(){var r=await api("meetings",{initData:idata()});var el=document.getElementById("mList");if(r&&r.ok&&r.meetings.length){MEETS=r.meetings;var h="";for(var i=0;i<MEETS.length;i++){h+=\'<div class="meet"><div class="t">\'+esc(MEETS[i].title)+\'</div><div class="d">\'+esc(MEETS[i].date)+" · کد "+esc(MEETS[i].roomId)+\'</div><div class="row"><a class="btn" href="\'+esc(MEETS[i].link)+\'" target="_blank">ورود</a><button class="btn gray" onclick="copyMeet(\'+i+\')">کپی لینک</button><button class="btn gray" onclick="openMeet(\'+i+\')">رفتن به جلسه</button></div></div>\';}el.innerHTML=h;}else{el.innerHTML=\'<div class="hint center">هنوز جلسه‌ای نساخته‌ای.</div>\';}}function esc(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");}async function logout(){var r=await api("unlink",{initData:idata()});if(r&&r.ok){document.getElementById("main").style.display="none";document.getElementById("auth").style.display="block";msg("اتصال قطع شد.",true);}}boot();<\/script></body></html>';

/* ============================ HTTP handler ============================ */

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function handleApi(request, env, path) {
  if (!env.BOT_DB) return json({ ok: false, error: 'دیتابیس متصل نیست' }, 500);
  await ensureSchema(env);
  let body = {};
  try { body = await request.json(); } catch (e) {}
  const user = await verifyInitData(env, body.initData || '');
  if (!user) return json({ ok: false, error: 'این صفحه باید از داخل تلگرام باز شود' }, 401);

  // Account status
  if (path === 'status') {
    const acc = await getAccount(env, user.id);
    return json({ ok: true, linked: !!acc, user: acc ? { name: acc.meet_name, email: acc.meet_email } : null });
  }

  // Register / login and link
  if (path === 'auth') {
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    const name = (String(body.name || '').trim() || user.first_name || 'کاربر آیرومیت').slice(0, 40);
    if (!email || !password) return json({ ok: false, error: 'ایمیل و رمز الزامی است' }, 400);
    let r;
    if (body.mode === 'register') r = await meetRegister(env, email, password, name);
    else r = await meetLogin(env, email, password);
    if (!r.ok) return json({ ok: false, error: r.error || 'خطا در احراز هویت' }, 400);
    await linkAccount(env, user.id, r.token, r.user);
    return json({ ok: true, user: { name: r.user.name, email: r.user.email } });
  }

  // Create meeting
  if (path === 'meeting') {
    const acc = await getAccount(env, user.id);
    if (!acc) return json({ ok: false, error: 'ابتدا حساب را وصل کنید' }, 400);
    const title = String(body.title || '').trim().slice(0, 60) || ('جلسه ' + (acc.meet_name || 'آیرومیت'));
    const r = await meetCreateRoom(env, acc.meet_token, title);
    if (!r.ok) {
      if (r.code === 'auth_required') return json({ ok: false, error: 'نشست منقضی شده؛ دوباره وارد شوید' }, 401);
      return json({ ok: false, error: r.error || 'خطا در ساخت جلسه' }, 400);
    }
    const link = fullRoomLink(r.room.link);
    await env.BOT_DB.prepare('INSERT INTO meetings (tg_id, room_id, title, created_at) VALUES (?, ?, ?, ?)')
      .bind(user.id, r.room.id, r.room.title, Date.now()).run();
    return json({ ok: true, link, roomId: r.room.id, title: r.room.title });
  }

  // List my meetings
  if (path === 'meetings') {
    const { results } = await env.BOT_DB.prepare(
      'SELECT room_id, title, created_at FROM meetings WHERE tg_id = ? ORDER BY created_at DESC LIMIT 10'
    ).bind(user.id).all();
    return json({
      ok: true,
      meetings: results.map((m) => ({
        roomId: m.room_id,
        title: m.title,
        date: new Date(m.created_at).toISOString().slice(0, 10),
        link: MEET_API + '/j/' + m.room_id,
      })),
    });
  }

  // Unlink
  if (path === 'unlink') {
    await env.BOT_DB.prepare('DELETE FROM accounts WHERE tg_id = ?').bind(user.id).run();
    return json({ ok: true });
  }

  return json({ ok: false, error: 'not found' }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Mini App
    if (request.method === 'GET' && url.pathname === '/app') {
      return new Response(APP_HTML, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    }

    if (request.method === 'POST' && url.pathname.startsWith('/api/')) {
      try {
        return await handleApi(request, env, url.pathname.slice(5));
      } catch (e) {
        return json({ ok: false, error: 'خطای داخلی: ' + (e && e.message ? e.message : String(e)) }, 500);
      }
    }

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
      await ensureSchema(env);
      const update = await request.json();
      await handleUpdate(env, update);
    } catch (e) {
      console.error('update error', e);
    }
    return new Response('ok');
  },
};
