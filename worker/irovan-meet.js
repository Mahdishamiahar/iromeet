
// ==================== Utilities ====================
function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS", "Access-Control-Allow-Headers": "Content-Type, Authorization", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", ...extra }
  });
}

// Content-Security-Policy for the app page: only our own origin plus the
// third parties the app really uses (Cloudflare RTC/TURN, pdf.js, MediaPipe,
// video embeds). Blocks any injected external script and most exfiltration.
const _CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http://127.0.0.1:* http://localhost:*; media-src 'self' data: blob:; font-src 'self'; connect-src 'self' wss: https://rtc.live.cloudflare.com https://turn.cloudflare.com https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://cloudflareinsights.com https://static.cloudflareinsights.com http://127.0.0.1:* http://localhost:*; worker-src 'self' blob: https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; frame-src https://www.youtube-nocookie.com https://www.aparat.com https://www.instagram.com; frame-ancestors 'self'; base-uri 'self'; form-action 'self'; object-src 'none'";

function genId(len = 8) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let id = "";
  const arr = new Uint8Array(len);
  crypto.getRandomValues(arr);
  for (let i = 0; i < len; i++) id += chars[arr[i] % chars.length];
  return id;
}

function genToken() {
  const arr = new Uint8Array(32);
  crypto.getRandomValues(arr);
  return Array.from(arr, b => b.toString(16).padStart(2, "0")).join("");
}

// Stored room/user passwords: new format is PBKDF2-SHA256 with a per-password random salt.
// Old values (64-hex SHA-256 with static salt, or plain text) still verify and get upgraded on login.
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(b) { return Array.from(b, x => x.toString(16).padStart(2, "0")).join(""); }
function timingSafeEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function pbkdf2Hex(password, saltHex) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: hexToBytes(saltHex), iterations: 100000 }, key, 256);
  return bytesToHex(new Uint8Array(bits));
}
async function legacyHash(password) {
  const enc = new TextEncoder();
  const buf = await crypto.subtle.digest("SHA-256", enc.encode("irovan_salt_" + password));
  return bytesToHex(new Uint8Array(buf));
}
async function hashPassword(password) {
  const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
  const hash = await pbkdf2Hex(password, salt);
  return "pbkdf2$" + salt + "$" + hash;
}
async function verifyPassword(stored, given) {
  const s = String(stored || "");
  const g = String(given || "");
  try {
    if (s.startsWith("pbkdf2$")) {
      const parts = s.split("$");
      if (parts.length !== 3) return false;
      return timingSafeEq(await pbkdf2Hex(g, parts[1]), parts[2]);
    }
    if (/^[0-9a-f]{64}$/.test(s)) return timingSafeEq(s, await legacyHash(g));
  } catch (e) { return false; }
  return s === g; // legacy plain-text room passwords
}
async function passwordMatches(stored, given) {
  if (!stored) return true;
  return verifyPassword(stored, given);
}

function parseCookies(header) {
  const cookies = {};
  if (!header) return cookies;
  header.split(";").forEach(c => {
    const [k, ...v] = c.trim().split("=");
    if (k) cookies[k] = v.join("=");
  });
  return cookies;
}

function getSession(request) {
  const authHeader = request.headers.get("Authorization");
  if (authHeader && authHeader.startsWith("Bearer ")) {
    return authHeader.substring(7);
  }
  const cookies = parseCookies(request.headers.get("Cookie"));
  return cookies.session || null;
}

async function getUser(env, token) {
  if (!token) return null;
  try {
    // Try D1 first
    let session = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT value FROM settings WHERE key = ?").bind("session:" + token).first();
      if (row) session = JSON.parse(row.value);
    } catch(e) {}
    
    // Fallback to KV
    if (!session) {
      const raw = await env.MEET_KV.get("session:" + token);
      if (raw) session = JSON.parse(raw);
    }
    
    if (!session) return null;
    if (session.expires && Date.now() > session.expires) return null;
    
    // Get user from D1
    let user = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT * FROM users WHERE id = ?").bind(session.userId).first();
      if (row) user = { id: row.id, email: row.email, name: row.name, avatar: row.avatar || "", role: row.role || "user", banned: row.banned };
    } catch(e) {}
    
    // Fallback to KV
    if (!user) {
      const userRaw = await env.MEET_KV.get("user:" + session.userId);
      if (userRaw) user = JSON.parse(userRaw);
    }
    
    if (!user) return null;
    if (user.banned) return null;
    return { ...user, token };
  } catch { return null; }
}

// Make sure the core tables exist so sign-up never fails on a fresh database
let coreReady = false;
async function ensureCore(env) {
  if (coreReady || !env.MEET_DB) return;
  const q = (sql) => env.MEET_DB.prepare(sql).run();
  await q("CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, email TEXT UNIQUE, password TEXT, name TEXT, avatar TEXT DEFAULT '', role TEXT DEFAULT 'user', banned INTEGER DEFAULT 0, created_at INTEGER)");
  await q("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)");
  await q("CREATE TABLE IF NOT EXISTS rooms (id TEXT PRIMARY KEY, title TEXT, host_id TEXT, password TEXT, capacity INTEGER DEFAULT 10, allow_guests INTEGER DEFAULT 1, created_at INTEGER, ended_at INTEGER)");
  await q("CREATE TABLE IF NOT EXISTS room_participants (id INTEGER PRIMARY KEY AUTOINCREMENT, room_id TEXT, user_id TEXT, name TEXT, joined_at INTEGER, left_at INTEGER)");
  await q("CREATE TABLE IF NOT EXISTS chat_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, room_id TEXT, user_id TEXT, name TEXT, text TEXT, created_at INTEGER)");
  for (const col of ["avatar TEXT DEFAULT ''", "role TEXT DEFAULT 'user'", "banned INTEGER DEFAULT 0", "created_at INTEGER"]) {
    try { await q("ALTER TABLE users ADD COLUMN " + col); } catch (e) {}
  }
  coreReady = true;
}

// ==================== Auth ====================
// Simple in-memory per-IP rate limiter (per isolate; good-enough brute-force protection)
const _rateMap = new Map();
function rateLimit(key, max, windowMs) {
  try {
    const now = Date.now();
    let e = _rateMap.get(key);
    if (!e || now > e.reset) { e = { count: 0, reset: now + windowMs }; _rateMap.set(key, e); }
    e.count++;
    if (_rateMap.size > 10000) _rateMap.clear();
    return e.count <= max;
  } catch (e) { return true; }
}

// ==================== Email OTP (ورود با کد ایمیل) ====================
// Sends a 6-digit code via an email API (Brevo by default, Resend optional).
// Required env: RESEND_API_KEY (Cloudflare Secret; EMAIL_API_KEY still works as a
// legacy fallback). Optional: EMAIL_PROVIDER ("brevo"|"resend"),
// EMAIL_FROM ("Irovan Meet <noreply@mail.irovanai.cv>").
const OTP_TTL_MS = 10 * 60 * 1000;   // code validity: 10 minutes
const OTP_RESEND_MS = 60 * 1000;     // resend cooldown: 60 seconds

function otpEmailHtml(code, minutes) {
  return '<!DOCTYPE html><html dir="rtl" lang="fa"><body style="margin:0;padding:0;background:#f3f4f6;font-family:Tahoma,Arial,sans-serif;">' +
    '<div style="max-width:480px;margin:0 auto;padding:24px 16px;">' +
    '<div style="background:#fff;border-radius:16px;padding:32px 24px;text-align:center;box-shadow:0 1px 3px rgba(0,0,0,.06);">' +
    '<div style="font-size:20px;font-weight:700;color:#111827;margin-bottom:6px;">Irovan Meet</div>' +
    '<div style="font-size:14px;color:#6b7280;margin-bottom:24px;">کد ورود شما</div>' +
    '<div style="font-size:34px;font-weight:800;letter-spacing:10px;direction:ltr;color:#111827;background:#f0fdf4;border:1px solid #bbf7d0;border-radius:12px;padding:16px 0;margin:0 0 20px;">' + code + '</div>' +
    '<p style="font-size:13.5px;color:#374151;line-height:2;margin:0 0 8px;">این کد تا ' + minutes + ' دقیقه معتبر است و فقط یک‌بار قابل استفاده است.</p>' +
    '<p style="font-size:12px;color:#9ca3af;line-height:1.9;margin:0;">اگر شما درخواست این کد را نداده‌اید، این ایمیل را نادیده بگیرید.</p>' +
    '</div>' +
    '<div style="text-align:center;font-size:11px;color:#9ca3af;padding-top:16px;">Irovan Meet — پیام سیستمی؛ لطفاً به این ایمیل پاسخ ندهید</div>' +
    '</div></body></html>';
}

function emailApiKey(env) { return env.RESEND_API_KEY || env.EMAIL_API_KEY || ""; }

async function sendOtpEmail(env, toEmail, code) {
  const provider = String(env.EMAIL_PROVIDER || "brevo").toLowerCase();
  const fromRaw = String(env.EMAIL_FROM || "Irovan Meet <noreply@mail.irovanai.cv>").trim();
  const fm = fromRaw.match(/^(.*?)\s*<\s*([^>]+)\s*>$/);
  const fromName = fm ? fm[1].trim() : "Irovan Meet";
  const fromEmail = (fm ? fm[2] : fromRaw).trim();
  const subject = "کد ورود Irovan Meet: " + code;
  const html = otpEmailHtml(code, Math.round(OTP_TTL_MS / 60000));
  if (provider === "resend") {
    const r = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: { "Authorization": "Bearer " + emailApiKey(env), "Content-Type": "application/json" },
      body: JSON.stringify({ from: fromName ? (fromName + " <" + fromEmail + ">") : fromEmail, to: [toEmail], subject, html })
    });
    if (!r.ok) { const t = await r.text().catch(() => ""); throw new Error("resend " + r.status + ": " + String(t).slice(0, 200)); }
    return;
  }
  // default: Brevo
  const r = await fetch("https://api.brevo.com/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": emailApiKey(env), "Content-Type": "application/json", "accept": "application/json" },
    body: JSON.stringify({ sender: { name: fromName || "Irovan Meet", email: fromEmail }, to: [{ email: toEmail }], subject, htmlContent: html })
  });
  if (!r.ok) { const t = await r.text().catch(() => ""); throw new Error("brevo " + r.status + ": " + String(t).slice(0, 200)); }
}

async function otpStoreGet(env, key) {
  try {
    const row = await env.MEET_DB.prepare("SELECT value FROM settings WHERE key = ?").bind(key).first();
    if (row) return JSON.parse(row.value);
  } catch (e) {}
  try {
    if (env.MEET_KV) { const raw = await env.MEET_KV.get(key); if (raw) return JSON.parse(raw); }
  } catch (e) {}
  return null;
}

async function otpStorePut(env, key, val, ttlSec) {
  try {
    await env.MEET_DB.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)").bind(key, JSON.stringify(val)).run();
  } catch (e) {
    try { if (env.MEET_KV) await env.MEET_KV.put(key, JSON.stringify(val), ttlSec ? { expirationTtl: ttlSec } : undefined); } catch (e2) {}
  }
}

async function otpStoreDel(env, key) {
  try { await env.MEET_DB.prepare("DELETE FROM settings WHERE key = ?").bind(key).run(); } catch (e) {}
  try { if (env.MEET_KV) await env.MEET_KV.delete(key); } catch (e) {}
}

async function handleAuth(request, env, path) {
  if (path.startsWith("/api/auth/")) { try { await ensureCore(env); } catch (e) {} }
  if (path === "/api/auth/register" && request.method === "POST") {
    const regIp = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("register:" + regIp, 5, 600000)) return json({ ok: false, error: "تلاش‌های زیاد؛ کمی بعد دوباره امتحان کنید" }, 429);
    let body = {};
    try { body = await request.json(); } catch (e) { return json({ ok: false, error: "درخواست نامعتبر است" }, 400); }
    const email = String(body.email || "").trim();
    const password = String(body.password || "");
    const name = String(body.name || "").trim().slice(0, 40);
    if (!email || !password || !name) return json({ ok: false, error: "تمام فیلدها الزامی هستند" }, 400);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ ok: false, error: "ایمیل معتبر نیست" }, 400);
    if (password.length < 6) return json({ ok: false, error: "رمز حداقل ۶ کاراکتر" }, 400);

    const userId = genToken().substring(0, 16);
    const hashed = await hashPassword(password);
    const emailLower = email.toLowerCase();

    // Use D1 instead of KV (D1 has much higher write limits)
    try {
      // Check existing user in D1
      const existing = await env.MEET_DB.prepare("SELECT id FROM users WHERE email = ?").bind(emailLower).first();
      if (existing) return json({ ok: false, error: "این ایمیل قبلاً ثبت شده" }, 409);

      // Insert into D1
      await env.MEET_DB.prepare("INSERT INTO users (id, email, password, name, role, banned, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)")
        .bind(userId, emailLower, hashed, name, "user", Date.now()).run();
    } catch(e) {
      // Fallback to KV if D1 fails
      try {
        const existing = await env.MEET_KV.get("email:" + emailLower);
        if (existing) return json({ ok: false, error: "این ایمیل قبلاً ثبت شده" }, 409);
        const user = { id: userId, email: emailLower, password: hashed, name, avatar: "", role: "user", banned: false, created_at: Date.now() };
        await env.MEET_KV.put("user:" + userId, JSON.stringify(user));
        await env.MEET_KV.put("email:" + emailLower, userId);
      } catch(e2) {
        const why = (!env.MEET_DB && !env.MEET_KV) ? "اتصال دیتابیس (MEET_DB) و KV (MEET_KV) به ورکر تنظیم نشده است" : String((e && e.message) || e2 || "");
        return json({ ok: false, error: "خطا در ثبت‌نام: " + why.slice(0, 160) }, 500);
      }
    }

    const token = genToken();
    const session = { userId, expires: Date.now() + 7 * 24 * 60 * 60 * 1000 };
    // Store session in D1 too
    try {
      await env.MEET_DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?)")
        .bind("session:" + token, JSON.stringify(session)).run();
    } catch(e) {
      try { await env.MEET_KV.put("session:" + token, JSON.stringify(session)); } catch(e2) {}
    }

    return json({ ok: true, token, user: { id: userId, name, email: emailLower, avatar: "", role: "user" } });
  }

  if (path === "/api/auth/login" && request.method === "POST") {
    const ip = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("login:" + ip, 10, 60000)) return json({ ok: false, error: "تلاش‌های زیاد؛ کمی بعد دوباره امتحان کنید" }, 429);
    const body = await request.json();
    const { email, password } = body;
    if (!email || !password) return json({ ok: false, error: "ایمیل و رمز الزامی است" }, 400);

    const emailLower = email.toLowerCase();
    
    // Try D1 first
    let user = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT * FROM users WHERE email = ?").bind(emailLower).first();
      if (row) {
        user = { id: row.id, email: row.email, password: row.password, name: row.name, avatar: row.avatar || "", role: row.role || "user", banned: row.banned };
      }
    } catch(e) {}

    // Fallback to KV
    if (!user) {
      try {
        const userId = await env.MEET_KV.get("email:" + emailLower);
        if (userId) {
          const userRaw = await env.MEET_KV.get("user:" + userId);
          if (userRaw) user = JSON.parse(userRaw);
        }
      } catch(e) {}
    }

    if (!user) return json({ ok: false, error: "کاربری با این ایمیل یافت نشد" }, 404);
    if (user.banned) return json({ ok: false, error: "حساب شما مسدود شده است" }, 403);

    const okPw = await verifyPassword(user.password, password);
    if (!okPw) return json({ ok: false, error: "رمز اشتباه است" }, 401);
    // Upgrade old SHA-256 / plain-text password to PBKDF2 transparently
    try {
      if (user.password && !String(user.password).startsWith("pbkdf2$")) {
        const upgraded = await hashPassword(password);
        try { await env.MEET_DB.prepare("UPDATE users SET password = ? WHERE id = ?").bind(upgraded, user.id).run(); } catch (e) {}
        try { const raw = await env.MEET_KV.get("user:" + user.id); if (raw) { const u2 = JSON.parse(raw); u2.password = upgraded; await env.MEET_KV.put("user:" + user.id, JSON.stringify(u2)); } } catch (e) {}
      }
    } catch (e) {}

    const token = genToken();
    const session = { userId: user.id, expires: Date.now() + 7 * 24 * 60 * 60 * 1000 };
    try {
      await env.MEET_DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?)")
        .bind("session:" + token, JSON.stringify(session)).run();
    } catch(e) {
      try { await env.MEET_KV.put("session:" + token, JSON.stringify(session)); } catch(e2) {}
    }

    return json({ ok: true, token, user: { id: user.id, name: user.name, email: user.email, avatar: user.avatar || "", role: user.role } });
  }

  if (path === "/api/auth/logout" && request.method === "POST") {
    const token = getSession(request);
    if (token) {
      // Invalidate the session in BOTH stores, otherwise the token stays
      // valid for days inside D1 even after logout.
      try { await env.MEET_KV.delete("session:" + token); } catch(e) {}
      try { await env.MEET_DB.prepare("DELETE FROM settings WHERE key = ?").bind("session:" + token).run(); } catch(e) {}
    }
    return json({ ok: true });
  }

  // ==================== Email OTP endpoints ====================
  if (path === "/api/auth/email-otp/request" && request.method === "POST") {
    if (!emailApiKey(env)) return json({ ok: false, error: "ورود با کد ایمیل هنوز فعال نشده است" }, 503);
    const oip = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("otpreq:" + oip, 8, 3600000)) return json({ ok: false, error: "تلاش‌های زیاد؛ یک ساعت دیگر امتحان کنید" }, 429);
    let body = {}; try { body = await request.json(); } catch (e) {}
    const email = String(body.email || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ ok: false, error: "ایمیل معتبر نیست" }, 400);
    const okey = "otp:" + email;
    const prev = await otpStoreGet(env, okey);
    const now = Date.now();
    if (prev && prev.s && now - prev.s < OTP_RESEND_MS) {
      const wait = Math.ceil((OTP_RESEND_MS - (now - prev.s)) / 1000);
      return json({ ok: false, error: "کد قبلاً ارسال شده؛ " + wait + " ثانیه دیگر امتحان کنید", wait }, 429);
    }
    const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
    try { await sendOtpEmail(env, email, code); }
    catch (e) { return json({ ok: false, error: "ارسال ایمیل ناموفق بود؛ بعداً امتحان کنید" }, 502); }
    await otpStorePut(env, okey, { c: code, e: now + OTP_TTL_MS, a: 0, s: now }, Math.ceil(OTP_TTL_MS / 1000) + 60);
    return json({ ok: true, expires: Math.round(OTP_TTL_MS / 1000) });
  }

  if (path === "/api/auth/email-otp/verify" && request.method === "POST") {
    if (!emailApiKey(env)) return json({ ok: false, error: "ورود با کد ایمیل هنوز فعال نشده است" }, 503);
    const vip = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("otpver:" + vip, 20, 600000)) return json({ ok: false, error: "تلاش‌های زیاد؛ کمی بعد امتحان کنید" }, 429);
    let body = {}; try { body = await request.json(); } catch (e) {}
    const email = String(body.email || "").trim().toLowerCase();
    const code = String(body.code || "").trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(code)) return json({ ok: false, error: "ایمیل یا کد نامعتبر است" }, 400);
    const okey = "otp:" + email;
    const rec = await otpStoreGet(env, okey);
    if (!rec || !rec.c || Date.now() > rec.e) { await otpStoreDel(env, okey); return json({ ok: false, error: "کد منقضی شده؛ کد جدید بگیرید" }, 400); }
    if (rec.c !== code) {
      rec.a = (rec.a || 0) + 1;
      if (rec.a >= 5) { await otpStoreDel(env, okey); return json({ ok: false, error: "۵ تلاش ناموفق؛ لطفاً کد جدید بگیرید" }, 400); }
      await otpStorePut(env, okey, rec, Math.ceil(OTP_TTL_MS / 1000) + 60);
      return json({ ok: false, error: "کد اشتباه است؛ " + (5 - rec.a) + " تلاش باقی مانده" }, 401);
    }
    await otpStoreDel(env, okey);
    // Find or create the account (OTP proves ownership of the mailbox)
    let user = null, created = false;
    try {
      const row = await env.MEET_DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
      if (row) user = { id: row.id, email: row.email, name: row.name, avatar: row.avatar || "", role: row.role || "user", banned: row.banned };
    } catch (e) {}
    if (!user && env.MEET_KV) {
      try { const uid = await env.MEET_KV.get("email:" + email); if (uid) { const raw = await env.MEET_KV.get("user:" + uid); if (raw) user = JSON.parse(raw); } } catch (e) {}
    }
    if (!user) {
      created = true;
      const uid = genToken().substring(0, 16);
      const name = (email.split("@")[0] || "کاربر").slice(0, 30);
      const rndPass = await hashPassword(genToken() + genToken()); // unusable for password login
      try {
        await env.MEET_DB.prepare("INSERT INTO users (id, email, password, name, role, banned, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)")
          .bind(uid, email, rndPass, name, "user", Date.now()).run();
      } catch (e) {
        const uobj = { id: uid, email, password: rndPass, name, avatar: "", role: "user", banned: false, created_at: Date.now() };
        try { if (env.MEET_KV) { await env.MEET_KV.put("user:" + uid, JSON.stringify(uobj)); await env.MEET_KV.put("email:" + email, uid); } }
        catch (e2) { return json({ ok: false, error: "خطا در ساخت حساب؛ بعداً امتحان کنید" }, 500); }
      }
      user = { id: uid, email, name, avatar: "", role: "user", banned: false };
    }
    if (user.banned) return json({ ok: false, error: "حساب شما مسدود شده است" }, 403);
    const otoken = genToken();
    const osession = { userId: user.id, expires: Date.now() + 7 * 24 * 60 * 60 * 1000 };
    try {
      await env.MEET_DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?)").bind("session:" + otoken, JSON.stringify(osession)).run();
    } catch (e) {
      try { if (env.MEET_KV) await env.MEET_KV.put("session:" + otoken, JSON.stringify(osession)); } catch (e2) {}
    }
    return json({ ok: true, token: otoken, created, user: { id: user.id, name: user.name, email: user.email, avatar: user.avatar || "", role: user.role } });
  }

  // ==================== Google OAuth (sign-in / sign-up) ====================
  if (path === "/api/auth/config" && request.method === "GET") {
    return json({ ok: true, google: !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET), emailOtp: !!emailApiKey(env) });
  }

  if (path === "/api/auth/google/start" && request.method === "GET") {
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) return json({ ok: false, error: "ورود با گوگل هنوز پیکربندی نشده است" }, 503);
    const gip = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("gstart:" + gip, 20, 60000)) return json({ ok: false, error: "تلاش‌های زیاد؛ کمی بعد امتحان کنید" }, 429);
    const gapp = new URL(request.url).searchParams.get("app") === "1" ? 1 : 0;
    const gstate = genToken() + genToken();
    const gst = { app: gapp, expires: Date.now() + 600000 };
    try {
      await env.MEET_DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?)").bind("gstate:" + gstate, JSON.stringify(gst)).run();
    } catch (e) {
      try { await env.MEET_KV.put("gstate:" + gstate, JSON.stringify(gst)); } catch (e2) {}
    }
    const redirectUri = new URL(request.url).origin + "/api/auth/google/callback";
    const gqp = new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "openid email profile",
      state: gstate,
      prompt: "select_account",
    });
    return Response.redirect("https://accounts.google.com/o/oauth2/v2/auth?" + gqp.toString(), 302);
  }

  if (path === "/api/auth/google/callback" && request.method === "GET") {
    const gu = new URL(request.url);
    const gback = (msg) => Response.redirect(gu.origin + "/#gerr=" + encodeURIComponent(msg || "خطا"), 302);
    const code = gu.searchParams.get("code") || "";
    const state = gu.searchParams.get("state") || "";
    if (gu.searchParams.get("error")) return gback("ورود با گوگل لغو شد");
    if (!code || !state) return gback("پارامتر نامعتبر");
    if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET) return gback("پیکربندی ناقص ورود با گوگل");
    // consume the one-time state (10-minute validity)
    let gst = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT value FROM settings WHERE key = ?").bind("gstate:" + state).first();
      if (row) { gst = JSON.parse(row.value); await env.MEET_DB.prepare("DELETE FROM settings WHERE key = ?").bind("gstate:" + state).run(); }
    } catch (e) {}
    if (!gst) {
      try {
        const raw = await env.MEET_KV.get("gstate:" + state);
        if (raw) { gst = JSON.parse(raw); await env.MEET_KV.delete("gstate:" + state); }
      } catch (e) {}
    }
    if (!gst || (gst.expires && Date.now() > gst.expires)) return gback("نشست ورود منقضی شد؛ دوباره تلاش کنید");
    // exchange the authorization code for tokens
    let gtok = null;
    try {
      const rr = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          code: code,
          client_id: env.GOOGLE_CLIENT_ID,
          client_secret: env.GOOGLE_CLIENT_SECRET,
          redirect_uri: gu.origin + "/api/auth/google/callback",
          grant_type: "authorization_code",
        }).toString(),
      });
      gtok = await rr.json();
    } catch (e) {}
    if (!gtok || !gtok.access_token) return gback("تبدیل کد گوگل ناموفق بود");
    let gprofile = null;
    try {
      const pr = await fetch("https://openidconnect.googleapis.com/v1/userinfo", { headers: { Authorization: "Bearer " + gtok.access_token } });
      gprofile = await pr.json();
    } catch (e) {}
    if (!gprofile || !gprofile.email) return gback("دریافت اطلاعات حساب گوگل ناموفق بود");
    if (gprofile.email_verified === false) return gback("ایمیل حساب گوگل تأیید نشده است");
    const gEmail = String(gprofile.email).toLowerCase();
    try { await ensureCore(env); } catch (e) {}
    let guser = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT * FROM users WHERE email = ?").bind(gEmail).first();
      if (row) guser = { id: row.id, email: row.email, password: row.password, name: row.name, avatar: row.avatar || "", role: row.role || "user", banned: row.banned };
    } catch (e) {}
    if (!guser) {
      try {
        const uid = await env.MEET_KV.get("email:" + gEmail);
        if (uid) { const raw = await env.MEET_KV.get("user:" + uid); if (raw) guser = JSON.parse(raw); }
      } catch (e) {}
    }
    if (guser && guser.banned) return gback("حساب شما مسدود شده است");
    if (!guser) {
      // first Google login with this e-mail -> the account is created automatically
      guser = { id: genToken().substring(0, 16), email: gEmail, password: "google$" + genToken(),
        name: String(gprofile.name || gEmail.split("@")[0]).trim().slice(0, 40) || "کاربر",
        avatar: "", role: "user", banned: 0, created_at: Date.now() };
      try {
        await env.MEET_DB.prepare("INSERT INTO users (id, email, password, name, role, banned, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)")
          .bind(guser.id, guser.email, guser.password, guser.name, guser.role, guser.created_at).run();
      } catch (e) {
        try { await env.MEET_KV.put("user:" + guser.id, JSON.stringify(guser)); await env.MEET_KV.put("email:" + guser.email, guser.id); }
        catch (e2) { return gback("خطا در ساخت حساب"); }
      }
    }
    const gtoken = genToken();
    const gsession = { userId: guser.id, expires: Date.now() + 7 * 24 * 60 * 60 * 1000 };
    try {
      await env.MEET_DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?)").bind("session:" + gtoken, JSON.stringify(gsession)).run();
    } catch (e) {
      try { await env.MEET_KV.put("session:" + gtoken, JSON.stringify(gsession)); } catch (e2) {}
    }
    if (gst.app) {
      // return to the Android app through the irovan:// deep link (Chrome intent
      // with a website fallback so nothing breaks when the app is not installed)
      const fb = encodeURIComponent(gu.origin + "/#g=" + gtoken);
      return new Response("", { status: 302, headers: { "Location": "intent://auth?t=" + gtoken + "#Intent;scheme=irovan;package=ir.irovan.meet;S.browser_fallback_url=" + fb + ";end" } });
    }
    return Response.redirect(gu.origin + "/#g=" + gtoken, 302);
  }

  // ==== Google ID token verification (Android Credential Manager path) ====
  // The app gets a Google ID token natively (Sign in with Google through
  // Credential Manager) and POSTs it here; we verify it per Google's backend
  // auth rules — RS256 signature against Google's JWKS, iss, aud (our client
  // id), exp, email_verified — then reuse the exact same user/session logic
  // as the OAuth callback.
  if (path === "/api/auth/google/idtoken" && request.method === "POST") {
    if (!env.GOOGLE_CLIENT_ID) return json({ ok: false, error: "ورود با گوگل هنوز پیکربندی نشده است" }, 503);
    const tip = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("gidt:" + tip, 20, 60000)) return json({ ok: false, error: "تلاش‌های زیاد؛ کمی بعد امتحان کنید" }, 429);
    let gbody = null;
    try { gbody = await request.json(); } catch (e) {}
    const cred = gbody && typeof gbody.credential === "string" ? gbody.credential : "";
    const gparts = cred.split(".");
    if (!cred || gparts.length !== 3) return json({ ok: false, error: "توکن نامعتبر" }, 400);
    const gb64d = (s) => {
      s = s.replace(/-/g, "+").replace(/_/g, "/");
      while (s.length % 4) s += "=";
      return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(s), (c) => c.charCodeAt(0))));
    };
    let ghead = null, gclaims = null;
    try { ghead = gb64d(gparts[0]); gclaims = gb64d(gparts[1]); } catch (e) {}
    if (!ghead || !gclaims || ghead.alg !== "RS256") return json({ ok: false, error: "توکن نامعتبر" }, 400);
    // Google's public keys (cached in KV for a day; refetched on unknown kid)
    let gjwks = null;
    try { const gc = await env.MEET_KV.get("google_jwks"); if (gc) gjwks = JSON.parse(gc); } catch (e) {}
    if (!gjwks || !gjwks.keys) {
      try {
        const jr = await fetch("https://www.googleapis.com/oauth2/v3/certs");
        gjwks = await jr.json();
        try { await env.MEET_KV.put("google_jwks", JSON.stringify(gjwks), { expirationTtl: 86400 }); } catch (e2) {}
      } catch (e) {}
    }
    let gk = gjwks && gjwks.keys ? gjwks.keys.find((k) => k.kid === ghead.kid) : null;
    if (!gk && gjwks && gjwks.keys) {
      // cache is stale (Google rotated keys) -> fetch once and retry
      try {
        const jr2 = await fetch("https://www.googleapis.com/oauth2/v3/certs");
        gjwks = await jr2.json();
        try { await env.MEET_KV.put("google_jwks", JSON.stringify(gjwks), { expirationTtl: 86400 }); } catch (e2) {}
        gk = gjwks.keys.find((k) => k.kid === ghead.kid);
      } catch (e) {}
    }
    if (!gk) return json({ ok: false, error: "کلید امضا یافت نشد" }, 401);
    const gb64u = (s) => {
      s = s.replace(/-/g, "+").replace(/_/g, "/");
      while (s.length % 4) s += "=";
      return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
    };
    let gsigOk = false;
    try {
      const gkey = await crypto.subtle.importKey("jwk", gk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      gsigOk = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", gkey, gb64u(gparts[2]), new TextEncoder().encode(gparts[0] + "." + gparts[1]));
    } catch (e) {}
    if (!gsigOk) return json({ ok: false, error: "امضای توکن معتبر نیست" }, 401);
    if (!["accounts.google.com", "https://accounts.google.com"].includes(String(gclaims.iss))) return json({ ok: false, error: "صادرکننده نامعتبر" }, 401);
    if (String(gclaims.aud) !== String(env.GOOGLE_CLIENT_ID)) return json({ ok: false, error: "مخاطب توکن نامعتبر است" }, 401);
    if (!gclaims.exp || Date.now() / 1000 > Number(gclaims.exp)) return json({ ok: false, error: "توکن منقضی است" }, 401);
    if (!gclaims.email || gclaims.email_verified === false) return json({ ok: false, error: "ایمیل حساب گوگل تأیید نشده است" }, 401);
    const gnEmail = String(gclaims.email).toLowerCase();
    try { await ensureCore(env); } catch (e) {}
    let gnuser = null;
    try {
      const grow = await env.MEET_DB.prepare("SELECT * FROM users WHERE email = ?").bind(gnEmail).first();
      if (grow) gnuser = { id: grow.id, email: grow.email, password: grow.password, name: grow.name, avatar: grow.avatar || "", role: grow.role || "user", banned: grow.banned };
    } catch (e) {}
    if (!gnuser) {
      try {
        const guid = await env.MEET_KV.get("email:" + gnEmail);
        if (guid) { const graw = await env.MEET_KV.get("user:" + guid); if (graw) gnuser = JSON.parse(graw); }
      } catch (e) {}
    }
    if (gnuser && gnuser.banned) return json({ ok: false, error: "حساب شما مسدود شده است" }, 403);
    if (!gnuser) {
      gnuser = { id: genToken().substring(0, 16), email: gnEmail, password: "google$" + genToken(),
        name: String(gclaims.name || gnEmail.split("@")[0]).trim().slice(0, 40) || "کاربر",
        avatar: String(gclaims.picture || ""), role: "user", banned: 0, created_at: Date.now() };
      try {
        await env.MEET_DB.prepare("INSERT INTO users (id, email, password, name, role, banned, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)")
          .bind(gnuser.id, gnuser.email, gnuser.password, gnuser.name, gnuser.role, gnuser.created_at).run();
      } catch (e) {
        try { await env.MEET_KV.put("user:" + gnuser.id, JSON.stringify(gnuser)); await env.MEET_KV.put("email:" + gnuser.email, gnuser.id); }
        catch (e2) { return json({ ok: false, error: "خطا در ساخت حساب" }, 500); }
      }
    }
    const gntoken = genToken();
    const gnsession = { userId: gnuser.id, expires: Date.now() + 7 * 24 * 60 * 60 * 1000 };
    try {
      await env.MEET_DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?)").bind("session:" + gntoken, JSON.stringify(gnsession)).run();
    } catch (e) {
      try { await env.MEET_KV.put("session:" + gntoken, JSON.stringify(gnsession)); } catch (e2) {}
    }
    return json({ ok: true, token: gntoken, email: gnuser.email, name: gnuser.name });
  }

  return null;
}

// ==================== Rooms ====================

let extraReady = false;
async function ensureExtra(env) {
  if (extraReady) return;
  await env.MEET_DB.prepare("CREATE TABLE IF NOT EXISTS meet_extra (key TEXT PRIMARY KEY, value TEXT)").run();
  extraReady = true;
}
// Per-room extras: scheduled time and link expiry
async function getRoomX(env, roomId) {
  try {
    await ensureExtra(env);
    const row = await env.MEET_DB.prepare("SELECT value FROM meet_extra WHERE key = ?").bind("roomx:" + roomId).first();
    return row ? JSON.parse(row.value) : null;
  } catch(e) { return null; }
}

async function handleRooms(request, env, path, user) {
  // Create room
  if (path === "/api/rooms/create" && request.method === "POST") {
    if (!user) return json({ ok: false, code: "auth_required", error: "برای ایجاد جلسه ابتدا حساب بسازید یا وارد شوید" }, 401);
    const body = await request.json();
    const { title, password, capacity, allow_guests } = body;
    const schedAt = Number(body.scheduled_at) || 0;
    const expH = Number(body.expires_hours) || 0;
    const roomId = genId(8);
    const room = {
      id: roomId,
      title: title || "جلسه بدون عنوان",
      host_id: user ? user.id : null,
      host_name: user ? user.name : (body.host_name || "مهمان"),
      password: password ? await hashPassword(password) : "",
      capacity: Math.min(Math.max(parseInt(capacity) || 10, 2), 50),
      allow_guests: allow_guests !== false,
      created_at: Date.now(),
      ended_at: null
    };
    // Store in D1 first (higher limits)
    try {
      await env.MEET_DB.prepare("INSERT INTO rooms (id, title, host_id, password, capacity, allow_guests, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(roomId, room.title, room.host_id, room.password, room.capacity, room.allow_guests ? 1 : 0, Date.now()).run();
    } catch(e) {}
    // Also try KV (best effort)
    try { await env.MEET_KV.put("room:" + roomId, JSON.stringify(room)); } catch(e) {}

    if (schedAt || expH) {
      try {
        await ensureExtra(env);
        const base = schedAt > Date.now() ? schedAt : Date.now();
        const rx = { scheduled_at: schedAt || null, expires_at: expH > 0 ? base + Math.min(expH, 24 * 30) * 3600000 : null };
        await env.MEET_DB.prepare("INSERT OR REPLACE INTO meet_extra (key, value) VALUES (?, ?)").bind("roomx:" + roomId, JSON.stringify(rx)).run();
        if (schedAt) {
          await env.MEET_DB.prepare("INSERT OR REPLACE INTO meet_extra (key, value) VALUES (?, ?)")
            .bind("sched:" + user.id + ":" + roomId, JSON.stringify({ id: roomId, title: room.title, at: schedAt })).run();
        }
      } catch(e) {}
    }

    return json({ ok: true, room: { id: roomId, title: room.title, link: "/j/" + roomId, scheduled_at: schedAt || null } });
  }

  // Join room
  if (path.match(/^\/api\/rooms\/join/) && request.method === "POST") {
    const joinIp = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("join:" + joinIp, 20, 60000)) return json({ ok: false, error: "تلاش‌های زیاد؛ کمی بعد دوباره امتحان کنید" }, 429);
    const body = await request.json();
    const { room_id, password, name } = body;
    if (!room_id) return json({ ok: false, error: "کد جلسه الزامی است" }, 400);

    // Try D1 first, fallback to KV
    let room = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT * FROM rooms WHERE id = ?").bind(room_id).first();
      if (row) {
        room = { id: row.id, title: row.title, host_id: row.host_id, password: row.password || "", capacity: row.capacity || 10, allow_guests: row.allow_guests !== 0, created_at: row.created_at, ended_at: row.ended_at };
      }
    } catch(e) {}
    if (!room) {
      const roomRaw = await env.MEET_KV.get("room:" + room_id);
      if (roomRaw) room = JSON.parse(roomRaw);
    }
    if (!room) return json({ ok: false, error: "جلسه‌ای با این کد یافت نشد" }, 404);

    if (room.ended_at) return json({ ok: false, error: "این جلسه پایان یافته است" }, 410);
    const rxJoin = await getRoomX(env, room_id);
    if (rxJoin && rxJoin.expires_at && Date.now() > rxJoin.expires_at) return json({ ok: false, error: "زمان اعتبار لینک این جلسه تمام شده است" }, 410);
    if (room.password && !(await passwordMatches(room.password, password))) return json({ ok: false, error: "رمز جلسه اشتباه است" }, 403);

    // Get participant count from Durable Object
    const doId = env.MEET_ROOM.idFromName(room_id);
    const doStub = env.MEET_ROOM.get(doId);
    const countResp = await doStub.fetch("https://do/count");
    const countData = await countResp.json();
    // subscription system removed: every room can hold up to 50 people
    const joinCap = Math.min(room.capacity || 50, 50);
    if (countData.count >= joinCap) return json({ ok: false, error: "ظرفیت جلسه تکمیل شده" }, 403);

    return json({ ok: true, room: { id: room.id, title: room.title, capacity: room.capacity, allow_guests: room.allow_guests, host_premium: true } });
  }

  // Meetings I host or joined, with live status
  if (path === "/api/my-meetings" && request.method === "GET") {
    if (!user) return json({ ok: false, error: "ورود لازم است" }, 401);
    try {
      const rs = await env.MEET_DB.prepare("SELECT id, title, host_id, created_at, ended_at FROM rooms WHERE host_id = ? OR id IN (SELECT room_id FROM room_participants WHERE user_id = ?) ORDER BY created_at DESC LIMIT 40")
        .bind(user.id, user.id).all();
      const now = Date.now();
      const items = await Promise.all((rs.results || []).map(async (r) => {
        const rx = await getRoomX(env, r.id);
        let count = 0;
        if (!r.ended_at) {
          try {
            const resp = await env.MEET_ROOM.get(env.MEET_ROOM.idFromName(r.id)).fetch("https://do/count");
            count = (await resp.json()).count || 0;
          } catch (e) {}
        }
        const sched = rx && rx.scheduled_at ? rx.scheduled_at : 0;
        let status = "waiting";
        if (r.ended_at || (rx && rx.expires_at && now > rx.expires_at)) status = "ended";
        else if (sched && sched > now + 60000 && count === 0) status = "upcoming";
        else if (count > 0) status = "live";
        return { id: r.id, title: r.title, status, count, scheduled_at: sched || null, created_at: r.created_at, ended_at: r.ended_at || null, is_host: r.host_id === user.id };
      }));
      return json({ ok: true, items });
    } catch (e) { return json({ ok: true, items: [] }); }
  }

  // My scheduled meetings
  if (path === "/api/schedule" && request.method === "GET") {
    if (!user) return json({ ok: false, error: "ورود لازم است" }, 401);
    try {
      await ensureExtra(env);
      const rows = await env.MEET_DB.prepare("SELECT value FROM meet_extra WHERE key LIKE ?").bind("sched:" + user.id + ":%").all();
      const items = (rows.results || []).map(r => { try { return JSON.parse(r.value); } catch(e) { return null; } }).filter(Boolean);
      items.sort((a, b) => a.at - b.at);
      return json({ ok: true, items });
    } catch(e) { return json({ ok: true, items: [] }); }
  }

  // Get room info
  const roomMatch = path.match(/^\/api\/rooms\/([A-Z0-9]+)$/);
  if (roomMatch && request.method === "GET") {
    const roomId = roomMatch[1];
    // Try D1 first, fallback to KV
    let room = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT * FROM rooms WHERE id = ?").bind(roomId).first();
      if (row) {
        room = { id: row.id, title: row.title, host_id: row.host_id, password: row.password || "", capacity: row.capacity || 10, allow_guests: row.allow_guests !== 0, created_at: row.created_at, ended_at: row.ended_at };
      }
    } catch(e) {}
    if (!room) {
      const roomRaw = await env.MEET_KV.get("room:" + roomId);
      if (roomRaw) room = JSON.parse(roomRaw);
    }
    if (!room) return json({ ok: false, error: "جلسه یافت نشد" }, 404);

    // Get live participant count from DO
    const doId = env.MEET_ROOM.idFromName(roomId);
    const doStub = env.MEET_ROOM.get(doId);
    const countResp = await doStub.fetch("https://do/count");
    const countData = await countResp.json();

    return json({ ok: true, room: { id: room.id, title: room.title, capacity: room.capacity, allow_guests: room.allow_guests, needs_password: !!room.password, ended: !!room.ended_at, participants: countData.count } });
  }

  // Host closes (ends or cancels) a meeting from "My meetings"
  const closeMatch = path.match(/^\/api\/rooms\/([A-Z0-9]+)\/close$/);
  if (closeMatch && request.method === "POST") {
    if (!user) return json({ ok: false, error: "ورود لازم است" }, 401);
    const roomId = closeMatch[1];
    let hostId = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT host_id, ended_at FROM rooms WHERE id = ?").bind(roomId).first();
      if (row) hostId = row.host_id;
    } catch (e) {}
    if (!hostId) {
      try { const raw = await env.MEET_KV.get("room:" + roomId); if (raw) hostId = JSON.parse(raw).host_id; } catch (e) {}
    }
    if (!hostId) return json({ ok: false, error: "جلسه یافت نشد" }, 404);
    if (hostId !== user.id) return json({ ok: false, error: "فقط میزبان می‌تواند جلسه را پایان دهد یا لغو کند" }, 403);
    const now = Date.now();
    try { await env.MEET_DB.prepare("UPDATE rooms SET ended_at = ? WHERE id = ?").bind(now, roomId).run(); } catch (e) {}
    try {
      const raw = await env.MEET_KV.get("room:" + roomId);
      if (raw) { const r = JSON.parse(raw); r.ended_at = now; await env.MEET_KV.put("room:" + roomId, JSON.stringify(r)); }
    } catch (e) {}
    try { await ensureExtra(env); await env.MEET_DB.prepare("DELETE FROM meet_extra WHERE key = ?").bind("sched:" + user.id + ":" + roomId).run(); } catch (e) {}
    try { await env.MEET_ROOM.get(env.MEET_ROOM.idFromName(roomId)).fetch("https://do/end", { method: "POST" }); } catch (e) {}
    return json({ ok: true });
  }

  // Reopen a finished meeting (host only)
  const reopenMatch = path.match(/^\/api\/rooms\/([A-Z0-9]+)\/reopen$/);
  if (reopenMatch && request.method === "POST") {
    if (!user) return json({ ok: false, error: "ورود لازم است" }, 401);
    const roomId = reopenMatch[1];
    const row = await env.MEET_DB.prepare("SELECT host_id FROM rooms WHERE id = ?").bind(roomId).first();
    if (!row) return json({ ok: false, error: "جلسه یافت نشد" }, 404);
    if (row.host_id !== user.id) return json({ ok: false, error: "فقط میزبان می‌تواند جلسه را دوباره فعال کند" }, 403);
    await env.MEET_DB.prepare("UPDATE rooms SET ended_at = NULL WHERE id = ?").bind(roomId).run();
    try {
      const raw = await env.MEET_KV.get("room:" + roomId);
      if (raw) { const r = JSON.parse(raw); r.ended_at = null; await env.MEET_KV.put("room:" + roomId, JSON.stringify(r)); }
    } catch(e) {}
    return json({ ok: true });
  }

  // End room (host only - never allowed for anonymous visitors)
  const endMatch = path.match(/^\/api\/rooms\/([A-Z0-9]+)\/end$/);
  if (endMatch && request.method === "POST") {
    if (!user) return json({ ok: false, error: "برای پایان دادن جلسه باید وارد حساب میزبان شوید" }, 401);
    const roomId = endMatch[1];
    let hostId = null;
    try {
      const row = await env.MEET_DB.prepare("SELECT host_id FROM rooms WHERE id = ?").bind(roomId).first();
      if (row) hostId = row.host_id;
    } catch (e) {}
    if (!hostId) {
      try { const raw = await env.MEET_KV.get("room:" + roomId); if (raw) hostId = JSON.parse(raw).host_id; } catch (e) {}
    }
    if (!hostId) return json({ ok: false, error: "جلسه یافت نشد" }, 404);
    if (hostId !== user.id) return json({ ok: false, error: "فقط میزبان می‌تواند جلسه را پایان دهد" }, 403);

    try {
      await env.MEET_KV.put("room:" + roomId, JSON.stringify({ id: roomId, host_id: hostId, ended_at: Date.now() }));
    } catch(e) {}
    try {
      await env.MEET_DB.prepare("UPDATE rooms SET ended_at = ? WHERE id = ?").bind(Date.now(), roomId).run();
    } catch(e) {}

    // Notify DO to close
    const doId = env.MEET_ROOM.idFromName(roomId);
    const doStub = env.MEET_ROOM.get(doId);
    await doStub.fetch("https://do/end", { method: "POST" });

    return json({ ok: true });
  }

  // Get participants
  const partMatch = path.match(/^\/api\/rooms\/([A-Z0-9]+)\/participants$/);
  if (partMatch && request.method === "GET") {
    const roomId = partMatch[1];
    const doId = env.MEET_ROOM.idFromName(roomId);
    const doStub = env.MEET_ROOM.get(doId);
    const resp = await doStub.fetch("https://do/participants");
    return new Response(resp.body, { status: resp.status, headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" } });
  }

  return null;
}

// ==================== User ====================
// ==================== Direct Messages ====================
let socialReady = false;
async function ensureSocial(env) {
  if (socialReady) return;
  await env.MEET_DB.prepare("CREATE TABLE IF NOT EXISTS direct_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, from_id TEXT NOT NULL, to_id TEXT NOT NULL, text TEXT NOT NULL, created_at INTEGER NOT NULL)").run();
  await env.MEET_DB.prepare("CREATE INDEX IF NOT EXISTS dm_pair ON direct_messages (from_id, to_id, id)").run();
  try { await env.MEET_DB.prepare("ALTER TABLE users ADD COLUMN last_seen INTEGER").run(); } catch(e) {} // exists after first run
  try { await env.MEET_DB.prepare("ALTER TABLE users ADD COLUMN dm_policy TEXT DEFAULT 'everyone'").run(); } catch(e) {}
try { await env.MEET_DB.prepare("UPDATE users SET dm_policy = 'everyone' WHERE dm_policy = 'contacts'").run(); } catch(e) {}
  socialReady = true;
}

async function handleSocial(request, env, path, user) {
  const isDm = path.startsWith("/api/dm/");
  const isPresence = path === "/api/presence";
  const isPolicy = path === "/api/dm-policy";
  if (!isDm && !isPresence && !isPolicy) return null;
  if (!user) return json({ ok: false, error: "احراز هویت نشده" }, 401);
  await ensureSocial(env);

  if (isPresence && request.method === "POST") {
    await env.MEET_DB.prepare("UPDATE users SET last_seen = ? WHERE id = ?").bind(Date.now(), user.id).run();
    return json({ ok: true });
  }

  if (isPolicy) {
    if (request.method === "GET") return json({ ok: true, policy: "everyone" });
    if (request.method === "POST") return json({ ok: true, policy: "everyone" });
  }

  if (path === "/api/dm/recent" && request.method === "GET") {
    const since = Number(new URL(request.url).searchParams.get("since") || 0);
    const rs = await env.MEET_DB.prepare(
      "SELECT d.id, d.from_id, d.text, d.created_at, u.name FROM direct_messages d JOIN users u ON u.id = d.from_id " +
      "WHERE d.to_id = ? AND d.created_at > ? ORDER BY d.created_at LIMIT 20"
    ).bind(user.id, since).all();
    return json({ ok: true, messages: rs.results || [] });
  }

  if (path === "/api/dm/threads" && request.method === "GET") {
    try {
      const rs = await env.MEET_DB.prepare(
        "WITH last AS (SELECT CASE WHEN from_id = ? THEN to_id ELSE from_id END AS partner, MAX(id) AS mid " +
        "FROM direct_messages WHERE from_id = ? OR to_id = ? GROUP BY partner) " +
        "SELECT l.partner AS partner_id, u.name, u.avatar, u.last_seen, d.text, d.created_at " +
        "FROM last l JOIN direct_messages d ON d.id = l.mid JOIN users u ON u.id = l.partner ORDER BY d.id DESC LIMIT 50"
      ).bind(user.id, user.id, user.id).all();
      return json({ ok: true, threads: rs.results || [] });
    } catch(e) { return json({ ok: true, threads: [] }); }
  }

  if (path === "/api/dm/start" && request.method === "POST") {
    const body = await request.json();
    const email = String(body.email || "").trim().toLowerCase();
    const u = await env.MEET_DB.prepare("SELECT id, name, avatar, last_seen FROM users WHERE email = ?").bind(email).first();
    if (!u) return json({ ok: false, error: "کاربری با این ایمیل یافت نشد" }, 404);
    if (u.id === user.id) return json({ ok: false, error: "نمی‌توانید با خودتان گفتگو کنید" }, 400);
    return json({ ok: true, user: { partner_id: u.id, name: u.name, avatar: u.avatar, last_seen: u.last_seen } });
  }

  const dm = path.match(/^\/api\/dm\/([A-Za-z0-9_-]+)$/);
  if (dm) {
    const other = dm[1];
    if (request.method === "GET") {
      const after = Number(new URL(request.url).searchParams.get("after") || 0);
      const rs = await env.MEET_DB.prepare(
        "SELECT d.id, d.from_id, d.text, d.created_at, u.name FROM direct_messages d JOIN users u ON u.id = d.from_id " +
        "WHERE d.id > ? AND ((d.from_id = ? AND d.to_id = ?) OR (d.from_id = ? AND d.to_id = ?)) ORDER BY d.id LIMIT 100"
      ).bind(after, user.id, other, other, user.id).all();
      return json({ ok: true, messages: rs.results || [] });
    }
    if (request.method === "POST") {
      const body = await request.json();
      const clean = String(body.text || "").trim().slice(0, 2000);
      if (!clean) return json({ ok: false, error: "پیام خالی است" }, 400);
      const target = await env.MEET_DB.prepare("SELECT id FROM users WHERE id = ?").bind(other).first();
      if (!target) return json({ ok: false, error: "کاربر یافت نشد" }, 404);
      await env.MEET_DB.prepare("INSERT INTO direct_messages (from_id, to_id, text, created_at) VALUES (?, ?, ?, ?)")
        .bind(user.id, other, clean, Date.now()).run();
      return json({ ok: true });
    }
  }
  return json({ ok: false, error: "API endpoint not found" }, 404);
}

async function handleUser(request, env, path, user) {
  if (path === "/api/user/profile" && request.method === "GET") {
    if (!user) return json({ ok: false, error: "احراز هویت نشده" }, 401);
    return json({ ok: true, user: { id: user.id, name: user.name, email: user.email, avatar: user.avatar || "", role: user.role } });
  }

  if (path === "/api/user/profile" && request.method === "PUT") {
    if (!user) return json({ ok: false, error: "احراز هویت نشده" }, 401);
    let body = {};
    try { body = await request.json(); } catch (e) { return json({ ok: false, error: "درخواست نامعتبر است" }, 400); }
    if (body.name) user.name = String(body.name).trim().slice(0, 40);
    if (body.avatar !== undefined) {
      const a = String(body.avatar || "");
      if (a.length > 600000) return json({ ok: false, error: "عکس خیلی بزرگ است" }, 413);
      user.avatar = a;
    }
    try { await ensureCore(env); } catch (e) {}
    let saved = false, lastErr = "";
    try {
      await env.MEET_DB.prepare("UPDATE users SET name = ?, avatar = ? WHERE id = ?").bind(user.name, user.avatar || "", user.id).run();
      saved = true;
    } catch (e) { lastErr = String((e && e.message) || e); }
    try {
      const kvUser = { ...user }; delete kvUser.token;
      await env.MEET_KV.put("user:" + user.id, JSON.stringify(kvUser));
      saved = true;
    } catch (e) { lastErr = lastErr || String((e && e.message) || e); }
    if (!saved) return json({ ok: false, error: "ذخیره نشد: " + lastErr.slice(0, 120) }, 500);
    return json({ ok: true, user: { id: user.id, name: user.name, email: user.email, avatar: user.avatar || "", role: user.role } });
  }

  if (path === "/api/history" && request.method === "GET") {
    if (!user) return json({ ok: false, error: "احراز هویت نشده" }, 401);
    try {
      const result = await env.MEET_DB.prepare("SELECT r.id, r.title, r.created_at, rp.joined_at, rp.left_at FROM room_participants rp JOIN rooms r ON rp.room_id = r.id WHERE rp.user_id = ? ORDER BY rp.joined_at DESC LIMIT 50").bind(user.id).all();
      return json({ ok: true, history: result.results || [] });
    } catch(e) {
      return json({ ok: true, history: [] });
    }
  }

  return null;
}

// ==================== Admin ====================
async function handleAdmin(request, env, path, user) {
  if (!path.startsWith("/api/admin")) return null;
  if (!user || user.role !== "admin") return json({ ok: false, error: "دسترسی غیرمجاز" }, 403);

  if (path === "/api/admin/stats") {
    try {
      const usersResult = await env.MEET_DB.prepare("SELECT COUNT(*) as count FROM users").first();
      const roomsResult = await env.MEET_DB.prepare("SELECT COUNT(*) as count FROM rooms").first();
      const activeRoomsResult = await env.MEET_DB.prepare("SELECT COUNT(*) as count FROM rooms WHERE ended_at IS NULL").first();
      return json({ ok: true, stats: { users: usersResult?.count || 0, total_rooms: roomsResult?.count || 0, active_rooms: activeRoomsResult?.count || 0 } });
    } catch(e) {
      return json({ ok: true, stats: { users: 0, total_rooms: 0, active_rooms: 0 } });
    }
  }

  if (path === "/api/admin/users" && request.method === "GET") {
    try {
      const result = await env.MEET_DB.prepare("SELECT id, email, name, role, banned, created_at FROM users ORDER BY created_at DESC LIMIT 100").all();
      return json({ ok: true, users: result.results || [] });
    } catch(e) {
      return json({ ok: true, users: [] });
    }
  }

  if (path === "/api/admin/rooms" && request.method === "GET") {
    try {
      const result = await env.MEET_DB.prepare("SELECT id, title, host_id, created_at, ended_at FROM rooms ORDER BY created_at DESC LIMIT 100").all();
      return json({ ok: true, rooms: result.results || [] });
    } catch(e) {
      return json({ ok: true, rooms: [] });
    }
  }

  // ==================== Broadcast panel (ad notifications with image) ====================
  // targets: "all" | "android" | "web"
  //   open apps  -> instant push over the hub WebSocket
  //   offline    -> clients pull /api/broadcasts?after=<lastSeenId> on their own
  //                 schedule (Android poll every 5 min, web on load)
  if (path === "/api/admin/broadcast" && request.method === "POST") {
    let b = null;
    try { b = await request.json(); } catch (e) {}
    if (!b) return json({ ok: false, error: "بدنه نامعتبر" }, 400);
    const title = String(b.title || "").trim().slice(0, 80);
    const body = String(b.body || "").trim().slice(0, 300);
    const image = String(b.image || "").trim().slice(0, 500);
    const link = String(b.url || "").trim().slice(0, 500);
    const targets = ["all", "android", "web"].includes(b.targets) ? b.targets : "all";
    if (!title) return json({ ok: false, error: "عنوان الزامی است" }, 400);
    if (image && !/^https:\/\//.test(image)) return json({ ok: false, error: "آدرس عکس باید https باشد" }, 400);
    if (link && !/^(https?:\/\/|\/)/.test(link)) return json({ ok: false, error: "لینک نامعتبر است" }, 400);
    await ensureBroadcast(env);
    const now = Date.now();
    let id = 0;
    try {
      const r = await env.MEET_DB.prepare(
        "INSERT INTO broadcasts (title, body, image, url, targets, created_at) VALUES (?,?,?,?,?,?)")
        .bind(title, body, image, link, targets, now).run();
      id = r.meta.last_row_id;
    } catch (e) {
      return json({ ok: false, error: "خطای دیتابیس: " + String(e?.message || e) }, 500);
    }
    const payload = { type: "ad", id, title, body, image, url: link, targets, ts: now };

    // instant push to every open app (Android WebView + browser)
    let delivered = 0;
    try {
      const ur = await env.MEET_DB.prepare("SELECT id FROM users WHERE banned = 0 LIMIT 5000").all();
      const ids = (ur.results || []).map(r => r.id);
      if (ids.length) {
        const hub = env.HUB.get(env.HUB.idFromName("hub"));
        const hr = await hub.fetch("https://hub/push", { method: "POST",
          body: JSON.stringify({ userIds: ids, payload }) });
        const hd = await hr.json();
        delivered = (hd.delivered || []).length;
      }
    } catch (e) {}
    // Web Push: REAL system notifications for browsers, even with the site
    // closed. Skipped for android-only ads (the app has native notifications).
    let pushed = 0;
    try { pushed = await webPushFanout(env, payload, targets); } catch (e) {}
    return json({ ok: true, id, delivered, pushed });
  }

  if (path === "/api/admin/broadcasts" && request.method === "GET") {
    await ensureBroadcast(env);
    try {
      const r = await env.MEET_DB.prepare(
        "SELECT id, title, body, image, url, targets, created_at FROM broadcasts ORDER BY id DESC LIMIT 20").all();
      return json({ ok: true, items: r.results || [] });
    } catch (e) {
      return json({ ok: true, items: [] });
    }
  }

  return null;
}

// ==================== Broadcast tables (lazy) ====================
async function ensureBroadcast(env) {
  try {
    await env.MEET_DB.prepare(`CREATE TABLE IF NOT EXISTS broadcasts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      body TEXT DEFAULT '',
      image TEXT DEFAULT '',
      url TEXT DEFAULT '',
      targets TEXT DEFAULT 'all',
      created_at INTEGER NOT NULL
    )`).run();
  } catch (e) {}
}

// ==================== Web Push — real system notifications in the browser ====
// The in-page banner only shows while the site is open. Web Push (VAPID +
// aes128gcm, RFC 8291/8188) delivers REAL system notifications with the big
// image even when every tab is closed (Chrome/Edge/Firefox desktop+Android;
// iOS/iPadOS 16.4+ when the site is installed on the Home Screen).
// No external library — pure WebCrypto, so it runs inside the Worker.

function _b64u(buf) {
  const b = new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function _b64uToBuf(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b.buffer;
}
function _concatBufs(...arrays) {
  const total = arrays.reduce((n, a) => n + a.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) { out.set(new Uint8Array(a), off); off += a.byteLength; }
  return out.buffer;
}
// crypto.subtle ECDSA signatures are already raw r||s (IEEE P1363, WebCrypto
// spec) — exactly what the ES256 JWT needs, no DER conversion required.
async function _hkdf(salt, ikm, info, len) {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: salt, info: info }, key, len * 8);
}
// VAPID keypair — generated once, cached in KV (JWK public + private).
async function getVapid(env) {
  let pair = null;
  try { pair = JSON.parse((await env.MEET_KV.get("vapid:keys")) || "null"); } catch (e) {}
  if (pair && pair.pub && pair.priv) return pair;
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  pair = {
    pub: await crypto.subtle.exportKey("jwk", kp.publicKey),
    priv: await crypto.subtle.exportKey("jwk", kp.privateKey)
  };
  try { await env.MEET_KV.put("vapid:keys", JSON.stringify(pair)); } catch (e) {}
  return pair;
}
async function vapidJwt(vapid, audience) {
  const enc = new TextEncoder();
  const head = _b64u(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = _b64u(enc.encode(JSON.stringify({
    aud: audience, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "mailto:Vipzexnet@gmail.com" })));
  const data = head + "." + claims;
  const key = await crypto.subtle.importKey("jwk", vapid.priv, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(data));
  return data + "." + _b64u(new Uint8Array(sig));
}
// Encrypt a JSON payload for one subscription (aes128gcm, RFC 8291 + 8188).
async function webPushEncrypt(sub, payloadStr) {
  const clientPub = new Uint8Array(_b64uToBuf(sub.p256dh));
  const authSecret = new Uint8Array(_b64uToBuf(sub.auth));
  const enc = new TextEncoder();
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const serverPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const shared = new Uint8Array(await crypto.subtle.deriveBits({
    name: "ECDH", public: await crypto.subtle.importKey("raw", clientPub, { name: "ECDH", namedCurve: "P-256" }, false, [])
  }, eph.privateKey, 256));
  // RFC 8291: ikm = HKDF(auth_secret, ecdh_secret, "WebPush: info" || 0x00 || client_pub || server_pub)
  const info = _concatBufs(enc.encode("WebPush: info"), new Uint8Array(1), clientPub, serverPub);
  const ikm = new Uint8Array(await _hkdf(authSecret, shared, info, 32));
  // RFC 8188 (aes128gcm): the HKDF salt for cek/nonce is the 16-byte RANDOM
  // record salt (not zeros — that was the legacy "aesgcm" draft scheme).
  const recSalt = crypto.getRandomValues(new Uint8Array(16));
  const cek = new Uint8Array(await _hkdf(recSalt, ikm, enc.encode("Content-Encoding: aes128gcm\u0000"), 16));
  const nonce = new Uint8Array(await _hkdf(recSalt, ikm, enc.encode("Content-Encoding: nonce\u0000"), 12));
  // one record: plaintext || 0x02 delimiter || zero padding
  const pt = enc.encode(payloadStr);
  const RS = 4096;
  if (pt.length + 17 > RS) throw new Error("payload too large");
  const padded = new Uint8Array(pt.length + 1);
  padded.set(pt); padded[pt.length] = 0x02;
  // RFC 8188 header: salt(16) || rs(4) || idlen(1) || keyid — the keyid MUST
  // carry the sender's 65-byte uncompressed ECDH public key (RFC 8291 §3.3),
  // otherwise the browser cannot derive the keys and drops the message.
  // RFC 8188 (final): NO additional authenticated data (AAD) — the earlier
  // drafts used rs||idlen||keyid as AAD, but the published RFC does not, and
  // browsers (plus the reference http_ece/web-push implementations) expect
  // AES-GCM with empty AAD. keyid still goes in the clear header.
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128 }, key, padded));
  const body = new Uint8Array(21 + serverPub.length + ct.length);
  body.set(recSalt, 0); // the same random salt used for cek/nonce derivation
  body[16] = 0; body[17] = 0; body[18] = RS >> 8 & 0xff; body[19] = RS & 0xff;
  body[20] = serverPub.length; // keyid length (65)
  body.set(serverPub, 21);
  body.set(ct, 21 + serverPub.length);
  return body.buffer;
}
async function webPushSend(env, sub, payloadObj) {
  const vapid = await getVapid(env);
  const aud = new URL(sub.endpoint).origin;
  const jwt = await vapidJwt(vapid, aud);
  const body = await webPushEncrypt(sub, JSON.stringify(payloadObj));
  const pubRaw = _b64u(await crypto.subtle.exportKey(
    "raw", await crypto.subtle.importKey("jwk", vapid.pub, { name: "ECDSA", namedCurve: "P-256" }, true, [])));
  const resp = await fetch(sub.endpoint, { method: "POST", body: body, headers: {
    "TTL": "86400", "Urgency": "high", "Content-Type": "application/octet-stream",
    "Content-Encoding": "aes128gcm",
    "Authorization": "vapid t=" + jwt + ", k=" + pubRaw } });
  // 404/410 = subscription expired — drop it so future sends stay fast
  if (resp.status === 404 || resp.status === 410 || resp.status === 400) {
    try { await env.MEET_DB.prepare("DELETE FROM push_subs WHERE endpoint = ?").bind(sub.endpoint).run(); } catch (e) {}
    return "gone";
  }
  return resp.ok ? "sent" : "fail:" + resp.status;
}
async function ensurePushTable(env) {
  try {
    await env.MEET_DB.prepare(`CREATE TABLE IF NOT EXISTS push_subs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id TEXT NOT NULL,
      endpoint TEXT UNIQUE NOT NULL,
      p256dh TEXT NOT NULL,
      auth TEXT NOT NULL,
      created_at INTEGER NOT NULL
    )`).run();
  } catch (e) {}
}
// Fan-out one ad to every browser subscription (skips android-only ads).
async function webPushFanout(env, payload, targets) {
  if (targets === "android") return 0;
  await ensurePushTable(env);
  let subs = [];
  try {
    const r = await env.MEET_DB.prepare(
      "SELECT s.endpoint, s.p256dh, s.auth FROM push_subs s JOIN users u ON u.id = s.user_id WHERE u.banned = 0").all();
    subs = r.results || [];
  } catch (e) { return 0; }
  let sent = 0;
  await Promise.allSettled(subs.map(async (s) => {
    try { if ((await webPushSend(env, s, payload)) === "sent") sent++; } catch (e) {}
  }));
  return sent;
}

// ==================== Broadcast client endpoint ====================
// Web + Android pull missed broadcasts here (token via header or ?t= for the
// offline poll). Dedup is client-side with ?after=<last id>.
async function handleBroadcast(request, env, path, user) {
  // ---- Web Push subscribe/unsubscribe + VAPID public key ----
  // The browser (Service Worker) registers itself here so the user gets REAL
  // system notifications even when every tab is closed.
  if (path === "/api/push/vapid" && request.method === "GET") {
    try {
      const vapid = await getVapid(env);
      const pubRaw = _b64u(await crypto.subtle.exportKey(
        "raw", await crypto.subtle.importKey("jwk", vapid.pub, { name: "ECDSA", namedCurve: "P-256" }, true, [])));
      return json({ ok: true, key: pubRaw });
    } catch (e) { return json({ ok: false, error: "vapid unavailable" }, 500); }
  }
  if (path === "/api/push/subscribe" && request.method === "POST") {
    if (!user) return json({ ok: false, error: "ورود لازم است" }, 401);
    let b = null;
    try { b = await request.json(); } catch (e) {}
    const endpoint = String((b && b.endpoint) || "").slice(0, 800);
    const p256dh = String((b && b.keys && b.keys.p256dh) || "").slice(0, 300);
    const auth = String((b && b.keys && b.keys.auth) || "").slice(0, 300);
    if (!/^https:\/\//.test(endpoint) || !p256dh || !auth) return json({ ok: false, error: "bad subscription" }, 400);
    await ensurePushTable(env);
    try {
      await env.MEET_DB.prepare(
        "INSERT INTO push_subs (user_id, endpoint, p256dh, auth, created_at) VALUES (?,?,?,?,?) " +
        "ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id, p256dh=excluded.p256dh, auth=excluded.auth")
        .bind(user.id, endpoint, p256dh, auth, Date.now()).run();
    } catch (e) { return json({ ok: false, error: String(e?.message || e) }, 500); }
    return json({ ok: true });
  }
  if (path === "/api/push/unsubscribe" && request.method === "POST") {
    if (!user) return json({ ok: false, error: "ورود لازم است" }, 401);
    let b = null;
    try { b = await request.json(); } catch (e) {}
    const endpoint = String((b && b.endpoint) || "").slice(0, 800);
    try { await env.MEET_DB.prepare("DELETE FROM push_subs WHERE user_id = ? AND endpoint = ?").bind(user.id, endpoint).run(); } catch (e) {}
    return json({ ok: true });
  }

  if (path !== "/api/broadcasts") return null;
  const u = new URL(request.url);
  const token = getSession(request) || u.searchParams.get("t") || "";
  const who = user || await getUser(env, token);
  if (!who) return json({ ok: false, items: [] }, 401);
  await ensureBroadcast(env);
  const after = parseInt(u.searchParams.get("after") || "0", 10) || 0;
  try {
    const r = await env.MEET_DB.prepare(
      "SELECT id, title, body, image, url, targets, created_at FROM broadcasts WHERE id > ? ORDER BY id DESC LIMIT 10")
      .bind(after).all();
    return json({ ok: true, items: r.results || [] });
  } catch (e) {
    return json({ ok: true, items: [] });
  }
}

// ==================== Premium subscription — REMOVED ====================
// The paid subscription / Myket in-app billing system was removed entirely.
// All features are free: meetings are unlimited and rooms hold up to 50 people.
// The status endpoint is kept as a compatibility stub so older app builds see
// themselves as premium and never hit the old free-tier limits.
async function handlePremium(request, env, path, user) {
  if (path.indexOf("/api/premium") !== 0) return null;
  if (path === "/api/premium/status" && request.method === "GET") {
    return json({ ok: true, premium: true, expires_at: 0, sku: "" });
  }
  // payment / purchase endpoints are gone
  return json({ ok: false, error: "اشتراک حذف شده است؛ همه‌ی امکانات رایگان شد" }, 410);
}

// ==================== RTC Config (TURN/STUN) ====================
// Returns iceServers for WebRTC. Uses Cloudflare Calls TURN when configured;
// otherwise falls back to multiple public STUN servers.
// Cloudflare places a room's Durable Object near the first connecting user, using this hint.
function pickLocationHint(request) {
  const cf = request.cf || {};
  const middleEast = ["IR","IQ","AE","SA","QA","KW","BH","OM","JO","LB","SY","YE","IL","TR","AM","AZ","GE","EG"];
  if (middleEast.indexOf(cf.country) >= 0) return "me";
  switch (cf.continent) {
    case "EU": return "weur";
    case "AS": return "apac";
    case "NA": return "wnam";
    case "SA": return "sam";
    case "AF": return "afr";
    case "OC": return "oc";
    default: return null;
  }
}

async function handleRtcConfig(env) {
  const cacheMaxAge = 300; // browser caches 5 min

  // Cloudflare Calls TURN keys present? -> fetch short-lived TURN credentials
  // Docs: https://developers.cloudflare.com/realtime/turn/generate-credentials/
  // POST https://rtc.live.cloudflare.com/v1/turn/keys/{keyId}/credentials/generate
  // Response shape (modern): { iceServers: [ { urls: [stun...] }, { urls: [turn...], username, credential } ] }
  // Response shape (legacy):  { username, credential, iceServers: { urls: [...], username, credential } }
  if (env.TURN_KEY_ID && env.TURN_KEY_API_TOKEN) {
    try {
      const url = "https://rtc.live.cloudflare.com/v1/turn/keys/" + encodeURIComponent(env.TURN_KEY_ID) + "/credentials/generate";
      const credResp = await fetch(url, {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + env.TURN_KEY_API_TOKEN,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          // 1 hour TTL - the API allows up to 24h
          ttl: 3600,
          // Limit to 2 RTC connections (covers 1:1 call + 1 spare)
          rtcConnections: 8
        })
      });
      if (credResp.ok) {
        const cred = await credResp.json();

        // Build a clean iceServers array, handling both response shapes.
        // Cloudflare first: reachable from all Iranian operators; Google STUN
        // is filtered in Iran and only slows down ICE when tried first.
        const iceServers = [{ urls: "stun:stun.cloudflare.com:3478" }];

        if (Array.isArray(cred.iceServers)) {
          // Modern: array of iceServer objects. Each has urls (string or array),
          // and TURN entries also have username + credential.
          for (const srv of cred.iceServers) {
            if (srv && srv.urls) {
              iceServers.push({
                urls: srv.urls,
                ...(srv.username ? { username: srv.username } : {}),
                ...(srv.credential ? { credential: srv.credential } : {})
              });
            }
          }
        } else if (cred.iceServers && cred.iceServers.urls) {
          // Legacy single-object shape
          iceServers.push({
            urls: cred.iceServers.urls,
            username: cred.iceServers.username || cred.username,
            credential: cred.iceServers.credential || cred.credential || cred.password
          });
        } else if (cred.username && (cred.credential || cred.password)) {
          // Top-level credentials only - synthesize a TURN entry with the standard CF TURN URL
          iceServers.push({
            urls: [
              "turn:turn.cloudflare.com:3478?transport=udp",
              "turn:turn.cloudflare.com:3478?transport=tcp",
              "turns:turn.cloudflare.com:5349?transport=tcp"
            ],
            username: cred.username,
            credential: cred.credential || cred.password
          });
        }

        // Verify we got at least one entry that has username+credential (i.e. a TURN entry)
        const hasTurn = iceServers.some(s => s.username && s.credential);
        if (hasTurn) {
          return json({
            ok: true,
            turn: true,
            source: "cloudflare-calls",
            iceServers: iceServers,
            expiresAt: Date.now() + 3600 * 1000
          }, 200, { "Cache-Control": "private, max-age=" + cacheMaxAge });
        } else {
          console.log("CF Calls TURN: response had no username/credential - falling back. Raw keys:", Object.keys(cred));
        }
      } else {
        // Log failure reason but still return fallback
        const errText = await credResp.text().catch(() => "");
        console.log("CF Calls TURN credential fetch failed:", credResp.status, errText);
      }
    } catch(e) {
      console.log("CF Calls TURN error:", String(e && e.message || e));
    }
  }

  // Fallback: STUN-only (most reliable across networks; direct P2P when NAT permits)
  const fallbackIceServers = [
    { urls: "stun:stun.cloudflare.com:3478" },
    { urls: "stun:stun.l.google.com:19302" },
    { urls: "stun:stun1.l.google.com:19302" }
  ];
  // Best-effort public TURN relay (Open Relay Project / Metered - free, shared).
  // Helps strict-NAT clients relay media when Cloudflare Calls TURN is not configured.
  // NOTE: the old free public relay (openrelay.metered.ca) was probed dead
  // (no STUN/TURN response on UDP 80/443 and TCP 3478/443), so it is not
  // listed here: unusable TURN candidates only slow down ICE. For strict
  // NATs (mobile networks) set the TURN_KEY_ID + TURN_KEY_API_TOKEN worker
  // secrets (Cloudflare dashboard -> Realtime -> TURN) to enable a real relay.
  return json({
    ok: true,
    turn: true,
    source: "public-turn-fallback",
    iceServers: fallbackIceServers,
    note: "Cloudflare Calls TURN not configured. Using free public TURN relay (best-effort). Set TURN_KEY_ID and TURN_KEY_API_TOKEN secrets for a dedicated relay."
  }, 200, { "Cache-Control": "private, max-age=" + cacheMaxAge });
}

// ==================== Room Durable Object ====================
export class RoomDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.sessions = new Map();
    this.chatMessages = [];
    this.waiting = new Map(); // guests waiting for host approval
    this.locked = false;      // host can lock the room
    this.wb = [];             // whiteboard strokes (so late joiners see the board)
    this.recording = false;
  }

  async fetch(request) {
    const url = new URL(request.url);

    if (url.pathname === "/count") {
      return new Response(JSON.stringify({ count: this.sessions.size }), { headers: { "Content-Type": "application/json" } });
    }

    if (url.pathname === "/participants") {
      const participants = Array.from(this.sessions.values()).map(s => ({
        id: s.userId || s.guestId, name: s.name, isHost: s.isHost, micOn: s.micOn, camOn: s.camOn, isScreenSharing: s.isScreenSharing
      }));
      return new Response(JSON.stringify({ ok: true, participants }), { headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" } });
    }

    if (url.pathname === "/end" && request.method === "POST") {
      // Notify all participants
      this.broadcast({ type: "room-ended" });
      this.sessions.clear();
      return new Response(JSON.stringify({ ok: true }), { headers: { "Content-Type": "application/json" } });
    }

    // WebSocket upgrade
    if (request.headers.get("Upgrade") === "websocket") {
      const pair = new WebSocketPair();
      const ws = pair[1];

      const urlParams = new URL(request.url).searchParams;
      const name = urlParams.get("name") || "مهمان";
      const userId = urlParams.get("user_id") || "";
      const isHost = urlParams.get("is_host") === "true";

      ws.accept();
      let sessionId = genToken().substring(0, 12);
      const info = { ws, name, userId, guestId: sessionId, isHost, micOn: true, camOn: false, isScreenSharing: false, handUp: false };

      ws.addEventListener("message", async (event) => {
        try {
          // Hard cap on any single WS message (blocks memory-DoS via giant chat/file payloads)
          if (typeof event.data === "string" && event.data.length > 900000) return;
          const msg = JSON.parse(event.data);
          await this.handleMessage(info.guestId, msg);
        } catch(e) {}
      });

      ws.addEventListener("close", () => {
        const gid = info.guestId;
        const gone = this.sessions.get(gid) || this.waiting.get(gid);
        if (gone && gone.userId) {
          try {
            this.env.MEET_DB.prepare("UPDATE room_participants SET left_at = ? WHERE room_id = ? AND user_id = ? AND left_at IS NULL")
              .bind(Date.now(), this.state.id.toString(), gone.userId).run();
          } catch(e) {}
        }
        this.waiting.delete(gid);
        if (this.present && this.present.by === gid) { this.present = null; this.broadcast({ type: "present", present: null }); }
        // Grace period: keep the seat for 60s so the tile shows "connecting..."
        // instead of dropping the user out of the meeting on a network blip.
        // If a soft leave already scheduled a shorter 15s timer (refresh /
        // tab close), keep that one - do not extend it back to 60s.
        const sess = this.sessions.get(gid);
        if (sess) {
          sess.disconnected = true; sess.ws = null;
          if (!sess.reconnTimer) {
            this.broadcast({ type: "user-disconnected", guestId: gid });
            sess.reconnTimer = setTimeout(() => {
              if (this.sessions.get(gid) === sess && sess.disconnected) {
                this.sessions.delete(gid);
                this.broadcast({ type: "user-left", guestId: gid });
                this.broadcast({ type: "participant-count", count: this.sessions.size });
              }
            }, 60000);
          }
        }
      });

      if (!isHost && this.sessions.size >= 10) {
        try { ws.send(JSON.stringify({ type: "room-full" })); } catch(e) {}
        setTimeout(() => { try { ws.close(1000, "full"); } catch(e) {} }, 300);
        return new Response(null, { status: 101, webSocket: pair[0] });
      }
      if (this.locked && !isHost) {
        try { ws.send(JSON.stringify({ type: "room-locked" })); } catch(e) {}
        setTimeout(() => { try { ws.close(1000, "locked"); } catch(e) {} }, 300);
        return new Response(null, { status: 101, webSocket: pair[0] });
      }
      if (isHost) {
        this.admit(sessionId, info);
      } else {
        // Non-host: if this is a reconnect of an already-approved user
        // (network blip), let them straight back in without host approval.
        let prior = null;
        for (const st of this.sessions.values()) {
          if (st.disconnected && ((info.userId && st.userId === info.userId) || (!info.userId && !st.userId && st.name === info.name))) { prior = st; break; }
        }
        if (prior) {
          this.admit(sessionId, info);
          try { info.ws.send(JSON.stringify({ type: "admitted" })); } catch(e) {}
        } else {
          this.waiting.set(sessionId, info);
          ws.send(JSON.stringify({ type: "waiting" }));
          for (const s of this.sessions.values()) {
            if (s.isHost && s.ws.readyState === 1) {
              s.ws.send(JSON.stringify({ type: "join-request", requestId: sessionId, name, userId }));
            }
          }
        }
      }

      return new Response(null, { status: 101, webSocket: pair[0] });
    }

    return new Response("Not found", { status: 404 });
  }

  presentSnapshot() {
    if (!this.present) return null;
    return Object.assign({}, this.present, { state: Object.assign({}, this.present.state, { age: Date.now() - (this.present.state.at || Date.now()) }) });
  }

  cleanPresent(msg) {
    const kinds = ["image", "video", "audio", "pdf", "embed"];
    if (!kinds.includes(msg.kind)) return null;
    const url = String(msg.url || "").slice(0, 600);
    if (!url) return null;
    if (url.indexOf("/api/files/present") === 0) {
      // ok: file uploaded for this purpose
    } else {
      let u; try { u = new URL(url); } catch (e) { return null; }
      if (u.protocol !== "https:") return null;
      if (msg.kind === "embed") {
        const allowed = ["www.youtube-nocookie.com", "www.youtube.com", "www.aparat.com", "www.instagram.com"];
        if (!allowed.includes(u.hostname)) return null;
      }
    }
    return { kind: msg.kind, url, title: String(msg.title || "").slice(0, 100), provider: String(msg.provider || "").slice(0, 20) };
  }

  pollView() {
    const counts = this.poll.options.map(() => 0);
    Object.values(this.poll.votes).forEach(i => { counts[i] = (counts[i] || 0) + 1; });
    return { id: this.poll.id, question: this.poll.question, options: this.poll.options, counts, total: Object.keys(this.poll.votes).length };
  }

  admit(sessionId, info) {
    this.waiting.delete(sessionId);
    // Takeover: the same account (userId) already holds a live seat. The user
    // rejoined from another tab/device or their client opened a new socket
    // without closing the old one - without this the participant list shows
    // the same person twice. Kill the old seat, keep only the new one.
    if (info.userId) {
      for (const st of Array.from(this.sessions.values())) {
        if (st.guestId !== sessionId && st.userId === info.userId) {
          try { if (st.reconnTimer) clearTimeout(st.reconnTimer); } catch(e) {}
          this.sessions.delete(st.guestId);
          this.broadcast({ type: "user-left", guestId: st.guestId });
          try { if (st.ws && st.ws.readyState === 1) st.ws.close(4001, "replaced"); } catch(e) {}
        }
      }
    }
    // Reconnect: if the same user (or same guest name) lost connection recently,
    // reuse the old guestId so every client keeps the same tile and reconnects.
    let prior = null;
    for (const st of this.sessions.values()) {
      if (st.disconnected && ((info.userId && st.userId === info.userId) || (!info.userId && !st.userId && st.name === info.name))) { prior = st; break; }
    }
    if (prior) {
      try { if (prior.reconnTimer) clearTimeout(prior.reconnTimer); } catch(e) {}
      this.sessions.delete(prior.guestId);
      sessionId = prior.guestId;
    }
    info.guestId = sessionId;
    info.disconnected = false;
    this.sessions.set(sessionId, info);
    const existing = Array.from(this.sessions.values()).filter(s => s.guestId !== sessionId).map(s => ({
      guestId: s.guestId, name: s.name, userId: s.userId, isHost: s.isHost, micOn: s.micOn, camOn: s.camOn, speakerOn: s.speakerOn, isScreenSharing: s.isScreenSharing, handUp: s.handUp
    }));
    info.ws.send(JSON.stringify({ type: "room-state", participants: existing, sessionId, isHost: info.isHost, locked: this.locked, recording: this.recording, present: this.presentSnapshot(), wb: this.wb, chatHistory: this.chatMessages.slice(-50) }));
    this.broadcast({ type: "user-joined", guestId: sessionId, name: info.name, userId: info.userId, isHost: info.isHost }, sessionId);
    this.broadcast({ type: "participant-count", count: this.sessions.size });
    // If the host just entered and guests are waiting for approval, show them now
    if (info.isHost && this.waiting.size) {
      for (const [rid, w] of this.waiting) {
        try { info.ws.send(JSON.stringify({ type: "join-request", requestId: rid, name: w.name, userId: w.userId })); } catch(e) {}
      }
    }
  }

  async handleMessage(senderId, msg) {
    const sender = this.sessions.get(senderId);
    if (!sender) return;

    switch (msg.type) {
      case "leave": {
        // SOFT leave = the page is unloading (refresh / tab close). Hold the
        // seat for a short window so a page REFRESH rejoins silently into the
        // SAME seat with the same tile. If nobody comes back within 15s it is
        // treated as a real leave and everyone is told this person left.
        if (msg.soft) {
          const st = this.sessions.get(senderId);
          if (st && !st.disconnected) {
            st.disconnected = true; st.ws = null;
            this.broadcast({ type: "user-disconnected", guestId: senderId });
            if (st.reconnTimer) { try { clearTimeout(st.reconnTimer); } catch(e) {} }
            st.reconnTimer = setTimeout(() => {
              if (this.sessions.get(senderId) === st && st.disconnected) {
                if (st.userId) { try { this.env.MEET_DB.prepare("UPDATE room_participants SET left_at = ? WHERE room_id = ? AND user_id = ? AND left_at IS NULL").bind(Date.now(), this.state.id.toString(), st.userId).run(); } catch(e) {} }
                if (this.present && this.present.by === senderId) { this.present = null; this.broadcast({ type: "present", present: null }); }
                this.sessions.delete(senderId);
                this.broadcast({ type: "user-left", guestId: senderId, name: st.name, left: true });
                this.broadcast({ type: "participant-count", count: this.sessions.size });
              }
            }, 15000);
          }
          break;
        }
        // Explicit, intentional leave: drop the seat immediately instead of
        // holding it for the 60s reconnect grace period, and tell everyone
        // this person LEFT (tile must not show "connecting...").
        const gone = this.sessions.get(senderId);
        if (gone && gone.userId) {
          try { this.env.MEET_DB.prepare("UPDATE room_participants SET left_at = ? WHERE room_id = ? AND user_id = ? AND left_at IS NULL").bind(Date.now(), this.state.id.toString(), gone.userId).run(); } catch(e) {}
        }
        if (this.present && this.present.by === senderId) { this.present = null; this.broadcast({ type: "present", present: null }); }
        this.sessions.delete(senderId);
        this.broadcast({ type: "user-left", guestId: senderId, name: sender.name, left: true }, senderId);
        try { sender.ws.close(1000, "bye"); } catch(e) {}
        break;
      }

      case "reaction":
        this.broadcast({ type: "reaction", emoji: msg.emoji, name: sender.name });
        break;

      case "chat":
        const chatMsg = { guestId: senderId, id: this.chatMessages.length + 1, userId: sender.userId || sender.guestId, name: sender.name, text: String(msg.text || "").slice(0, 2000), created_at: Date.now() };
        // Cap embedded file payloads (~500 KB) so one client cannot blow up everyone's memory
        if (msg.fileData && typeof msg.fileData === "string" && msg.fileData.length <= 700000) { chatMsg.fileData = msg.fileData; chatMsg.fileType = msg.fileType; chatMsg.fileName = String(msg.fileName || "").slice(0, 120); }
        if (msg.fileUrl) { chatMsg.fileUrl = String(msg.fileUrl).slice(0, 500); chatMsg.fileType = msg.fileType; chatMsg.fileName = msg.fileName; }
        // Don't store large file data in chat history
        const histMsg = { ...chatMsg };
        if (histMsg.fileData) { delete histMsg.fileData; histMsg.hasFile = true; }
        this.chatMessages.push(histMsg);
        if (this.chatMessages.length > 200) this.chatMessages.shift();
        this.broadcast({ type: "chat", ...chatMsg });
        // Store in D1 (create the table lazily if it doesn't exist yet)
        try {
          const roomId = this.state.id.toString();
          if (!this._chatTableReady) {
            await this.env.MEET_DB.prepare("CREATE TABLE IF NOT EXISTS chat_messages (id INTEGER PRIMARY KEY AUTOINCREMENT, room_id TEXT, user_id TEXT, name TEXT, text TEXT, created_at INTEGER)").run();
            this._chatTableReady = true;
          }
          await this.env.MEET_DB.prepare("INSERT INTO chat_messages (room_id, user_id, name, text, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(roomId, chatMsg.userId, chatMsg.name, chatMsg.text, chatMsg.created_at).run();
        } catch(e) {}
        break;

      case "present-start": {
        const p = this.cleanPresent(msg);
        if (!p) break;
        this.present = Object.assign({}, p, { by: senderId, byName: sender.name, state: { page: 1, time: 0, playing: false, at: Date.now() } });
        this.broadcast({ type: "present", present: this.presentSnapshot() });
        break;
      }
      case "present-ctl": {
        if (!this.present) break;
        if (senderId !== this.present.by && !sender.isHost) break;
        const st = this.present.state;
        if (msg.action === "page") { st.page = Math.max(1, Math.min(parseInt(msg.page) || 1, 5000)); }
        else { st.time = Math.max(0, Number(msg.time) || 0); st.playing = !!msg.playing; st.at = Date.now(); }
        this.broadcast({ type: "present-ctl", action: msg.action, page: st.page, time: st.time, playing: st.playing }, senderId);
        break;
      }
      case "present-stop":
        if (!this.present) break;
        if (senderId !== this.present.by && !sender.isHost) break;
        this.present = null;
        this.broadcast({ type: "present", present: null });
        break;

      case "mic-toggle":
        sender.micOn = msg.micOn;
        this.broadcast({ type: "mic-toggle", guestId: senderId, micOn: msg.micOn });
        break;

      case "poll-start":
        if (!sender.isHost) break;
        this.poll = { id: genToken().substring(0, 8), question: String(msg.question || "").slice(0, 200), options: (msg.options || []).map(o => String(o).slice(0, 100)).slice(0, 4), votes: {} };
        this.broadcast({ type: "poll", poll: this.pollView() });
        break;

      case "poll-vote":
        if (!this.poll || msg.pollId !== this.poll.id) break;
        if (typeof msg.option === "number" && msg.option >= 0 && msg.option < this.poll.options.length) {
          this.poll.votes[senderId] = msg.option;
          this.broadcast({ type: "poll", poll: this.pollView() });
        }
        break;

      case "poll-end":
        if (!sender.isHost || !this.poll) break;
        this.broadcast({ type: "poll-ended", pollId: this.poll.id });
        this.poll = null;
        break;

      case "speaker-toggle":
        sender.speakerOn = !!msg.speakerOn;
        this.broadcast({ type: "speaker-toggle", guestId: senderId, speakerOn: sender.speakerOn });
        break;

      case "cam-toggle":
        sender.camOn = msg.camOn;
        this.broadcast({ type: "cam-toggle", guestId: senderId, camOn: msg.camOn });
        break;

      case "screen-share":
        sender.isScreenSharing = msg.sharing;
        this.broadcast({ type: "screen-share", guestId: senderId, sharing: msg.sharing });
        break;

      // WebRTC Signaling
      case "offer":
      case "answer":
      case "ice-candidate":
        const target = this.sessions.get(msg.targetId);
        if (target && target.ws.readyState === 1) {
          target.ws.send(JSON.stringify({ ...msg, fromId: senderId, fromName: sender.name }));
        }
        break;

      case "admit": {
        if (!sender.isHost) break;
        const w = this.waiting.get(msg.requestId);
        if (w) { this.admit(msg.requestId, w); w.ws.send(JSON.stringify({ type: "admitted" })); }
        break;
      }

      case "deny": {
        if (!sender.isHost) break;
        const w = this.waiting.get(msg.requestId);
        if (w) {
          this.waiting.delete(msg.requestId);
          w.ws.send(JSON.stringify({ type: "denied" }));
          w.ws.close();
        }
        break;
      }

      case "end-meeting": {
        if (!sender.isHost) break;
        this.broadcast({ type: "meeting-ended" });
        try {
          const roomId = this.state.id.toString();
          await this.env.MEET_DB.prepare("UPDATE rooms SET ended_at = ? WHERE id = ?").bind(Date.now(), roomId).run();
        } catch(e) {}
        for (const w of this.waiting.values()) { try { w.ws.close(1000, "ended"); } catch(e) {} }
        this.waiting.clear();
        for (const s of this.sessions.values()) { try { s.ws.close(1000, "ended"); } catch(e) {} }
        this.sessions.clear();
        break;
      }

      case "hand":
        sender.handUp = !!msg.raised;
        this.broadcast({ type: "hand", guestId: senderId, name: sender.name, raised: !!msg.raised }, senderId);
        break;

      case "caption":
        this.broadcast({ type: "caption", guestId: senderId, name: sender.name, text: String(msg.text || "").slice(0, 300), final: !!msg.final }, senderId);
        break;

      case "wb": {
        const segs = (Array.isArray(msg.segs) ? msg.segs.slice(0, 200) : []).map(s => ({
          a: [Number(s && s.a && s.a[0]) || 0, Number(s && s.a && s.a[1]) || 0],
          b: [Number(s && s.b && s.b[0]) || 0, Number(s && s.b && s.b[1]) || 0],
          c: String((s && s.c) || "#111111").slice(0, 9),
          w: Math.min(40, Math.max(1, Number(s && s.w) || 4))
        }));
        if (segs.length) {
          this.wb.push(...segs);
          if (this.wb.length > 8000) this.wb.splice(0, this.wb.length - 8000);
          this.broadcast({ type: "wb", segs }, senderId);
        }
        break;
      }

      case "wb-clear":
        this.wb = [];
        this.broadcast({ type: "wb-clear" }, senderId);
        break;

      case "wb-open":
        this.broadcast({ type: "wb-open", name: sender.name }, senderId);
        break;

      case "mute-all":
        if (sender.isHost) {
          for (const [id, s] of this.sessions) {
            if (id !== senderId && s.ws.readyState === 1) s.ws.send(JSON.stringify({ type: "force-mute" }));
          }
        }
        break;

      case "mute-user":
        if (sender.isHost) {
          const mt = this.sessions.get(msg.targetId);
          if (mt && mt.ws.readyState === 1) mt.ws.send(JSON.stringify({ type: "force-mute" }));
        }
        break;

      case "media-control":
        // Host can turn a participant's microphone or camera ON or OFF.
        if (sender.isHost) {
          const mc = this.sessions.get(msg.targetId);
          if (mc && !mc.disconnected) {
            if (msg.audio !== undefined) { mc.micOn = !!msg.audio; try { mc.ws.send(JSON.stringify({ type: "host-audio", on: !!msg.audio })); } catch(e) {} }
            if (msg.video !== undefined) { mc.camOn = !!msg.video; try { mc.ws.send(JSON.stringify({ type: "host-video", on: !!msg.video })); } catch(e) {} }
            this.broadcast({ type: "participant-media", guestId: mc.guestId, micOn: mc.micOn, camOn: mc.camOn }, mc.guestId);
          }
        }
        break;

      case "lock":
        if (sender.isHost) {
          this.locked = !!msg.locked;
          this.broadcast({ type: "lock-state", locked: this.locked });
        }
        break;

      case "recording":
        if (sender.isHost) {
          this.recording = !!msg.on;
          this.broadcast({ type: "recording", on: this.recording });
        }
        break;

      case "kick":
        if (sender.isHost) {
          const target = this.sessions.get(msg.targetId);
          if (target) {
            target.ws.send(JSON.stringify({ type: "kicked" }));
            target.ws.close();
          }
        }
        break;

            case "ping":
        // Echo back pong
        sender.ws.send(JSON.stringify({ type: "pong" }));
        break;

      default:
        break;
    }
  }

  broadcast(msg, excludeId = null) {
    for (const [id, session] of this.sessions) {
      if (id === excludeId) continue;
      if (session.ws && session.ws.readyState === 1) {
        session.ws.send(JSON.stringify(msg));
      }
    }
  }
}

const FONT_VAZIRMTN = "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";
const ICON_192 = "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";
const ICON_512 = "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";

// ==================== Main Worker ====================
// ==================== Live Notify Hub (Durable Object) ====================
// One global hub instance; every open app (Android WebView or browser) keeps a
// hibernating WebSocket here, tagged by user_id. Broadcasts and live meeting
// events are fanned out instantly to online devices. Binding needed:
//   Durable Object Namespace  HUB -> UserHub
export class UserHub {
  constructor(state, env) { this.state = state; this.env = env; }

  async fetch(request) {
    const url = new URL(request.url);

    if (request.headers.get("Upgrade") === "websocket") {
      const uid = url.searchParams.get("user_id") || "";
      if (!uid) return new Response("no user", { status: 400 });
      const pair = new WebSocketPair();
      this.state.acceptWebSocket(pair[1], [uid]);
      return new Response(null, { status: 101, webSocket: pair[0] });
    }

    if (url.pathname === "/push" && request.method === "POST") {
      let userIds = [], payload = null;
      try { ({ userIds, payload } = await request.json()); } catch (e) {}
      const delivered = new Set();
      for (const uid of (userIds || [])) {
        for (const ws of this.state.getWebSockets([uid])) {
          try { ws.send(JSON.stringify(payload)); delivered.add(uid); } catch (e) {}
        }
      }
      return new Response(JSON.stringify({ delivered: [...delivered] }),
        { headers: { "Content-Type": "application/json" } });
    }

    return new Response("not found", { status: 404 });
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    // workers.dev is unreliable (often fully blocked) for users in Iran -
    // Cloudflare restricts *.workers.dev there and requests hang forever.
    // Send every normal request to the custom domain the user can reach.
    if (url.hostname.endsWith(".workers.dev") && request.headers.get("Upgrade") !== "websocket") {
      return Response.redirect("https://irovanai.cv" + path + url.search, 302);
    }

    // CORS preflight
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS", "Access-Control-Allow-Headers": "Content-Type, Authorization" } });
    }

    // WebSocket upgrade - route to Durable Object
    if (request.headers.get("Upgrade") === "websocket") {
      // Live-notify hub socket (open apps; broadcast + live events)
      if (path === "/ws-hub/") {
        try {
          const hubIp = request.headers.get("CF-Connecting-IP") || "?";
          if (!rateLimit("hubs:" + hubIp, 60, 60000)) return new Response("Too many connections", { status: 429 });
          const reqUrl = new URL(request.url);
          const hubUser = await getUser(env, getSession(request) || reqUrl.searchParams.get("token") || "");
          if (!hubUser) return new Response("unauthorized", { status: 401 });
          const trusted = new URL(request.url);
          trusted.searchParams.delete("token");
          trusted.searchParams.set("user_id", hubUser.id);
          const hubStub = env.HUB.get(env.HUB.idFromName("hub"));
          return await hubStub.fetch(new Request(trusted.toString(), request));
        } catch (e) {
          return new Response("HUB-DEBUG: " + String(e && e.stack || e), { status: 500, headers: { "Content-Type": "text/plain" } });
        }
      }
      const wsMatch = path.match(/^\/ws\/([A-Z0-9]+)$/);
      if (wsMatch) {
        // Flood guard: cap WebSocket connection attempts per IP (join/brute force)
        const wsIp = request.headers.get("CF-Connecting-IP") || "?";
        if (!rateLimit("ws:" + wsIp, 40, 60000)) return new Response("Too many connections", { status: 429, headers: { "X-Content-Type-Options": "nosniff" } });
        const roomId = wsMatch[1];
        const reqUrl = new URL(request.url);
        // Identity comes from the verified session, never from client-supplied user_id / is_host
        const token = getSession(request) || reqUrl.searchParams.get("token");
        const user = await getUser(env, token);
        let room = null;
        try { room = await env.MEET_DB.prepare("SELECT * FROM rooms WHERE id = ?").bind(roomId).first(); } catch(e) {}
        if (!room) return new Response("Room not found", { status: 404 });
        if (room.ended_at) return new Response("Room ended", { status: 410 });
        const rxWs = await getRoomX(env, roomId);
        if (rxWs && rxWs.expires_at && Date.now() > rxWs.expires_at) return new Response("Link expired", { status: 410 });
        if (!user && room.allow_guests === 0) return new Response("Login required", { status: 401 });
        const isHost = !!user && room.host_id === user.id;
        if (!isHost && room.password && !(await passwordMatches(room.password, reqUrl.searchParams.get("pw") || ""))) {
          return new Response("Wrong room password", { status: 403 });
        }
        const safeName = (reqUrl.searchParams.get("name") || (user ? user.name : "مهمان")).slice(0, 40);
        if (user) {
          try { await env.MEET_DB.prepare("INSERT INTO room_participants (room_id, user_id, name, joined_at) VALUES (?, ?, ?, ?)").bind(roomId, user.id, safeName, Date.now()).run(); } catch(e) {}
        }
        const trusted = new URL(request.url);
        trusted.searchParams.delete("token");
        trusted.searchParams.delete("pw");
        trusted.searchParams.set("name", safeName);
        trusted.searchParams.set("user_id", user ? user.id : "");
        trusted.searchParams.set("is_host", isHost ? "true" : "false");
        const doId = env.MEET_ROOM.idFromName(roomId);
        const hint = pickLocationHint(request);
        const doStub = hint ? env.MEET_ROOM.get(doId, { locationHint: hint }) : env.MEET_ROOM.get(doId);
        return doStub.fetch(new Request(trusted.toString(), request));
      }
    }

    // File storage on Workers KV (no R2 needed). KV keeps up to 25 MB per file.
    if (path.startsWith("/api/files/") && env.MEET_KV) {
      const user = await getUser(env, getSession(request));
      const publicAvatar = request.method === "GET" && /^\/api\/files\/(avatars|present)(%2F|\/)/i.test(path);
      if (!user && !publicAvatar) return json({ ok: false, error: "برای ارسال و دریافت فایل وارد حساب شوید" }, 401);
      const KV_MAX = 24 * 1024 * 1024;

      if (request.method === "PUT" && path === "/api/files/upload") {
        const upIp = request.headers.get("CF-Connecting-IP") || "?";
        if (!rateLimit("upload:" + upIp, 30, 60000)) return json({ ok: false, error: "تلاش‌های زیاد؛ کمی بعد دوباره امتحان کنید" }, 429);
        const sp = new URL(request.url).searchParams;
        const isAvatar = sp.get("kind") === "avatar";
        const isPresent = sp.get("kind") === "present";
        const ct = request.headers.get("Content-Type") || "application/octet-stream";
        const upName = (sp.get("name") || "file").replace(/[^\w.\-\u0600-\u06FF ]/g, "_").slice(0, 120);
        // Block SVG everywhere - SVG can carry scripts (stored XSS when opened directly)
        if (/svg/i.test(ct) || /\.svg/i.test(upName)) return json({ ok: false, error: "این فرمت مجاز نیست" }, 400);
        if (isAvatar && !/^image\/(png|jpe?g|webp|gif)$/i.test(ct)) return json({ ok: false, error: "فقط تصویر (PNG/JPEG/WebP/GIF) مجاز است" }, 400);
        const buf = await request.arrayBuffer();
        if (buf.byteLength > (isAvatar ? 5 * 1024 * 1024 : KV_MAX)) {
          return json({ ok: false, error: isAvatar ? "حداکثر حجم عکس پروفایل ۵ مگابایت است" : "حداکثر حجم فایل ۲۴ مگابایت است" }, 413);
        }
        const safeName = upName;
        const key = (isAvatar ? "avatars/" : isPresent ? "present/" : "") + user.id + "/" + genToken().substring(0, 24) + "-" + safeName;
        try {
          await env.MEET_KV.put("file:" + key, buf, { metadata: { contentType: ct, size: buf.byteLength } });
        } catch (kvErr) {
          const msg = String((kvErr && kvErr.message) || kvErr || "");
          if (msg.indexOf("usage limit") >= 0 || msg.indexOf("quota") >= 0 || (kvErr && kvErr.status === 429)) {
            return json({ ok: false, error: "سهمیه روزانه ذخیره‌سازی سرور پر شده است؛ فردا دوباره امتحان کنید یا حساب را ارتقا دهید" }, 503);
          }
          return json({ ok: false, error: "ذخیره فایل انجام نشد. دوباره تلاش کنید" }, 500);
        }
        return json({ ok: true, key, url: "/api/files/" + encodeURIComponent(key) });
      }

      if (request.method === "GET") {
        const key = decodeURIComponent(path.slice("/api/files/".length));
        const got = await env.MEET_KV.getWithMetadata("file:" + key, { type: "arrayBuffer" });
        if (!got || !got.value) return json({ ok: false, error: "فایل یافت نشد" }, 404);
        const ct = (got.metadata && got.metadata.contentType) || "application/octet-stream";
        // Non-media files download as attachments (never execute in the browser)
        const inline = /^(image\/(png|jpe?g|webp|gif)|video\/|audio\/)/i.test(ct);
        return new Response(got.value, { headers: {
          "Content-Type": ct,
          "Content-Length": String(got.value.byteLength),
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'; img-src 'self' data:; media-src 'self' data:; style-src 'unsafe-inline'",
          "Content-Disposition": inline ? "inline" : "attachment",
          "Cache-Control": publicAvatar ? "public, max-age=3600" : "private, max-age=3600" } });
      }
    }

    // RTC config endpoint - serves TURN/STUN iceServers
    // Uses Cloudflare Calls TURN API when TURN_KEY_ID + TURN_KEY_API_TOKEN are set;
    // otherwise returns public STUN + free TURN fallbacks.
    if (path === "/api/rtc-config" && request.method === "GET") {
      return await handleRtcConfig(env);
    }



    // Live translation (Workers AI binding: AI)
    if (path === "/api/translate" && request.method === "POST") {
      const tuser = await getUser(env, getSession(request));
      if (!tuser) return json({ ok: false, error: "ورود لازم است" }, 401);
      if (!env.AI) return json({ ok: false, error: "ترجمه زنده روی این سرور فعال نیست (Workers AI تنظیم نشده است)" }, 503);
      const tbody = await request.json();
      const langNames = { fa: "Persian", en: "English", ar: "Arabic", tr: "Turkish" };
      const target = langNames[tbody.target] || "English";
      const ttext = String(tbody.text || "").slice(0, 1000);
      if (!ttext.trim()) return json({ ok: false, error: "متن خالی است" }, 400);
      try {
        const out = await env.AI.run("@cf/meta/llama-3.1-8b-instruct", { messages: [
          { role: "system", content: "Translate the user's message into " + target + ". Reply with only the translation, nothing else." },
          { role: "user", content: ttext }
        ] });
        return json({ ok: true, text: String((out && out.response) || "").trim() });
      } catch (e) {
        return json({ ok: false, error: "ترجمه انجام نشد" }, 500);
      }
    }

    // API routes
    if (path.startsWith("/api/")) {
      try {
        const token = getSession(request);
        const user = await getUser(env, token);

        // Auth routes (no auth required)
        const authResp = await handleAuth(request, env, path);
        if (authResp) return authResp;

        // User routes
        const userResp = await handleUser(request, env, path, user);
        if (userResp) return userResp;

        // Room routes
        const roomResp = await handleRooms(request, env, path, user);
        if (roomResp) return roomResp;

        // Contacts & direct messages
        const socialResp = await handleSocial(request, env, path, user);
        if (socialResp) return socialResp;

        // Broadcasts (ad notifications + offline queue)
        const bcResp = await handleBroadcast(request, env, path, user);
        if (bcResp) return bcResp;

        // Admin routes
        const adminResp = await handleAdmin(request, env, path, user);
        if (adminResp) return adminResp;

        // Premium / subscription routes (Myket IAB)
        const premiumResp = await handlePremium(request, env, path, user);
        if (premiumResp) return premiumResp;

        return json({ ok: false, error: "API endpoint not found" }, 404);
      } catch(e) {
        return json({ ok: false, error: String(e?.message || e) }, 500);
      }
    }

    // Installable app (PWA)
    if (path === "/manifest.webmanifest") {
      return new Response(JSON.stringify({
        name: "Irovan Meet", short_name: "Irovan Meet", description: SLOGAN_FA,
        start_url: "/", scope: "/", display: "standalone", orientation: "any",
        background_color: "#ffffff", theme_color: "#1a73e8", lang: "fa", dir: "rtl",
        icons: [
          { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
          { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
          { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" }
        ]
      }), { headers: { "Content-Type": "application/manifest+json; charset=utf-8", "Cache-Control": "public, max-age=3600" } });
    }
    if (path === "/sw.js") {
      const SW_SRC = `self.addEventListener('install',function(){self.skipWaiting()});
self.addEventListener('activate',function(e){e.waitUntil(self.clients.claim())});
var SHELL_CACHE='irovan-shell-v7';
self.addEventListener('fetch',function(e){
  var req=e.request;
  if(req.method!=='GET')return;
  var url=new URL(req.url);
  if(url.origin!==location.origin)return;
  var p=url.pathname;
  if(p.indexOf('/api/')===0||p.indexOf('/ws/')===0||p.indexOf('/files/')===0||p.indexOf('/fonts/')===0)return;
  var isNav=req.mode==='navigate';
  var isAsset=(p==='/'||p==='/manifest.webmanifest'||p.indexOf('/icon-')===0);
  if(!isNav&&!isAsset)return;
  e.respondWith(caches.open(SHELL_CACHE).then(function(c){
    // The home shell stays cache-first (fast app start). Every OTHER page
    // is network-first so the server page is actually shown.
    if(p==='/'){
      return c.match('/').then(function(hit){
        var net=fetch('/').then(function(resp){
          if(resp&&resp.status===200)c.put('/',resp.clone());
          return resp;
        }).catch(function(){return hit;});
        return hit||net;
      });
    }
    var rq=req.clone();
    return fetch(req).then(function(resp){
      if(resp&&resp.status===200)c.put(rq,resp.clone());
      return resp;
    }).catch(function(){ return c.match(rq).then(function(hit){ return hit||c.match('/'); }); });
  }));
});
self.addEventListener('push',function(ev){
  // Real system notification from the admin broadcast (Web Push, VAPID).
  var d={};
  try { d=ev.data ? ev.data.json() : {}; } catch(e){ try { d={body:ev.data ? ev.data.text() : ''}; } catch(e2){} }
  var isAd = d.type==='ad';
  ev.waitUntil(self.registration.showNotification(d.title||'iromeet',{
    body:d.body||'',
    icon:'/icon-192.png',
    badge:'/icon-192.png',
    image:isAd&&d.image?d.image:undefined,
    data:{type:d.type||'ad',id:d.id||0,url:d.url||'',roomId:d.roomId||''},
    tag:isAd?('irovan-ad-'+(d.id||Date.now())):(d.tag||'irovan-ad'),
    requireInteraction:false,
    vibrate:[400,200,400,200,400]
  }));
});
self.addEventListener('notificationclick',function(ev){
  ev.notification.close();
  var act = ev.action;
  var data = ev.notification.data || {};
  if (act === 'end') {
    ev.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(function(cs){
      cs.forEach(function(c){ c.postMessage({type:'irovan-end-call'}); });
      if (!cs.length && data.roomId) return clients.openURL('/j/' + data.roomId);
    }));
    return;
  }
  ev.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(function(cs){
    // ad notifications open their own link (same or new tab)
    var link = data && data.url;
    if (link) {
      for (var i=0;i<cs.length;i++){ var c=cs[i]; if ('focus' in c && c.url && c.url.indexOf(link)===0) return c.focus(); }
      return clients.openURL(link);
    }
    for (var i=0;i<cs.length;i++){ var c=cs[i]; if ('focus' in c) return c.focus(); }
    if (data.roomId) return clients.openURL('/j/' + data.roomId);
    return clients.openURL('/');
  }));
});
self.addEventListener('message',function(ev){
  var d = ev.data || {};
  if (d.type === 'irovan-close-notifs') {
    self.registration.getNotifications({tag:'irovan-call'}).then(function(ns){ns.forEach(function(n){n.close();})});
    self.registration.getNotifications({tag:'irovan-incoming'}).then(function(ns){ns.forEach(function(n){n.close();})});
  }
});`;
      return new Response(SW_SRC,
        { headers: { "Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "no-cache" } });
    }
    if (path === "/icon-192.png" || path === "/icon-512.png") {
      const bin = atob(path === "/icon-192.png" ? ICON_192 : ICON_512);
      const u8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
      return new Response(u8, { headers: { "Content-Type": "image/png", "Cache-Control": "public, max-age=86400" } });
    }
    if (path === "/fonts/vazirmatn.woff2") {
      const fbin = atob(FONT_VAZIRMTN);
      const fu8 = new Uint8Array(fbin.length);
      for (let i = 0; i < fbin.length; i++) fu8[i] = fbin.charCodeAt(i);
      return new Response(fu8, { headers: { "Content-Type": "font/woff2", "Cache-Control": "public, max-age=31536000, immutable", "Access-Control-Allow-Origin": "*" } });
    }

    // Source-protection key endpoint: hands the payload XOR key (derived as
    // HMAC over the payload id) ONLY to browsers holding the protection cookie
    // set on a recent page visit. A saved/stolen HTML copy alone is undecodable.
    if (path === "/k") {
      const ip = request.headers.get("CF-Connecting-IP") || "?";
      if (!rateLimit("key:" + ip, 60, 60000)) return new Response("//slow", { status: 429, headers: { "Content-Type": "text/plain", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
      const id = new URL(request.url).searchParams.get("id") || "";
      const ck = parseCookies(request.headers.get("Cookie")).spk || "";
      const js = { "Content-Type": "text/javascript; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" };
      if (!ck || !/^[0-9a-f]{16}$/.test(id)) {
        // No/expired protection cookie: set one and tell the loader to retry.
        // Always HTTP 200 so nothing shows in the browser console; the key is
        // simply NOT included in the body.
        return new Response("if(window._kfail)window._kfail();", { headers: { ...js, "Set-Cookie": "spk=" + genToken() + "; HttpOnly; Secure; SameSite=Strict; Max-Age=86400; Path=/" } });
      }
      const K = await _keyFor(id);
      return new Response("var _k=[" + Array.from(K).join(",") + "];if(window._dec)window._dec();", { headers: js });
    }

    // The subscription page was removed — send visitors to the home page
    if (path === "/premium") {
      return new Response("", { status: 302, headers: { "Location": "/", "Cache-Control": "no-store" } });
    }

    // Serve frontend (SPA) — source-protected payload
    if (path === "/legacy") {
      return new Response(await buildLegacyPage(env), { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=60, stale-while-revalidate=600", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "strict-origin-when-cross-origin", "Permissions-Policy": "camera=(self), microphone=(self), display-capture=(self)", "Content-Security-Policy": _CSP, "Strict-Transport-Security": "max-age=31536000; includeSubDomains" } });
    }
    return new Response(await buildProtectedPage(env), { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=60, stale-while-revalidate=600", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "strict-origin-when-cross-origin", "Permissions-Policy": "camera=(self), microphone=(self), display-capture=(self)", "Content-Security-Policy": _CSP, "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Link": "</fonts/vazirmatn.woff2>; rel=preload; as=font; type=font/woff2; crossorigin, </icon-192.png>; rel=preload; as=image" } });
  }
};


// ==================== Frontend HTML ====================
const _SRC_SECRET = "Ir0v4n$Pr0t3ct#2024!x9Qk|srv-2026";
async function _keyFor(id) {
  const enc = new TextEncoder();
  const k = await crypto.subtle.importKey("raw", enc.encode(_SRC_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", k, enc.encode("srcpg|" + id));
  return new Uint8Array(sig);
}
let _srcCache = null;      // gzip-compressed loader (main page)
let _legacyCache = null;   // uncompressed loader (old browsers, /legacy)
function injectSourceGuard(html) {
  const guard = '<script>(function(){var d=document;try{console.clear();var _n=function(){};console.log=_n;console.info=_n;console.warn=_n;console.dir=_n;}catch(e){}'
    + 'try{d.addEventListener("contextmenu",function(e){e.preventDefault();return false;},true);'
    + 'd.addEventListener("keydown",function(e){var c=e.keyCode||0;if(c===123){e.preventDefault();return false;}if((e.ctrlKey||e.metaKey)&&e.shiftKey&&(c===73||c===74||c===67)){e.preventDefault();return false;}if((e.ctrlKey||e.metaKey)&&(c===85||c===83)){e.preventDefault();return false;}},true);}catch(e){}'
    + 'function _w(){try{document.documentElement.innerHTML="";}catch(e){}}'
    + 'setInterval(function(){try{var w=window.outerWidth-window.innerWidth,h=window.outerHeight-window.innerHeight;if(w>200||h>240){_w();}}catch(e){}},1500);'
    + 'setInterval(function(){try{var t=performance.now();(function(){}).constructor("debugger")();if(performance.now()-t>200){_w();}}catch(e){}},5000);'
    + '})();</script>'
    + '<style>*{-webkit-user-select:none;user-select:none;-webkit-user-drag:none}input,textarea,[contenteditable]{-webkit-user-select:text;user-select:text}</style>';
  return html.replace("<head>", "<head>" + guard);
}
// XOR + base64 of arbitrary bytes (chunked - fast on 300KB payloads)
function _xorB64(bytes, key) {
  for (let i = 0; i < bytes.length; i++) bytes[i] ^= key[i % key.length];
  let bin = "";
  const CH = 0x8000;
  for (let i = 0; i < bytes.length; i += CH) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
  return btoa(bin);
}
// gzip in the Worker (free runtime API) - compress BEFORE the XOR so the random
// looking XOR output cannot defeat compression. This cuts the page Iranian
// users download from ~420KB to ~125KB: 3.4x less data, much faster on every
// operator, at zero cost.
async function _gzipBytes(u8) {
  const s = new Blob([u8]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Uint8Array(await new Response(s).arrayBuffer());
}
function _makeLoader(b64, id, gzip) {
  const dec = gzip
    ? 'if(!window.DecompressionStream){location.replace("/legacy");return;}new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer().then(function(ab){var t=new TextDecoder("utf-8").decode(ab);setTimeout(function(){document.open();document.write(t);document.close();},Math.max(0,3000-(Date.now()-_t0)));});'
    : 'var t=new TextDecoder("utf-8").decode(u);setTimeout(function(){document.open();document.write(t);document.close();},Math.max(0,3000-(Date.now()-_t0)));';
    const retry = '(function(){var n=0;window._kfail=function(){n++;if(n<4){setTimeout(go,700)}else{try{if(sessionStorage.getItem("_spkr")==="1"){sessionStorage.removeItem("_spkr");var l=document.getElementById("ld");if(l)l.innerHTML=\'<div style="color:#dbe6f0;font-size:15px;font-weight:600;font-family:sans-serif;margin-bottom:18px">ارتباط برقرار نشد</div><button onclick="location.reload()" style="padding:14px 44px;border-radius:16px;border:1px solid #3b556e;background:#16233a;color:#8fc9f6;font-size:15px;font-weight:600;font-family:sans-serif;cursor:pointer">تلاش دوباره</button>\';try{if(window.AndroidIromeet&&window.AndroidIromeet.loadFail)window.AndroidIromeet.loadFail();}catch(e){}}else{sessionStorage.setItem("_spkr","1");location.reload()}}catch(e){location.reload()}}};function go(){var s=document.createElement("script");s.src="/k?id="+_I;s.onerror=window._kfail;document.head.appendChild(s)}go()})();';
  return '<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">'
    + '<meta name="theme-color" content="#1a73e8"><title>Irovan Meet</title>'
    + '<link rel="manifest" href="/manifest.webmanifest"><link rel="icon" type="image/png" href="/icon-192.png"><link rel="apple-touch-icon" href="/icon-192.png">'
    // start downloading the Persian font and app icon IMMEDIATELY, in parallel
    // with payload download + decompress - first paint with real text is faster
    + '<link rel="preload" href="/fonts/vazirmatn.woff2" as="font" type="font/woff2" crossorigin>'
    + '</head><body>'
    // instant branded splash: on slow mobile networks the user sees a loading
    // screen in the app colors right away instead of a blank white page
    + '<div id="ld" style="position:fixed;inset:0;z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:24px;background:#0d0d0d">'
    + '<div style="width:106px;height:106px;animation:_ldfloat 3.2s ease-in-out infinite">'
    + '<div style="width:100%;height:100%;border-radius:50%;background:radial-gradient(circle at 35% 30%,#c4ecff,#93cdf8 45%,#7fb2ef 100%);box-shadow:0 0 70px rgba(127,178,239,.35);animation:_ldmorph 4.5s ease-in-out infinite"></div>'
    + '</div>'
    + '<div style="color:#dbe6f0;font-size:16px;font-weight:600;font-family:sans-serif;letter-spacing:.4px">Irovan Meet</div>'
    + '<div style="display:flex;gap:8px"><span style="width:9px;height:9px;border-radius:50%;background:#8fc9f6;animation:_ldb 1s ease-in-out infinite"></span><span style="width:9px;height:9px;border-radius:50%;background:#9bb6f2;animation:_ldb 1s ease-in-out .15s infinite"></span><span style="width:9px;height:9px;border-radius:50%;background:#a89bf4;animation:_ldb 1s ease-in-out .3s infinite"></span></div>'
    + '<style>@keyframes _ldmorph{0%,100%{clip-path:polygon(50.0% 1.2%,62.7% 2.5%,73.3% 9.7%,80.3% 19.7%,85.4% 29.6%,90.6% 39.1%,95.6% 50.0%,97.1% 62.6%,92.6% 74.6%,82.9% 82.9%,71.4% 87.0%,60.6% 89.4%,50.0% 92.1%,38.2% 94.1%,25.6% 92.3%,15.2% 84.8%,9.8% 73.2%,8.7% 61.1%,9.2% 50.0%,9.3% 39.1%,10.4% 27.1%,15.4% 15.4%,25.4% 7.5%,38.0% 5.2%);transform:rotate(0deg) scale(1)}25%{clip-path:polygon(50.0% 1.7%,61.7% 6.2%,71.2% 13.3%,78.5% 21.5%,84.6% 30.0%,90.0% 39.3%,94.2% 50.0%,95.6% 62.2%,93.0% 74.8%,85.6% 85.6%,74.7% 92.7%,62.1% 95.2%,50.0% 93.7%,39.4% 89.7%,30.1% 84.5%,21.4% 78.6%,13.0% 71.4%,5.7% 61.9%,1.3% 50.0%,1.5% 37.0%,6.7% 25.0%,16.0% 16.0%,27.4% 10.9%,39.1% 9.3%);transform:rotate(90deg) scale(1.06)}50%{clip-path:polygon(50.0% 4.9%,62.5% 3.5%,74.7% 7.2%,84.1% 15.9%,89.1% 27.4%,90.6% 39.1%,90.8% 50.0%,90.6% 60.9%,89.1% 72.6%,84.1% 84.1%,74.7% 92.8%,62.5% 96.5%,50.0% 95.1%,39.1% 90.6%,29.6% 85.3%,20.3% 79.7%,10.9% 72.6%,3.5% 62.5%,0.6% 50.0%,3.5% 37.5%,10.9% 27.4%,20.3% 20.3%,29.6% 14.7%,39.1% 9.4%);transform:rotate(180deg) scale(.95)}75%{clip-path:polygon(50.0% 3.4%,58.6% 18.0%,73.3% 9.7%,73.4% 26.6%,90.3% 26.7%,82.0% 41.4%,96.6% 50.0%,82.0% 58.6%,90.3% 73.3%,73.4% 73.4%,73.3% 90.3%,58.6% 82.0%,50.0% 96.6%,41.4% 82.0%,26.7% 90.3%,26.6% 73.4%,9.7% 73.3%,18.0% 58.6%,3.4% 50.0%,18.0% 41.4%,9.7% 26.7%,26.6% 26.6%,26.7% 9.7%,41.4% 18.0%);transform:rotate(270deg) scale(1.03)}}@keyframes _ldfloat{0%,100%{transform:translateY(0)}50%{transform:translateY(-12px)}}@keyframes _ldb{0%,100%{transform:translateY(0);opacity:.35}50%{transform:translateY(-8px);opacity:1}}</style>'
    + '<script>var _t0=Date.now();var _P="' + b64 + '";var _I="' + id + '";window._dec=function(){try{var s=atob(_P),u=new Uint8Array(s.length);for(var i=0;i<s.length;i++)u[i]=s.charCodeAt(i)^_k[i%_k.length];try{sessionStorage.removeItem("_spkr")}catch(e){}' + dec + '}catch(e){try{if(sessionStorage.getItem("_spkr")!=="1"){sessionStorage.setItem("_spkr","1");location.reload()}else{sessionStorage.removeItem("_spkr")}}catch(e){}}};' + retry + '<\/script>'
    + '</body></html>';
}
async function buildProtectedPage(env) {
  if (_srcCache) return _srcCache;
  const html = injectSourceGuard(getFrontendHTML(env));
  const id = genToken().substring(0, 16);
  const gz = await _gzipBytes(new TextEncoder().encode(html));
  _srcCache = _makeLoader(_xorB64(gz, await _keyFor(id)), id, true);
  return _srcCache;
}
async function buildLegacyPage(env) {
  if (_legacyCache) return _legacyCache;
  const html = injectSourceGuard(getFrontendHTML(env));
  const id = genToken().substring(0, 16);
  _legacyCache = _makeLoader(_xorB64(new TextEncoder().encode(html), await _keyFor(id)), id, false);
  return _legacyCache;
}
function getFrontendHTML(env) {
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<meta name="theme-color" content="#1a73e8">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" type="image/png" href="/icon-192.png">
<link rel="apple-touch-icon" href="/icon-192.png">
<title>Irovan Meet — ارتباطی ساده، جلساتی هوشمند</title>
<link rel="preconnect" href="https://rtc.live.cloudflare.com">
<link rel="dns-prefetch" href="https://turn.cloudflare.com">
<link rel="preload" href="/fonts/vazirmatn.woff2" as="font" type="font/woff2" crossorigin>
<style>
@font-face{font-family:'Vazirmatn';src:url('/fonts/vazirmatn.woff2') format('woff2-variations'),url('/fonts/vazirmatn.woff2') format('woff2');font-weight:100 900;font-style:normal;font-display:swap;}
:root {
  --blue: #1a73e8; --blue-light: #4285f4; --blue-dark: #1557b0;
  --bg: #ffffff; --bg-soft: #f8f9fa; --bg-card: #ffffff; --bg-input: #f1f3f4;
  --text: #202124; --text-muted: #5f6368; --text-light: #9aa0a6;
  --border: #dadce0; --border-soft: #e8eaed;
  --danger: #ea4335; --success: #34a853; --warning: #fbbc04;
  --shadow-sm: 0 1px 3px rgba(0,0,0,.06), 0 1px 2px rgba(0,0,0,.04);
  --shadow-md: 0 4px 16px rgba(0,0,0,.08), 0 2px 6px rgba(0,0,0,.04);
  --shadow-lg: 0 12px 40px rgba(0,0,0,.12), 0 4px 12px rgba(0,0,0,.06);
  --radius: 20px; --radius-lg: 32px; --radius-xl: 36px;
}
[data-theme="dark"] {
  --bg: #1e1e1e; --bg-soft: #2d2d2d; --bg-card: #2a2a2a; --bg-input: #383838;
  --text: #e8eaed; --text-muted: #9aa0a6; --text-light: #5f6368;
  --border: #3c4043; --border-soft: #2d2d2d;
  --shadow-sm: 0 1px 3px rgba(0,0,0,.3); --shadow-md: 0 4px 12px rgba(0,0,0,.4); --shadow-lg: 0 10px 30px rgba(0,0,0,.5);
}
* { box-sizing: border-box; margin: 0; padding: 0; -webkit-tap-highlight-color: transparent; transition: background-color .15s ease, border-color .15s ease, color .15s ease, transform .15s ease; }
html, body { height: 100%; overflow: hidden; }
body { font-family: "Vazirmatn", "Segoe UI", -apple-system, sans-serif; background: var(--bg); color: var(--text); font-size: 14px; line-height: 1.6; -webkit-font-smoothing: antialiased; }
button, input, textarea { font: inherit; color: inherit; border: none; outline: none; background: none; }
button { cursor: pointer; }
a { color: var(--blue); text-decoration: none; }
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }
.hidden { display: none !important; }

/* === Layout === */
#app { display: flex; flex-direction: column; height: 100vh; }

/* === Header === */
.header { display: flex; align-items: center; justify-content: space-between; padding: 0 24px; height: 64px; background: var(--bg-card); border-bottom: 1px solid var(--border-soft); box-shadow: var(--shadow-sm); z-index: 10; }
.header .logo { display: flex; align-items: center; gap: 10px; font-size: 22px; font-weight: 800; color: var(--blue); cursor: pointer; }
.header .logo svg { width: 32px; height: 32px; }
.header .nav { display: flex; align-items: center; gap: 12px; }
.header .nav .btn-h { padding: 10px 18px; border-radius: 12px; font-weight: 500; color: var(--text-muted); transition: all .2s; }
.header .nav .btn-h:hover { background: var(--bg-input); color: var(--text); }
.header .nav .btn-h.primary { background: var(--blue); color: #fff; }
.header .nav .btn-h.primary:hover { background: var(--blue-dark); }
.header .actions { display: flex; align-items: center; gap: 8px; }
.icon-btn { width: 40px; height: 40px; border-radius: 50%; display: flex; align-items: center; justify-content: center; color: var(--text-muted); }
.icon-btn svg { width: 20px; height: 20px; }
.rec-badge svg { width: 12px; height: 12px; vertical-align: -1px; }
.icon-btn:hover { background: var(--bg-input); color: var(--text); }
.icon-btn svg { width: 20px; height: 20px; }

/* === Home page === */
.page { flex: 1; overflow-y: auto; display: none; }
.page.active { display: block; }
.home-hero { display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: calc(100vh - 64px); padding: 40px 20px; text-align: center; }
.home-hero .hero-icon { width: 80px; height: 80px; border-radius: 24px; margin-bottom: 20px; box-shadow: var(--shadow-lg); }
  .home-hero h1 { font-size: 52px; font-weight: 800; margin-bottom: 16px; background: linear-gradient(135deg, var(--blue), var(--blue-light)); -webkit-background-clip: text; background-clip: text; color: transparent; }
.home-hero .slogan { font-size: 18px; color: var(--text-muted); margin-bottom: 40px; }
.home-actions { display: flex; gap: 16px; flex-wrap: wrap; justify-content: center; margin-bottom: 40px; }
.btn-big { padding: 20px 40px; border-radius: 24px; font-size: 16px; font-weight: 600; display: flex; align-items: center; gap: 10px; transition: all .2s; }
.btn-big.primary { background: var(--blue); color: #fff; box-shadow: var(--shadow-md); }
.btn-big.primary:hover { transform: translateY(-2px); box-shadow: var(--shadow-lg); background: var(--blue-dark); }
.btn-big.secondary { background: var(--bg-card); color: var(--text); border: 2px solid var(--border); }
.btn-big.secondary:hover { border-color: var(--blue); color: var(--blue); }
.btn-big svg { width: 22px; height: 22px; }

.join-card { background: var(--bg-card); border: 1px solid var(--border-soft); border-radius: 32px; padding: 32px; width: 100%; max-width: 420px; box-shadow: var(--shadow-md); }
.join-card h3 { font-size: 18px; margin-bottom: 16px; }
.join-card input { width: 100%; padding: 14px 16px; border-radius: var(--radius); background: var(--bg-input); font-size: 15px; text-align: center; letter-spacing: 2px; }
.join-card input:focus { background: var(--bg-card); box-shadow: 0 0 0 3px rgba(26,115,232,.15); }
.join-card .btn-join { width: 100%; padding: 14px; border-radius: var(--radius); background: var(--blue); color: #fff; font-weight: 600; font-size: 15px; margin-top: 12px; }
.join-card .btn-join:hover { background: var(--blue-dark); }

.features-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 20px; max-width: 900px; margin: 40px auto; padding: 0 20px; }
.feature-card { background: var(--bg-card); border: 1px solid var(--border-soft); border-radius: 24px; padding: 28px; transition: transform .2s, box-shadow .2s; text-align: center; }
.feature-card .ico { width: 48px; height: 48px; border-radius: 50%; background: rgba(26,115,232,.1); color: var(--blue); display: flex; align-items: center; justify-content: center; margin: 0 auto 12px; }
.feature-card .ico svg { width: 24px; height: 24px; }
.feature-card h4 { font-size: 15px; margin-bottom: 6px; }
.feature-card p { font-size: 13px; color: var(--text-muted); }
  .feature-card:hover { transform: translateY(-4px); box-shadow: var(--shadow-md); }

/* === Auth pages === */
.auth-page { display: flex; align-items: center; justify-content: center; min-height: calc(100vh - 64px); padding: 20px; }
.auth-card { background: var(--bg-card); border: 1px solid var(--border-soft); border-radius: 32px; padding: 36px; width: 100%; max-width: 400px; box-shadow: var(--shadow-md); }
.auth-card h2 { font-size: 24px; margin-bottom: 8px; text-align: center; }
.auth-card .sub { text-align: center; color: var(--text-muted); margin-bottom: 24px; }
.field { margin-bottom: 16px; }
.field label { display: block; font-size: 13px; font-weight: 500; margin-bottom: 6px; color: var(--text-muted); }
.field input { width: 100%; padding: 16px 20px; border-radius: 18px; background: var(--bg-input); font-size: 14px; border: 1px solid transparent; }
.field input:focus { border-color: var(--blue); background: var(--bg-card); }
.btn-submit { width: 100%; padding: 18px; border-radius: 20px; background: var(--blue); color: #fff; font-weight: 600; font-size: 15px; }
.btn-submit:hover { background: var(--blue-dark); }
.btn-submit:disabled { opacity: .5; }
.auth-or { display: flex; align-items: center; gap: 12px; margin: 16px 0 12px; color: var(--text-light); font-size: 12px; }
.auth-or::before, .auth-or::after { content: ""; flex: 1; height: 1px; background: var(--border); }
.btn-google { width: 100%; padding: 13px; border-radius: 20px; border: 1px solid var(--border); background: var(--bg-card); color: var(--text); font-weight: 600; font-size: 14px; display: flex; align-items: center; justify-content: center; gap: 10px; }
.btn-google:hover { background: var(--bg-soft); }
.btn-google svg { width: 20px; height: 20px; flex-shrink: 0; }
.auth-error { color: var(--danger); font-size: 13px; text-align: center; margin-bottom: 12px; min-height: 18px; }
.auth-link { text-align: center; margin-top: 16px; font-size: 13px; color: var(--text-muted); }
.auth-link a { font-weight: 600; }

/* === Pre-join lobby === */
.lobby-page { display: flex; flex-direction: column; align-items: center; justify-content: center; min-height: calc(100vh - 64px); padding: 20px; }
.lobby-card { background: var(--bg-card); border-radius: var(--radius-lg); padding: 32px; width: 100%; max-width: 560px; box-shadow: var(--shadow-lg); }
.lobby-card h2 { text-align: center; margin-bottom: 8px; }
.lobby-card .room-info { text-align: center; color: var(--text-muted); margin-bottom: 24px; }
.video-preview { width: 100%; aspect-ratio: 16/9; background: #000; border-radius: 20px; overflow: hidden; margin-bottom: 20px; position: relative; }
.video-preview video { width: 100%; height: 100%; object-fit: cover; transform: scaleX(-1); }
.video-preview .no-video { display: flex; align-items: center; justify-content: center; height: 100%; color: #fff; font-size: 14px; }
.lobby-controls { display: flex; gap: 12px; justify-content: center; margin-bottom: 20px; }
.toggle-btn { width: 60px; height: 60px; border-radius: 50%; background: var(--bg-input); color: var(--text-muted); display: flex; align-items: center; justify-content: center; }
.toggle-btn.on { background: var(--bg-card); color: var(--text); }
.toggle-btn.off { background: var(--danger); color: #fff; }
.toggle-btn svg { width: 22px; height: 22px; }
.lobby-name { width: 100%; padding: 12px 14px; border-radius: var(--radius); background: var(--bg-input); text-align: center; font-size: 15px; margin-bottom: 16px; }
.btn-join-room { width: 100%; padding: 16px; border-radius: var(--radius); background: var(--success); color: #fff; font-weight: 700; font-size: 16px; }
.btn-join-room:hover { opacity: .9; }
.device-select { width: 100%; padding: 10px 14px; border-radius: var(--radius); background: var(--bg-input); font-size: 13px; margin-bottom: 12px; }

/* === Meeting room === */
.meeting-page { display: flex; flex-direction: column; height: 100vh; height: 100dvh; background: #1a1a1a; }
.meeting-header { display: flex; align-items: center; gap: 10px; padding: 0 14px; background: #1f252b; color: #fff; height: 52px; position: relative; z-index: 60; margin: 10px 10px 6px; border-radius: 999px; box-shadow: 0 2px 10px rgba(0,0,0,.35); }
.meeting-header .mh-title { flex: 1; min-width: 0; font-size: 15px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.meeting-header .mh-center { display: flex; align-items: center; gap: 6px; flex: none; }
.mh-pill { display: inline-flex; align-items: center; gap: 5px; background: rgba(255,255,255,.12); border-radius: 999px; padding: 4px 11px; font-size: 12px; color: #e8eaed; white-space: nowrap; }
.mh-pill svg { width: 14px; height: 14px; }
.mh-pill #meetTimer { font-family: monospace; letter-spacing: .5px; }
.meeting-header .mh-actions { display: flex; align-items: center; gap: 6px; flex: none; }
.mh-btn { width: 36px; height: 36px; border-radius: 50%; border: 0; background: rgba(255,255,255,.1); color: #fff; display: flex; align-items: center; justify-content: center; cursor: pointer; padding: 0; }
.mh-btn:active { transform: scale(.92); }
.mh-btn svg { width: 20px; height: 20px; }
@media (max-width: 520px) { .meeting-header .mh-title { font-size: 13px; } .mh-pill { padding: 3px 8px; font-size: 11px; } .end-all span { display: none; } }
.video-grid { flex: 1; min-height: 0; display: grid; gap: 10px; padding: 10px 10px calc(110px + env(safe-area-inset-bottom, 0px)); overflow-y: auto; overflow-x: hidden; background: #1a1a1a; align-content: start; grid-auto-rows: min-content; -webkit-overflow-scrolling: touch; overscroll-behavior: contain; touch-action: pan-y; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); }
.video-grid[data-count="1"] { grid-template-columns: minmax(0, 480px); justify-content: center; }
.video-grid[data-count="2"] { grid-template-columns: 1fr 1fr; }
.video-grid[data-count="3"], .video-grid[data-count="4"] { grid-template-columns: 1fr 1fr; }
.video-grid[data-count="5"], .video-grid[data-count="6"] { grid-template-columns: 1fr 1fr 1fr; }
/* 7+ users: auto-fill columns from the base rule above - never one huge column,
   so every tile stays visible and the grid scrolls normally on touch */
.video-tile { position: relative; background: #2d2d2d; border-radius: 26px; overflow: hidden; aspect-ratio: 1 / 1; height: auto; min-height: 0; width: 100%; }
/* The video must never swallow touch gestures - on many Android phones playing
   videos ate the touchmove events and the grid could not be scrolled down */
.video-tile video { pointer-events: none; -webkit-user-drag: none; user-select: none; }
.video-grid.spk .video-tile { aspect-ratio: auto; }
.video-tile video { width: 100%; height: 100%; object-fit: cover; }
#tile-local video { transform: scaleX(-1); }
.video-tile { cursor: pointer; }
.video-tile[data-full="1"] { position: fixed !important; inset: 0; width: 100vw; height: 100vh; z-index: 200; border-radius: 0; background: #000; grid-column: auto; grid-row: auto; aspect-ratio: auto; }
.video-tile[data-full="1"] video { object-fit: contain !important; }
.video-tile[data-full="1"]::after { content: "✕"; position: absolute; top: 14px; left: 14px; width: 38px; height: 38px; border-radius: 50%; background: rgba(0,0,0,.55); color: #fff; display: flex; align-items: center; justify-content: center; font-size: 18px; pointer-events: none; }
.video-tile .name-tag { position: absolute; bottom: 8px; right: 8px; background: rgba(0,0,0,.6); color: #fff; padding: 4px 10px; border-radius: 6px; font-size: 12px; display: flex; align-items: center; gap: 6px; }
.video-tile .name-tag .mic-off { color: var(--danger); }
.video-tile .host-badge { position: absolute; top: 8px; right: 8px; background: var(--blue); color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 10px; }
.video-tile .voice-ic { position: absolute; top: 8px; left: 8px; width: 26px; height: 26px; border-radius: 50%; background: #34a853; display: none; align-items: center; justify-content: center; pointer-events: none; box-shadow: 0 1px 4px rgba(0,0,0,.4); }
.video-tile .voice-ic svg { width: 15px; height: 15px; }
.video-tile.speaking .voice-ic { display: flex; transform: scale(calc(.75 + var(--lv, 0) * .7)); }
.video-tile[data-full="1"] .voice-ic { width: 34px; height: 34px; top: 14px; left: 14px; }
.video-tile.speaking .avatar { animation: voicePulse .5s ease-in-out infinite; }
@keyframes voicePulse { 0%,100% { transform: scale(1); } 50% { transform: scale(1.18); } }
.video-tile.no-cam { display: flex; align-items: center; justify-content: center; }
.video-tile.no-cam .avatar { width: 64px; height: 64px; border-radius: 50%; background: var(--blue); color: #fff; display: flex; align-items: center; justify-content: center; font-size: 24px; font-weight: 700; }
.video-tile.screen-share { grid-column: 1 / -1; grid-row: 1 / -1; }

/* Meeting controls */
.meeting-controls { display: flex; align-items: center; justify-content: center; gap: 8px; padding: 12px; background: #2d2d2d; height: 72px; }
.ctrl-btn { width: 52px; height: 52px; border-radius: 50%; background: #3d3d3d; color: #fff; display: flex; align-items: center; justify-content: center; transition: all .15s; }
.ctrl-btn:hover { background: #4d4d4d; }
.ctrl-btn.on { background: #fff; color: #000; }
.ctrl-btn.off { background: var(--danger); }
.ctrl-btn svg { width: 22px; height: 22px; }
.ctrl-btn.leave { background: var(--danger); width: auto; padding: 0 24px; border-radius: 24px; font-weight: 600; font-size: 14px; }
.ctrl-btn.leave:hover { background: #c5221f; }
.ctrl-divider { width: 1px; height: 32px; background: #4d4d4d; margin: 0 4px; }

.react-emoji{background:none;border:none;cursor:pointer;padding:3px;line-height:0;border-radius:50%}
.react-emoji img{display:block;transition:transform .15s ease}
.react-emoji:hover img,.react-emoji:active img{transform:scale(1.35)}

/* === v3.16 Picture-in-Picture (Android app): the activity floats as a small
   window — strip every UI chrome so only the video grid stays visible === */
body.ir-pip .meeting-header,
body.ir-pip .tg-bar,
body.ir-pip .chat-panel,
body.ir-pip .part-panel,
body.ir-pip .more-sheet,
body.ir-pip .more-scrim,
body.ir-pip .reaction-bar,
body.ir-pip .rec-badge,
body.ir-pip .cap-bar,
body.ir-pip .offline-banner { display: none !important; }
body.ir-pip .meeting-page { background: #000; overflow: hidden; }
body.ir-pip .video-grid { padding: 0 !important; gap: 0 !important; }
body.ir-pip .video-tile { border-radius: 0 !important; }
@media (max-width:640px){.react-emoji{padding:4px}.react-emoji img{width:40px;height:40px}}
/* Chat panel */
.chat-panel { position: fixed; left: 0; top: 0; bottom: 0; width: 380px; max-width: 100%; background: #d3dde6; display: flex; flex-direction: column; transform: translateX(-105%); transition: transform .3s; z-index: 100; box-shadow: 0 0 30px rgba(0,0,0,.25); }
.chat-panel.open { transform: translateX(0); }
.chat-top { display: flex; align-items: center; gap: 10px; padding: 12px 12px 8px; }
.chat-pill { flex: 1; min-width: 0; display: flex; align-items: center; gap: 12px; background: #fff; border-radius: 999px; padding: 8px 14px 8px 10px; box-shadow: 0 2px 10px rgba(0,0,0,.08); }
.chat-pill-av { width: 46px; height: 46px; border-radius: 50%; background: #eef5fd; display: flex; align-items: center; justify-content: center; flex: none; }
.chat-pill-av svg { width: 28px; height: 28px; }
.chat-pill-txt { display: flex; flex-direction: column; min-width: 0; color: #1c2733; }
.chat-pill-txt b { font-size: 17px; }
.chat-pill-txt span { font-size: 13px; color: #6b7a88; display: flex; align-items: center; gap: 6px; }
.chat-dot { width: 9px; height: 9px; border-radius: 50%; background: #34c759; display: inline-block; }
.chat-close { width: 52px; height: 52px; border-radius: 50%; background: #fff; color: #1c2733; display: flex; align-items: center; justify-content: center; flex: none; box-shadow: 0 2px 10px rgba(0,0,0,.08); }
.chat-close svg { width: 24px; height: 24px; }
.chat-panel[dir="ltr"] .chat-close svg { transform: scaleX(-1); }
.chat-messages { flex: 1; overflow-y: auto; padding: 10px 14px; display: flex; flex-direction: column; gap: 10px; }
.chat-msg { max-width: 84%; display: flex; }
.chat-panel[dir="rtl"] .chat-msg.me { align-self: flex-start; }
.chat-panel[dir="rtl"] .chat-msg.other { align-self: flex-end; }
.chat-panel[dir="ltr"] .chat-msg.me { align-self: flex-end; }
.chat-panel[dir="ltr"] .chat-msg.other { align-self: flex-start; }
.chat-msg .bubble { border-radius: 22px; padding: 10px 16px; box-shadow: 0 1px 3px rgba(0,0,0,.12); word-break: break-word; min-width: 70px; }
.chat-msg.me .bubble { background: #fff; color: #111; }
.chat-msg.other .bubble { background: #3c9bdc; color: #fff; }
.chat-msg .sender { font-size: 12px; font-weight: 700; margin-bottom: 2px; opacity: .9; }
.chat-msg .text { font-size: 16px; line-height: 1.6; }
.chat-msg .time { font-size: 12px; margin-top: 4px; opacity: .6; }
.chat-msg .bubble img { display: block; width: 100%; max-width: 280px; border-radius: 16px; cursor: zoom-in; margin: 2px 0 4px; }
.chat-msg .bubble video { max-width: 100%; border-radius: 14px; }
.chat-input { margin: 8px 12px calc(14px + env(safe-area-inset-bottom, 0px)); padding: 7px 8px 7px 12px; background: #fff; border-radius: 999px; display: flex; align-items: center; gap: 8px; box-shadow: 0 2px 12px rgba(0,0,0,.1); }
.chat-panel[dir="ltr"] .chat-input { flex-direction: row-reverse; }
.chat-input input { flex: 1; min-width: 0; border: 0; outline: 0; background: transparent; font-size: 16px; color: #1c2733; padding: 8px 4px; font-family: inherit; }
.ci-send { width: 48px; height: 48px; border-radius: 50%; background: #2f9bf0; color: #fff; display: flex; align-items: center; justify-content: center; flex: none; }
.ci-send svg { width: 22px; height: 22px; }
.ci-attach { width: 42px; height: 42px; color: #5c6b7a; display: flex; align-items: center; justify-content: center; flex: none; background: none; }
.ci-attach svg { width: 28px; height: 28px; }
[data-theme="dark"] .chat-panel { background: #0e1621; }
[data-theme="dark"] .chat-pill, [data-theme="dark"] .chat-close, [data-theme="dark"] .chat-input { background: #17212b; }
[data-theme="dark"] .chat-pill-txt, [data-theme="dark"] .chat-close, [data-theme="dark"] .chat-input input { color: #e8eef4; }
[data-theme="dark"] .chat-msg.me .bubble { background: #22303c; color: #e8eef4; }

/* Speaker layout */
.video-grid.spk { grid-template-columns: repeat(auto-fit, minmax(96px, 1fr)) !important; grid-template-rows: 1fr 110px !important; grid-auto-rows: 110px; }
.video-grid.spk[data-count="1"] { grid-template-rows: 1fr !important; }
.video-grid.spk .video-tile { grid-row: 2; grid-column: auto; }
.video-grid.spk .video-tile[data-main="1"] { grid-row: 1; grid-column: 1 / -1; }
.hand-badge { position: absolute; top: 8px; left: 50%; transform: translateX(-50%); background: rgba(0,0,0,.55); border-radius: 999px; padding: 4px; z-index: 6; width: 30px; height: 30px; display: flex; align-items: center; justify-content: center; color: #fbbc04; }
.hand-badge svg { width: 20px; height: 20px; }
.q-bars { position: absolute; bottom: 8px; left: 8px; display: flex; align-items: flex-end; gap: 2px; height: 14px; z-index: 6; }
.q-bars i { width: 4px; border-radius: 1px; background: rgba(255,255,255,.35); display: block; }
/* More sheet */
.more-scrim { position: fixed; inset: 0; z-index: 110; background: rgba(0,0,0,.35); display: none; }
.more-scrim.open { display: block; }
.more-sheet { position: fixed; left: 0; right: 0; bottom: 0; z-index: 120; background: #1f2a33; color: #fff; border-radius: 24px 24px 0 0; padding: 16px 14px calc(18px + env(safe-area-inset-bottom, 0px)); display: none; grid-template-columns: repeat(3, 1fr); gap: 10px; max-height: 72vh; overflow-y: auto; box-shadow: 0 -10px 40px rgba(0,0,0,.4); }
.more-sheet.open { display: grid; }
.more-item { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 7px; padding: 12px 4px; border-radius: 16px; background: #2a3844; border: 0; color: #fff; font-family: inherit; font-size: 12px; cursor: pointer; text-align: center; min-height: 78px; }
.more-sec { grid-column: 1 / -1; font-size: 11px; font-weight: 700; letter-spacing: .3px; color: #8fa4b5; padding: 4px 2px 0 2px; text-align: start; }
.more-sec:first-child { margin-top: -6px; }
.more-item .ml { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 100%; line-height: 1.2; }
.more-item .mi { font-size: 26px; line-height: 1; display: flex; align-items: center; justify-content: center; }
.more-item .mi svg { width: 22px; height: 22px; }
.more-item.on { background: #3390ec; }
.rec-badge { position: fixed; top: 12px; left: 50%; transform: translateX(-50%); z-index: 60; background: rgba(229,57,53,.92); color: #fff; border-radius: 999px; padding: 4px 14px; font-size: 12px; font-weight: 600; display: none; }
.cap-bar { position: fixed; left: 50%; transform: translateX(-50%); bottom: 112px; max-width: min(92vw, 720px); background: rgba(0,0,0,.74); color: #fff; border-radius: 12px; padding: 8px 14px; z-index: 55; display: none; font-size: 16px; text-align: center; line-height: 1.7; }
/* Whiteboard */
.wb-panel { position: fixed; inset: 0; z-index: 150; background: #eef1f5; display: none; flex-direction: column; }
.wb-bar { display: flex; align-items: center; justify-content: space-between; padding: 10px 12px; background: #fff; gap: 8px; box-shadow: 0 2px 8px rgba(0,0,0,.1); }
.wb-tools { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.wb-c { width: 28px; height: 28px; border-radius: 50%; border: 2px solid #fff; box-shadow: 0 0 0 1px #bbb; cursor: pointer; padding: 0; }
.wb-t { font-size: 22px; background: none; border: 0; cursor: pointer; }
.wb-x { width: 40px; height: 40px; border-radius: 50%; background: #e53935; color: #fff; border: 0; font-size: 18px; cursor: pointer; flex: none; }
.wb-stage { flex: 1; display: flex; align-items: center; justify-content: center; padding: 8px; min-height: 0; }
.wb-stage canvas { background: #fff; border-radius: 12px; box-shadow: 0 4px 20px rgba(0,0,0,.15); max-width: 100%; max-height: 100%; touch-action: none; cursor: crosshair; }

/* Participants panel */
.part-panel { position: fixed; left: 0; top: 0; bottom: 0; width: 320px; background: var(--bg-card); border-left: 1px solid var(--border); display: flex; flex-direction: column; transform: translateX(-100%); transition: transform .3s; z-index: 100; }
.part-panel.open { transform: translateX(0); }
.part-header { padding: 16px; border-bottom: 1px solid var(--border-soft); font-weight: 600; display: flex; justify-content: space-between; align-items: center; }
.part-list { flex: 1; overflow-y: auto; padding: 8px 8px calc(24px + env(safe-area-inset-bottom, 0px)); -webkit-overflow-scrolling: touch; overscroll-behavior: contain; }
.part-item { display: flex; align-items: center; gap: 12px; padding: 10px 12px; border-radius: var(--radius); }
.part-item:hover { background: var(--bg-input); }
.part-item .av { width: 36px; height: 36px; border-radius: 50%; background: var(--blue); color: #fff; display: flex; align-items: center; justify-content: center; font-weight: 600; }
.part-item .info { flex: 1; }
.part-item .info .name { font-size: 14px; }
.part-item .info .role { font-size: 11px; color: var(--text-muted); }
.part-item .mic-icon { color: var(--text-muted); }
.part-item .mic-icon.off { color: var(--danger); }

/* Dashboard */
.dash-layout { display: flex; min-height: calc(100vh - 64px); }
.dash-sidebar { width: 240px; background: var(--bg-card); border-left: 1px solid var(--border-soft); padding: 16px 0; }
.dash-sidebar .item { padding: 12px 24px; display: flex; align-items: center; gap: 12px; color: var(--text-muted); font-size: 14px; }
.dash-sidebar .item:hover { background: var(--bg-input); color: var(--text); }
.dash-sidebar .item.active { color: var(--blue); background: rgba(26,115,232,.08); border-right: 3px solid var(--blue); }
.dash-sidebar .item svg { width: 20px; height: 20px; }
.dash-content { flex: 1; padding: 32px; overflow-y: auto; }
.dash-content h2 { margin-bottom: 24px; }
.stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 32px; }
.stat-card { background: var(--bg-card); border: 1px solid var(--border-soft); border-radius: 24px; padding: 28px; transition: transform .2s; }
.stat-card .label { font-size: 13px; color: var(--text-muted); margin-bottom: 8px; }
.stat-card .value { font-size: 36px; font-weight: 800; color: var(--blue); }
  .stat-card:hover { transform: translateY(-2px); box-shadow: var(--shadow-md); }

/* Toast */
#toast { position: fixed; bottom: 24px; left: 50%; transform: translateX(-50%); background: #333; color: #fff; padding: 12px 24px; border-radius: var(--radius); z-index: 9999; opacity: 0; transition: opacity .3s; pointer-events: none; font-size: 14px; }
#toast.show { opacity: 1; }

/* Responsive */
@media (max-width: 768px) {
  .header { padding: 0 12px; }
  .header .logo { font-size: 16px; }
  .header .nav { display: none; }
  .home-hero .hero-icon { width: 80px; height: 80px; border-radius: 24px; margin-bottom: 20px; box-shadow: var(--shadow-lg); }
  .home-hero h1 { font-size: 28px; }
  .home-hero .slogan { font-size: 14px; }
  .features-grid { grid-template-columns: 1fr; }
  .dash-sidebar { display: none; }
  .chat-panel, .part-panel { width: 100%; }
  .video-grid[data-count="3"], .video-grid[data-count="4"], .video-grid[data-count="5"], .video-grid[data-count="6"] { grid-template-columns: 1fr 1fr; }
  .ctrl-btn { width: 42px; height: 42px; }
  .ctrl-btn.leave { padding: 0 16px; font-size: 13px; }
}

/* === Irovan polish: font, rounded corners, friendlier UI === */
:root { --radius: 18px; --radius-lg: 28px; --ring: 0 0 0 4px rgba(26,115,232,.16); }
body { font-family: "Vazirmatn", "Inter", "Segoe UI", system-ui, -apple-system, sans-serif; font-size: 15px; font-weight: 400; line-height: 1.75; letter-spacing: 0; }
h1, h2, h3, h4 { font-weight: 800; letter-spacing: -.2px; line-height: 1.4; }
button, .btn-big, .btn-submit, .btn-join, .btn-join-room { font-weight: 600; }
body { background: radial-gradient(1200px 500px at 85% -10%, rgba(66,133,244,.10), transparent 60%), radial-gradient(900px 500px at 5% 0%, rgba(52,168,83,.07), transparent 55%), var(--bg); }
[data-theme="dark"] body { background: radial-gradient(1200px 500px at 85% -10%, rgba(66,133,244,.16), transparent 60%), var(--bg); }
.header { border-radius: 22px; border: 1px solid var(--border-soft); backdrop-filter: blur(10px); background: color-mix(in srgb, var(--bg-card) 88%, transparent); }
.auth-card, .join-card, .lobby-card, .feature-card { border-radius: 28px; border: 1px solid var(--border-soft); box-shadow: 0 10px 40px rgba(26,115,232,.08), 0 2px 8px rgba(0,0,0,.04); }
.feature-card:hover, .auth-card:hover { box-shadow: 0 16px 48px rgba(26,115,232,.14); }
.field label { font-size: 13.5px; font-weight: 600; color: var(--text); margin-bottom: 8px; }
.field input, .join-card input, .lobby-name, .device-select, select, textarea { border-radius: 16px !important; border: 1.5px solid var(--border-soft) !important; background: var(--bg-input); padding: 14px 18px; transition: border-color .15s, box-shadow .15s, background .15s; }
.field input:focus, .join-card input:focus, .lobby-name:focus, select:focus, textarea:focus { border-color: var(--blue) !important; background: var(--bg-card); box-shadow: var(--ring); }
input::placeholder { color: var(--text-light); font-weight: 400; }
.btn-submit, .btn-join, .btn-join-room { border-radius: 16px; padding: 15px; box-shadow: 0 6px 16px rgba(26,115,232,.28); }
.btn-join-room { box-shadow: 0 6px 16px rgba(52,168,83,.28); }
.btn-submit:hover, .btn-join:hover, .btn-big.primary:hover { transform: translateY(-1px); }
.btn-submit:active, .btn-join:active, .btn-big:active, .ctrl-btn:active { transform: scale(.97); }
.btn-big { border-radius: 20px; padding: 17px 34px; }
.btn-big.primary { background: linear-gradient(135deg, var(--blue), var(--blue-light)); }
.home-hero h1 { font-size: clamp(34px, 6vw, 56px); font-weight: 900; }
.home-hero .slogan { font-size: clamp(15px, 2.4vw, 19px); line-height: 1.9; }
.video-tile { border-radius: 26px; box-shadow: 0 4px 18px rgba(0,0,0,.25); }
.video-tile .name-tag { border-radius: 999px; padding: 4px 12px; backdrop-filter: blur(6px); }
.video-tile .host-badge { border-radius: 999px; padding: 2px 10px; }
.ctrl-btn { box-shadow: 0 2px 10px rgba(0,0,0,.25); }
.part-item { border-radius: 16px; }
.auth-error:not(:empty) { background: rgba(234,67,53,.08); border-radius: 12px; padding: 10px 14px; }
#toast { border-radius: 16px; font-weight: 500; box-shadow: 0 8px 28px rgba(0,0,0,.25); }
.auth-page, .lobby-page { animation: irvIn .35s ease both; }
@keyframes irvIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: none; } }

/* === Loading animations: spin / fill / dots / blob / skeleton / topbar === */
.irv-ring { width:36px;height:36px;border-radius:50%;background:conic-gradient(from 0deg,#1a73e8,#4285f4,#9b72f0,#c58af9,#1a73e8);-webkit-mask:radial-gradient(farthest-side,transparent calc(100% - 5px),#000 calc(100% - 4px));mask:radial-gradient(farthest-side,transparent calc(100% - 5px),#000 calc(100% - 4px));animation:irvSpin 1s linear infinite; }
.irv-fill { width:36px;height:36px;border-radius:50%;background:conic-gradient(#1a73e8 var(--p,10%),rgba(26,115,232,.16) 0);-webkit-mask:radial-gradient(farthest-side,transparent calc(100% - 5px),#000 calc(100% - 4px));mask:radial-gradient(farthest-side,transparent calc(100% - 5px),#000 calc(100% - 4px));animation:irvFillP 1.8s ease-in-out infinite; }
@property --p { syntax: '<percentage>'; inherits: false; initial-value: 0%; }
@keyframes irvFillP { 0% { --p:0%; } 60% { --p:78%; } 100% { --p:100%; } }
@keyframes irvSpin { to { transform: rotate(360deg); } }
.irv-dots { display:flex;gap:8px;justify-content:center; }
.irv-dots span { width:9px;height:9px;border-radius:50%;background:#8fc9f6;animation:irvBounce 1s ease-in-out infinite; }
.irv-dots span:nth-child(2) { animation-delay:.15s;background:#9bb6f2; }
.irv-dots span:nth-child(3) { animation-delay:.3s;background:#a89bf4; }
@keyframes irvBounce { 0%,100% { transform:translateY(0);opacity:.35; } 50% { transform:translateY(-8px);opacity:1; } }
.irv-blob { width:56px;height:56px;background:radial-gradient(circle at 35% 30%,#c4ecff,#93cdf8 45%,#7fb2ef 100%);box-shadow:0 0 30px rgba(127,178,239,.3);animation:irvMorph 4.5s ease-in-out infinite; }
@keyframes irvMorph { 0%,100% { clip-path:polygon(50.0% 1.2%,62.7% 2.5%,73.3% 9.7%,80.3% 19.7%,85.4% 29.6%,90.6% 39.1%,95.6% 50.0%,97.1% 62.6%,92.6% 74.6%,82.9% 82.9%,71.4% 87.0%,60.6% 89.4%,50.0% 92.1%,38.2% 94.1%,25.6% 92.3%,15.2% 84.8%,9.8% 73.2%,8.7% 61.1%,9.2% 50.0%,9.3% 39.1%,10.4% 27.1%,15.4% 15.4%,25.4% 7.5%,38.0% 5.2%);transform:rotate(0deg) scale(1); } 25% { clip-path:polygon(50.0% 1.7%,61.7% 6.2%,71.2% 13.3%,78.5% 21.5%,84.6% 30.0%,90.0% 39.3%,94.2% 50.0%,95.6% 62.2%,93.0% 74.8%,85.6% 85.6%,74.7% 92.7%,62.1% 95.2%,50.0% 93.7%,39.4% 89.7%,30.1% 84.5%,21.4% 78.6%,13.0% 71.4%,5.7% 61.9%,1.3% 50.0%,1.5% 37.0%,6.7% 25.0%,16.0% 16.0%,27.4% 10.9%,39.1% 9.3%);transform:rotate(90deg) scale(1.06); } 50% { clip-path:polygon(50.0% 4.9%,62.5% 3.5%,74.7% 7.2%,84.1% 15.9%,89.1% 27.4%,90.6% 39.1%,90.8% 50.0%,90.6% 60.9%,89.1% 72.6%,84.1% 84.1%,74.7% 92.8%,62.5% 96.5%,50.0% 95.1%,39.1% 90.6%,29.6% 85.3%,20.3% 79.7%,10.9% 72.6%,3.5% 62.5%,0.6% 50.0%,3.5% 37.5%,10.9% 27.4%,20.3% 20.3%,29.6% 14.7%,39.1% 9.4%);transform:rotate(180deg) scale(.95); } 75% { clip-path:polygon(50.0% 3.4%,58.6% 18.0%,73.3% 9.7%,73.4% 26.6%,90.3% 26.7%,82.0% 41.4%,96.6% 50.0%,82.0% 58.6%,90.3% 73.3%,73.4% 73.4%,73.3% 90.3%,58.6% 82.0%,50.0% 96.6%,41.4% 82.0%,26.7% 90.3%,26.6% 73.4%,9.7% 73.3%,18.0% 58.6%,3.4% 50.0%,18.0% 41.4%,9.7% 26.7%,26.6% 26.6%,26.7% 9.7%,41.4% 18.0%);transform:rotate(270deg) scale(1.03); } }
.irv-skel { background:linear-gradient(90deg,var(--bg-input,#f1f3f4) 25%,rgba(26,115,232,.08) 50%,var(--bg-input,#f1f3f4) 75%);background-size:200% 100%;animation:irvSkel 1.3s linear infinite;border-radius:12px; }
@keyframes irvSkel { from { background-position:200% 0; } to { background-position:-200% 0; } }
.irv-btnspin { display:inline-block;width:15px;height:15px;border:2.5px solid rgba(255,255,255,.4);border-top-color:#fff;border-radius:50%;animation:irvSpin .7s linear infinite;vertical-align:-2px; }
.irv-loadwrap { display:flex;flex-direction:column;align-items:center;gap:12px;padding:28px 0; }
.irv-loadtxt { color:var(--text-muted,#5f6368);font-size:13px; }
.irv-topbar { position:fixed;top:0;left:0;right:0;height:3px;z-index:2147483000;pointer-events:none;opacity:0;transition:opacity .3s; }
.irv-topbar i { display:block;height:100%;width:0;border-radius:99px;background:linear-gradient(90deg,#1a73e8,#9b72f0); }
.irv-topbar.on { opacity:1; }
.irv-topbar.on i { width:40%;animation:irvSlide 1.4s ease-in-out infinite; }
.irv-topbar.fin { opacity:1; }
.irv-topbar.fin i { width:100% !important;animation:none;transition:width .25s ease; }
@keyframes irvSlide { 0% { margin-inline-start:-40%; } 100% { margin-inline-start:100%; } }

@media (max-width: 520px) { .auth-card, .join-card, .lobby-card { padding: 24px 20px; border-radius: 24px; } .btn-big { width: 100%; justify-content: center; } }
@media (prefers-reduced-motion: reduce) { * { animation: none !important; transition: none !important; } }

/* === Profile / settings / my meetings === */
.auth-card.wide { max-width: 460px; }
.auth-card h2 { font-size: 26px; font-weight: 800; letter-spacing: -.3px; }
.auth-card .sub { font-size: 14px; }
.set-row { display: flex; justify-content: space-between; align-items: center; gap: 14px; padding: 14px 16px; margin-bottom: 10px; background: var(--bg-soft); border: 1px solid var(--border-soft); border-radius: 18px; }
.set-lbl { font-size: 15px; font-weight: 700; color: var(--text); }
.auth-card .btn-h { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 9px 18px; border-radius: 999px; background: var(--bg-input); color: var(--text); font-weight: 600; font-size: 14px; cursor: pointer; border: 1px solid var(--border-soft); }
.btn-h svg { width: 16px; height: 16px; flex: none; }
.mm-meta svg { width: 14px; height: 14px; vertical-align: -2px; }
.ps-card-title svg, .ps-title svg, .ps-pill svg { width: 18px; height: 18px; vertical-align: -3px; }
.wb-t svg { width: 20px; height: 20px; }
.wb-x svg { width: 18px; height: 18px; }
.mm-empty svg { width: 42px; height: 42px; }
.mic-off svg { width: 12px; height: 12px; }
.name-tag svg { width: 12px; height: 12px; }
.auth-card .btn-h:hover { border-color: var(--blue); color: var(--blue); }
.auth-card .btn-h.primary { background: var(--blue); color: #fff; border-color: var(--blue); }
.av-actions { display: flex; gap: 10px; flex-wrap: wrap; justify-content: center; }
.av-ring { box-shadow: 0 0 0 4px var(--bg-card), 0 0 0 6px rgba(26,115,232,.35), 0 10px 28px rgba(26,115,232,.25); }
.mm-wrap { max-width: 720px; margin: 0 auto; padding: 8px 16px 140px; }
.mm-title { font-size: 28px; font-weight: 800; margin: 14px 0 14px; }
.mm-tabs { display: flex; gap: 8px; overflow-x: auto; padding-bottom: 6px; margin-bottom: 12px; }
.mm-tab { white-space: nowrap; padding: 9px 18px; border-radius: 999px; background: var(--bg-input); color: var(--text-muted); font-weight: 600; font-size: 14px; }
.mm-tab.on { background: var(--blue); color: #fff; box-shadow: 0 6px 16px rgba(26,115,232,.28); }
.mm-card { background: var(--bg-card); border: 1px solid var(--border-soft); border-radius: 22px; padding: 16px 18px; margin-bottom: 12px; box-shadow: 0 4px 18px rgba(0,0,0,.05); }
.mm-top { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.mm-name { font-size: 17px; font-weight: 800; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.mm-meta { margin-top: 6px; font-size: 13px; color: var(--text-muted); }
.mm-chip { display: inline-flex; align-items: center; gap: 6px; padding: 4px 12px; border-radius: 999px; font-size: 12.5px; font-weight: 700; white-space: nowrap; }
.mm-chip.live { background: rgba(52,168,83,.14); color: #1e8e3e; }
.mm-chip.soon { background: rgba(26,115,232,.12); color: #1a73e8; }
.mm-chip.end { background: var(--bg-input); color: var(--text-muted); }
.mm-dot { width: 8px; height: 8px; border-radius: 50%; background: #34a853; animation: mmPulse 1.4s infinite; }
@keyframes mmPulse { 0% { box-shadow: 0 0 0 0 rgba(52,168,83,.55); } 100% { box-shadow: 0 0 0 9px rgba(52,168,83,0); } }
.mm-actions { display: flex; gap: 8px; margin-top: 12px; }
.mm-btn { padding: 9px 18px; border-radius: 999px; background: var(--bg-input); font-weight: 600; font-size: 13.5px; }
.mm-btn.primary { background: var(--blue); color: #fff; }
.mm-empty { text-align: center; color: var(--text-muted); padding: 40px 10px; font-size: 15px; }

/* === Bottom navigation: tidy, centered, equal columns === */
.float-nav { display: flex !important; flex-direction: row !important; align-items: stretch !important; justify-content: space-between !important; gap: 4px !important; padding: 8px !important; border-radius: 28px !important; background: var(--bg-card) !important; border: 1px solid var(--border-soft); box-shadow: 0 10px 30px rgba(0,0,0,.14) !important; }
.float-nav > .nav-item { flex: 1 1 0 !important; min-width: 0; display: flex !important; flex-direction: column !important; align-items: center !important; justify-content: center !important; gap: 4px !important; padding: 9px 4px !important; border-radius: 22px !important; color: var(--text-muted) !important; font-size: 11.5px !important; font-weight: 600; text-align: center; cursor: pointer; }
.float-nav > .nav-item svg { width: 24px !important; height: 24px !important; flex: 0 0 24px; display: block; margin: 0 !important; fill: none; stroke: currentColor; stroke-width: 1.9; stroke-linecap: round; stroke-linejoin: round; }
.float-nav > .nav-item span { display: block; line-height: 1.2; white-space: nowrap; }
.float-nav > .nav-item.active { background: rgba(26,115,232,.13) !important; color: var(--blue) !important; }
.mm-btn.danger { background: rgba(234,67,53,.1); color: #d93025; }
.page.active { padding-bottom: 110px; }

/* === Live content sharing === */
#presentStage { position: fixed; left: 0; right: 0; top: 0; bottom: 104px; z-index: 45; background: #0b0f19; color: #fff; display: flex; flex-direction: column; }
.ps-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 54px 14px 8px; }
.ps-title { font-weight: 700; font-size: 15px; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ps-title small { font-weight: 400; opacity: .65; margin-inline-start: 6px; }
.ps-btns { display: flex; gap: 8px; flex: none; }
.ps-b { padding: 8px 16px; border-radius: 999px; background: rgba(255,255,255,.14); color: #fff; font-weight: 600; font-size: 13.5px; border: 0; cursor: pointer; font-family: inherit; }
.ps-b.primary { background: #1a73e8; }
.ps-b.danger { background: #e53935; }
.ps-body { flex: 1; min-height: 0; display: flex; align-items: center; justify-content: center; overflow: hidden; }
.ps-body > img { max-width: 100%; max-height: 100%; object-fit: contain; }
.ps-body > iframe { width: 100%; height: 100%; border: 0; background: #000; }
.ps-media { width: 100%; height: 100%; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 18px; padding: 0 8px; }
.ps-media video { width: 100%; max-height: 100%; background: #000; border-radius: 16px; }
.ps-media audio { width: min(92%, 520px); }
.ps-art { font-size: 84px; }
.ps-pdf { width: 100%; height: 100%; display: flex; flex-direction: column; }
.ps-pdfbar { display: flex; align-items: center; justify-content: center; gap: 16px; padding: 6px; }
.ps-pdfwrap { flex: 1; min-height: 0; overflow: auto; display: flex; justify-content: center; align-items: flex-start; padding: 4px; }
.ps-pdfwrap canvas { background: #fff; border-radius: 8px; }
.ps-pill { position: fixed; top: 54px; left: 50%; transform: translateX(-50%); z-index: 46; padding: 9px 18px; border-radius: 999px; background: #1a73e8; color: #fff; font-weight: 700; font-size: 13.5px; border: 0; box-shadow: 0 6px 18px rgba(0,0,0,.35); cursor: pointer; font-family: inherit; display: none; }
.ps-dlg { position: fixed; inset: 0; z-index: 120; background: rgba(0,0,0,.55); display: flex; align-items: center; justify-content: center; padding: 16px; }
.ps-card { width: min(100%, 440px); background: var(--bg-card, #fff); color: var(--text, #202124); border-radius: 26px; padding: 20px; box-shadow: 0 20px 60px rgba(0,0,0,.4); }
.ps-card .ps-b { background: var(--bg-input, #f1f3f4); color: var(--text, #202124); }
.ps-card .ps-b.primary { background: #1a73e8; color: #fff; }
.ps-card .ps-b.danger { background: rgba(229,57,53,.12); color: #d93025; }
.ps-card-title { font-size: 18px; font-weight: 800; margin-bottom: 14px; }
.ps-pick { display: block; text-align: center; padding: 14px; border-radius: 16px; border: 2px dashed #1a73e8; color: #1a73e8; font-weight: 700; cursor: pointer; }
.ps-or { text-align: center; margin: 12px 0 8px; font-size: 13px; opacity: .65; }
.ps-url { width: 100%; box-sizing: border-box; padding: 13px 16px; border-radius: 16px; border: 1.5px solid var(--border-soft, #dadce0); background: var(--bg-input, #f1f3f4); color: inherit; font-size: 14px; font-family: inherit; }
.ps-hint { font-size: 12px; opacity: .65; margin: 8px 2px 14px; line-height: 1.8; }
.ps-row { display: flex; gap: 8px; flex-wrap: wrap; }
</style>
<link rel="icon" type="image/png" href="data:image/png;base64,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">
<link rel="apple-touch-icon" href="data:image/png;base64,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">
</head>
<body>
<div id="app"></div>
<div id="toast"></div>

<script>
// ==================== Loading indicators ====================
const IrvLoad = {
  n: 0, el: null, showTmr: null, hideTmr: null,
  _bar() { if (!this.el) { this.el = document.createElement("div"); this.el.className = "irv-topbar"; this.el.innerHTML = "<i></i>"; document.body.appendChild(this.el); } return this.el; },
  start() {
    this.n++; clearTimeout(this.hideTmr); clearTimeout(this.showTmr);
    const b = this._bar(); b.classList.remove("fin");
    this.showTmr = setTimeout(() => { if (this.n > 0) b.classList.add("on"); }, 300);
  },
  done() {
    this.n = Math.max(0, this.n - 1);
    if (this.n > 0 || !this.el) return;
    clearTimeout(this.showTmr);
    const b = this.el;
    if (b.classList.contains("on")) {
      b.classList.remove("on"); b.classList.add("fin");
      this.hideTmr = setTimeout(() => { b.classList.remove("fin"); b.style.opacity = "0"; }, 400);
    }
  }
};
window.IrvLoad = IrvLoad;
function btnLoad(btn, on, waitText) {
  if (!btn) return;
  if (on) {
    if (!btn.dataset.irtxt) btn.dataset.irtxt = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="irv-btnspin"></span>' + (waitText || btn.dataset.irtxt);
  } else {
    btn.disabled = false;
    if (btn.dataset.irtxt) { btn.innerHTML = btn.dataset.irtxt; delete btn.dataset.irtxt; }
  }
}
window.btnLoad = btnLoad;

// ==================== Irovan Meet Frontend SPA ====================
const API = {
  base: "",
  token: localStorage.getItem("irovan_token") || "",
  async req(path, method = "GET", body = null, tryLeft = 2) {
    if (typeof IrvLoad !== "undefined") IrvLoad.start();
    const opts = { method, headers: { "Content-Type": "application/json" } };
    if (this.token) opts.headers["Authorization"] = "Bearer " + this.token;
    if (body) opts.body = JSON.stringify(body);
    // Weak mobile networks drop requests randomly. Without a timeout the UI can
    // hang forever; without retries a single network blip showed the user
    // "اتصال به سرور برقرار نشد" even though the server was fine. Now every
    // request has a 10s deadline and up to 2 automatic retries with backoff.
    let ctrl = null;
    if (typeof AbortController === "function") {
      ctrl = new AbortController();
      opts.signal = ctrl.signal;
      setTimeout(() => { try { ctrl.abort(); } catch(e) {} }, 10000);
    }
    try {
      const r = await fetch(this.base + path, opts);
      const txt = await r.text();
      try { return JSON.parse(txt); }
      catch (e) { return { ok: false, error: (i18n.lang === "fa" ? "پاسخ نامعتبر از سرور (" + r.status + ")" : "Invalid server response (" + r.status + ")") }; }
    } catch (e) {
      if (tryLeft > 0) {
        await new Promise(res => setTimeout(res, 600 + (2 - tryLeft) * 700));
        return this.req(path, method, body, tryLeft - 1);
      }
      return { ok: false, netDown: true, error: i18n.lang === "fa" ? "اتصال به سرور برقرار نشد؛ اینترنت را بررسی کنید" : "Could not reach the server" };
    } finally {
      if (typeof IrvLoad !== "undefined") IrvLoad.done();
    }
  },
  setToken(t) { this.token = t; if (t) localStorage.setItem("irovan_token", t); else localStorage.removeItem("irovan_token"); }
};

const I18N_EXTRA = {
  ar: { createMeeting: "إنشاء اجتماع جديد", joinMeeting: "الانضمام إلى الاجتماع", enterCode: "أدخل رمز الاجتماع", join: "انضم", login: "تسجيل الدخول", register: "إنشاء حساب", logout: "تسجيل الخروج", home: "الرئيسية", profile: "الملف الشخصي", settings: "الإعدادات", history: "سجل الاجتماعات", dashboard: "لوحة التحكم", about: "حول", meetingTitle: "عنوان الاجتماع", yourName: "اسمك", password: "كلمة المرور", capacity: "السعة", allowGuests: "السماح للضيوف", create: "إنشاء", email: "البريد الإلكتروني", name: "الاسم", signIn: "تسجيل الدخول", signUp: "إنشاء حساب", noAccount: "ليس لديك حساب؟", haveAccount: "لديك حساب؟", cameraOff: "الكاميرا متوقفة", micOff: "الميكروفون متوقف", joinNow: "انضم الآن", participants: "المشاركون", chat: "الدردشة", send: "إرسال", typeMessage: "اكتب رسالة...", leave: "مغادرة", screenShare: "مشاركة الشاشة", micOn: "تشغيل الميكروفون", micOff2: "إيقاف الميكروفون", camOn: "تشغيل الكاميرا", camOff: "إيقاف الكاميرا", enterName: "أدخل اسمك", enterCode2: "رمز الاجتماع", noCamera: "لم يتم العثور على كاميرا", allowCamera: "يرجى السماح بالوصول إلى الكاميرا والميكروفون", copyLink: "نسخ الرابط", linkCopied: "تم نسخ الرابط", host: "المضيف", you: "أنت", ended: "انتهى الاجتماع", kicked: "تمت إزالتك من الاجتماع" },
  tr: { createMeeting: "Yeni toplantı oluştur", joinMeeting: "Toplantıya katıl", enterCode: "Toplantı kodunu girin", join: "Katıl", login: "Giriş yap", register: "Kayıt ol", logout: "Çıkış", home: "Ana sayfa", profile: "Profil", settings: "Ayarlar", history: "Toplantı geçmişi", dashboard: "Panel", about: "Hakkında", meetingTitle: "Toplantı başlığı", yourName: "Adınız", password: "Şifre", capacity: "Kapasite", allowGuests: "Misafirlere izin ver", create: "Oluştur", email: "E-posta", name: "Ad", signIn: "Giriş yap", signUp: "Kayıt ol", noAccount: "Hesabınız yok mu?", haveAccount: "Hesabınız var mı?", cameraOff: "Kamera kapalı", micOff: "Mikrofon kapalı", joinNow: "Şimdi katıl", participants: "Katılımcılar", chat: "Sohbet", send: "Gönder", typeMessage: "Bir mesaj yazın...", leave: "Ayrıl", screenShare: "Ekranı paylaş", micOn: "Mikrofon açık", micOff2: "Mikrofon kapalı", camOn: "Kamera açık", camOff: "Kamera kapalı", enterName: "Adınızı girin", enterCode2: "Toplantı kodu", noCamera: "Kamera bulunamadı", allowCamera: "Lütfen kamera ve mikrofon erişimine izin verin", copyLink: "Bağlantıyı kopyala", linkCopied: "Bağlantı kopyalandı", host: "Sunucu", you: "Siz", ended: "Toplantı sona erdi", kicked: "Toplantıdan çıkarıldınız" }
};
const i18n = {
  lang: localStorage.getItem("irovan_lang") || "fa",
  t(key) {
    const dict = {
      fa: {
        createMeeting: "ایجاد جلسه جدید", joinMeeting: "پیوستن به جلسه", enterCode: "کد جلسه را وارد کنید",
        join: "ورود", login: "ورود به حساب", register: "ثبت‌نام", logout: "خروج",
        home: "خانه", profile: "پروفایل", settings: "تنظیمات", history: "تاریخچه جلسات",
        dashboard: "داشبورد", about: "درباره ما", meetingTitle: "عنوان جلسه", yourName: "نام شما",
        password: "رمز عبور", capacity: "ظرفیت", allowGuests: "ورود مهمان",
        create: "ایجاد", email: "ایمیل", name: "نام", signIn: "ورود", signUp: "ثبت‌نام",
        noAccount: "حساب کاربری ندارید؟", haveAccount: "حساب دارید؟",
        cameraOff: "دوربین خاموش است", micOff: "میکروفون خاموش است",
        joinNow: "ورود به جلسه", participants: "شرکت‌کنندگان", chat: "چت",
        send: "ارسال", typeMessage: "پیام بنویسید...", leave: "خروج", screenShare: "اشتراک صفحه",
        micOn: "میکروفون روشن", micOff2: "میکروفون خاموش", camOn: "دوربین روشن", camOff: "دوربین خاموش",
        enterName: "نام خود را وارد کنید", enterCode2: "کد جلسه", noCamera: "دوربین یافت نشد",
        allowCamera: "لطفاً دسترسی دوربین و میکروفون را مجاز کنید", copyLink: "کپی لینک", linkCopied: "لینک کپی شد",
        host: "میزبان", you: "شما", ended: "جلسه پایان یافت", kicked: "شما از جلسه اخراج شدید"
      },
      en: {
        createMeeting: "New Meeting", joinMeeting: "Join Meeting", enterCode: "Enter meeting code",
        join: "Join", login: "Sign In", register: "Sign Up", logout: "Logout",
        home: "Home", profile: "Profile", settings: "Settings", history: "Meeting History",
        dashboard: "Dashboard", about: "About", meetingTitle: "Meeting Title", yourName: "Your Name",
        password: "Password", capacity: "Capacity", allowGuests: "Allow Guests",
        create: "Create", email: "Email", name: "Name", signIn: "Sign In", signUp: "Sign Up",
        noAccount: "No account?", haveAccount: "Have an account?",
        cameraOff: "Camera is off", micOff: "Microphone is off",
        joinNow: "Join Now", participants: "Participants", chat: "Chat",
        send: "Send", typeMessage: "Type a message...", leave: "Leave", screenShare: "Share Screen",
        micOn: "Mic On", micOff2: "Mic Off", camOn: "Camera On", camOff: "Camera Off",
        enterName: "Enter your name", enterCode2: "Meeting Code", noCamera: "No camera found",
        allowCamera: "Please allow camera and microphone access", copyLink: "Copy Link", linkCopied: "Link copied",
        host: "Host", you: "You", ended: "Meeting ended", kicked: "You were removed from the meeting"
      }
    };
    const extra = I18N_EXTRA[this.lang] || {};
    return (dict[this.lang] || dict.fa)[key] || extra[key] || dict.en[key] || key;
  }
};

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.classList.add("show");
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.classList.remove("show"), 2500);
}

function esc(s) { return String(s||"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;"); }

// SVG icons
const SVG = {
  video: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M23 7l-7 5 7 5V7z"/><rect x="1" y="5" width="15" height="14" rx="2"/></svg>',
  videoOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 16v1a2 2 0 01-2 2H3a2 2 0 01-2-2V7a2 2 0 012-2h2m5.66 0H14a2 2 0 012 2v3.34l1 1L23 7v10"/><line x1="1" y1="1" x2="23" y2="23"/></svg>',
  mic: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 1a3 3 0 00-3 3v8a3 3 0 006 0V4a3 3 0 00-3-3z"/><path d="M19 10v2a7 7 0 01-14 0v-2"/><line x1="12" y1="19" x2="12" y2="23"/><line x1="8" y1="23" x2="16" y2="23"/></svg>',
  micOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="1" y1="1" x2="23" y2="23"/><path d="M9 9v3a3 3 0 005.12 2.12M15 9.34V4a3 3 0 00-5.94-.6"/><path d="M17 16.95A7 7 0 015 12v-2m14 0v2a7 7 0 01-.11 1.23"/><line x1="12" y1="19" x2="12" y2="23"/></svg>',
  screenShare: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/><path d="M12 7v6m-3-3l3-3 3 3"/></svg>',
  chat: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 15a2 2 0 01-2 2H7l-4 4V5a2 2 0 012-2h14a2 2 0 012 2z"/></svg>',
  users: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/></svg>',
  settings: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 01-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06a1.65 1.65 0 001.82.33H9a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V9a1.65 1.65 0 001.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z"/></svg>',
  phoneOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.68 13.31a16 16 0 003.41 2.6l1.27-1.27a2 2 0 012.11-.45 12.84 12.84 0 002.81.7 2 2 0 011.72 2v3a2 2 0 01-2.18 2 19.79 19.79 0 01-8.63-3.07 19.5 19.5 0 01-6-6 19.79 19.79 0 01-3.07-8.67A2 2 0 014.11 2h3a2 2 0 012 1.72 12.84 12.84 0 00.7 2.81 2 2 0 01-.45 2.11L8.09 9.91"/><line x1="23" y1="1" x2="1" y2="23"/></svg>',
  copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>',
  send: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>',
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"/></svg>',
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 014 10 15.3 15.3 0 01-4 10 15.3 15.3 0 01-4-10 15.3 15.3 0 014-10z"/></svg>',
  logo: '<img src="data:image/png;base64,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" style="width:32px;height:32px;border-radius:8px" alt="Irovan Meet"/><svg style="display:none" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="14" height="12" rx="2"/><path d="M16 8l6-3v10l-6-3"/><circle cx="9" cy="10" r="2"/></svg>',
  plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>',
  clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
  speaker: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 010 7.07"/><path d="M19.07 4.93a10 10 0 010 14.14"/></svg>',
  speakerOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/></svg>',
  more: '<svg viewBox="0 0 24 24" fill="currentColor"><circle cx="5" cy="12" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="19" cy="12" r="2"/></svg>',
  hand: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 11V6a2 2 0 00-4 0v5"/><path d="M14 10V4a2 2 0 00-4 0v6"/><path d="M10 10.5V6a2 2 0 00-4 0v8"/><path d="M18 8a2 2 0 014 0v6a8 8 0 01-8 8h-2c-2.8 0-4.5-.86-5.99-2.34l-3.6-3.6a2 2 0 012.83-2.82L7 15"/></svg>',
  presenter: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="10" r="2"/><path d="M14 9h4M14 13h4M6 17h12"/></svg>',
  droplet: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2.7s6.5 7.1 6.5 11.4a6.5 6.5 0 11-13 0C5.5 9.8 12 2.7 12 2.7z"/></svg>',
  captions: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="M6 15h5M13 15h5M6 11h9M17 11h1"/></svg>',
  film: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><line x1="7" y1="4" x2="7" y2="20"/><line x1="17" y1="4" x2="17" y2="20"/><line x1="2" y1="9" x2="7" y2="9"/><line x1="2" y1="15" x2="7" y2="15"/><line x1="17" y1="9" x2="22" y2="9"/><line x1="17" y1="15" x2="22" y2="15"/><line x1="9" y1="9" x2="15" y2="9"/><line x1="9" y1="15" x2="15" y2="15"/></svg>',
  pen: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 013 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>',
  link: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 007.54.54l3-3a5 5 0 00-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 00-7.54-.54l-3 3a5 5 0 007.07 7.07l1.71-1.71"/></svg>',
  rec: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4" fill="currentColor" stroke="none"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 018 0v4"/></svg>',
  bellOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13.73 21a2 2 0 01-3.46 0"/><path d="M6.26 6.26A5.86 5.86 0 006 8c0 7-3 9-3 9h14"/><path d="M18 8a6 6 0 00-9.33-5"/><line x1="1" y1="1" x2="23" y2="23"/></svg>',
  smile: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M8 14s1.5 2 4 2 4-2 4-2"/><line x1="9" y1="9" x2="9.01" y2="9"/><line x1="15" y1="9" x2="15.01" y2="9"/></svg>',
  x: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
  image: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><polyline points="21 15 16 10 5 21"/></svg>',
  cameraIcon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M23 19a2 2 0 01-2 2H3a2 2 0 01-2-2V8a2 2 0 012-2h4l2-3h6l2 3h4a2 2 0 012 2z"/><circle cx="12" cy="13" r="4"/></svg>',
  camFront: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M23 19a2 2 0 01-2 2H3a2 2 0 01-2-2V8a2 2 0 012-2h4l2-3h6l2 3h4a2 2 0 012 2z"/><circle cx="12" cy="13" r="4"/></svg>',
  camBack: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M23 19a2 2 0 01-2 2H3a2 2 0 01-2-2V8a2 2 0 012-2h4l2-3h6l2 3h4a2 2 0 012 2z"/><circle cx="12" cy="13" r="4" fill="currentColor"/><circle cx="12" cy="13" r="1.6" fill="#fff" stroke="none"/></svg>',
  phone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 16.92v3a2 2 0 01-2.18 2 19.79 19.79 0 01-8.63-3.07 19.5 19.5 0 01-6-6 19.79 19.79 0 01-3.07-8.67A2 2 0 014.11 2h3a2 2 0 012 1.72 12.84 12.84 0 00.7 2.81 2 2 0 01-.45 2.11L8.09 9.91a16 16 0 006 6l1.27-1.27a2 2 0 012.11-.45 12.84 12.84 0 002.81.7A2 2 0 0122 16.92z"/></svg>',
  clip: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.44 11.05l-9.19 9.19a6 6 0 01-8.49-8.49l9.19-9.19a4 4 0 015.66 5.66l-9.2 9.19a2 2 0 01-2.83-2.83l8.49-8.48"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a2 2 0 012-2h4a2 2 0 012 2v2"/></svg>',
  eraser: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 20H8.5L3.5 15a1.6 1.6 0 010-2.3l9.2-9.2a1.6 1.6 0 012.3 0l5.5 5.5a1.6 1.6 0 010 2.3L13.5 18.5"/><line x1="6" y1="11" x2="13" y2="18"/></svg>',
  home: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>',
  clipboard: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 4h2a2 2 0 012 2v14a2 2 0 01-2 2H6a2 2 0 01-2-2V6a2 2 0 012-2h2"/><rect x="8" y="2" width="8" height="4" rx="1"/><path d="M9 12h6M9 16h6"/></svg>',
  userIcon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  logout: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>',
  calendar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/></svg>',
  wifi: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0114.08 0"/><path d="M8.53 16.11a6 6 0 016.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/></svg>',
  music: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 11-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>'
};

// ==================== Router ====================
let currentPage = "home";
let currentUser = null;
let meetingState = { roomId: null, ws: null, localStream: null, screenStream: null, peers: new Map(), micOn: true, camOn: false, speakerOn: true, isHost: false, participants: [], chatOpen: false, partOpen: false, startTime: 0, rtcConfig: null, rtcConfigPromise: null };

// Fetch TURN/STUN config from the worker once per meeting, cache the promise
// so concurrent peer creations share the same fetch.
async function getRtcConfig() {
  if (meetingState.rtcConfig) return meetingState.rtcConfig;
  if (meetingState.rtcConfigPromise) return meetingState.rtcConfigPromise;
  meetingState.rtcConfigPromise = (async () => {
    try {
      const r = await fetch("/api/rtc-config", { cache: "no-store" });
      const data = await r.json();
      if (data && data.ok && Array.isArray(data.iceServers) && data.iceServers.length) {
        console.log("RTC config:", data.source, "turn=" + data.turn, "servers=" + data.iceServers.length);
        meetingState.rtcConfig = {
          iceServers: data.iceServers,
          iceCandidatePoolSize: 12, bundlePolicy: "max-bundle", rtcpMuxPolicy: "require"
        };
        // If TURN isn't available, surface a one-time warning so the user knows
        // why video may not connect through strict NATs.
        if (!data.turn && !meetingState._rtcWarned) {
          meetingState._rtcWarned = true;
          setTimeout(() => toast("TURN سرور تنظیم نشده - در شبکه‌های محدودکننده ممکن است تصویر برقرار نشود"), 2000);
        }
        return meetingState.rtcConfig;
      }
    } catch(e) {
      console.log("RTC config fetch failed:", e);
    }
    // Final fallback - STUN only
    meetingState.rtcConfig = {
      iceServers: [
        { urls: "stun:stun.cloudflare.com:3478" },
        { urls: "stun:stun.l.google.com:19302" }
      ],
      iceCandidatePoolSize: 12, bundlePolicy: "max-bundle", rtcpMuxPolicy: "require"
    };
    return meetingState.rtcConfig;
  })();
  return meetingState.rtcConfigPromise;
}

let pendingPage = null;
// ==================== Pretty-path routing ====================
// Every page has a real URL (e.g. /meeting for جلسه‌های من) so it can be
// opened, refreshed and shared directly. The server serves the SPA shell for
// any path; the client maps paths to pages below.
const PAGE_PATHS = { home: "/", dashboard: "/dashboard", meetings: "/meeting", create: "/create", history: "/history", settings: "/settings", profile: "/profile", login: "/login", register: "/register", admin: "/admin" };
const PATH_PAGES = {};
for (const k in PAGE_PATHS) PATH_PAGES[PAGE_PATHS[k]] = k;
function pageFromPath(path) {
  let p = (path || "/").split(/[?#]/)[0];
  if (p.indexOf("/j/") === 0) return "lobby"; // join links are handled by the deep-link code
  if (p.length > 1) p = p.replace(/\\/+$/, "");
  return PATH_PAGES[p] || null;
}
function syncUrl(page) {
  const p = PAGE_PATHS[page];
  if (!p || location.pathname === p) return;
  try { history.pushState(null, "", p); } catch (e) {}
}
window.addEventListener("popstate", function () {
  if (typeof closePresentStage === "function") closePresentStage();
  if (currentPage === "meeting") { try { stopRejoinBump(); } catch (e) {} }
  currentPage = pageFromPath(location.pathname) || "home";
  render();
});

function navigate(page, params = {}) {
  if (page === "create" && !currentUser) {
    pendingPage = "create";
    toast(i18n.lang === "fa" ? "برای ایجاد جلسه ابتدا حساب بسازید یا وارد شوید" : "Create an account or sign in to create a meeting");
    page = "login";
  }
  if (page === "meetings" && !currentUser) {
    pendingPage = "meetings";
    toast(i18n.lang === "fa" ? "برای دیدن جلسه‌هایتان وارد حساب شوید" : "Sign in to see your meetings");
    page = "login";
  }
  if (typeof closePresentStage === "function") closePresentStage();
  if (page !== "meeting" && currentPage === "meeting") { try { stopRejoinBump(); } catch(e) {} }
  currentPage = page;
  syncUrl(page);
  render(params);
}

function render(params = {}) {
  document.documentElement.dir = (i18n.lang === "fa" || i18n.lang === "ar") ? "rtl" : "ltr";
  startPresence(); // no-op after the first call; starts once someone is logged in
  if (currentPage === "create" && !currentUser) currentPage = "login";
  const app = document.getElementById("app");
  const theme = localStorage.getItem("irovan_theme") || "light";
  document.documentElement.setAttribute("data-theme", theme);
  document.documentElement.setAttribute("dir", i18n.lang === "fa" ? "rtl" : "ltr");
  document.documentElement.setAttribute("lang", i18n.lang);

  switch(currentPage) {
    case "home": app.innerHTML = renderHome(); initHome(); break;
    case "login": app.innerHTML = renderLogin(); checkGoogle(); break;
    case "register": app.innerHTML = renderRegister(); checkGoogle(); break;
    case "create": app.innerHTML = renderCreate(); break;
    case "lobby": app.innerHTML = renderLobby(params); initLobby(params); break;
    case "meeting": app.innerHTML = renderMeeting(params); initMeeting(params); break;
    case "dashboard": app.innerHTML = renderDashboard(); initDashboard(); break;
    case "profile": app.innerHTML = renderProfile(); break;
    case "meetings": app.innerHTML = renderMeetings(); initMeetings(); break;
    case "history": app.innerHTML = renderHistory(); initHistory(); break;
    case "settings": app.innerHTML = renderSettingsPage(); initSettings(); break;
    case "admin": app.innerHTML = renderAdmin(); initAdmin(); break;
    default: app.innerHTML = renderHome(); initHome();
  }
  attachEvents();
}

// ==================== Header ====================
function renderHeader(showNav = true) {
  const u = currentUser;
  const gearTarget = u ? "settings" : "profile";
  const person = '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M4 21v-1a6 6 0 0112 0v1"/></svg>';
  const gear = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09a1.65 1.65 0 00-1-1.51 1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09a1.65 1.65 0 001.51-1 1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33h0a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51h0a1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82v0a1.65 1.65 0 001.51 1H21a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z"/></svg>';
  const av = u && u.avatar
    ? '<img src="' + esc(u.avatar) + '" alt="" style="width:38px;height:38px;border-radius:50%;object-fit:cover">'
    : '<div class="hd-av">' + (u ? esc((u.name || "?").charAt(0).toUpperCase()) : person) + '</div>';
  return '<style>.header{display:none!important}html,body{overflow-x:hidden}.header{position:relative;justify-content:flex-start!important;gap:0!important;height:68px;border-radius:999px;margin:10px;padding:0 20px;box-shadow:0 4px 16px rgba(0,0,0,.08)}.header .logo{white-space:nowrap;font-size:21px;gap:8px}.header .logo svg{width:32px;height:32px}.hd-side{position:absolute;inset-inline-end:14px;top:0;bottom:0;display:flex;align-items:center;gap:4px}.hd-btn{width:42px;height:42px;border-radius:50%;display:flex;align-items:center;justify-content:center;color:var(--text-muted);background:none;border:0;cursor:pointer;padding:0}.hd-btn:hover{background:var(--bg-input)}.hd-av{width:38px;height:38px;border-radius:50%;background:#3390ec;color:#fff;display:flex;align-items:center;justify-content:center;font-weight:600;font-size:16px}.float-nav{display:flex!important;flex-direction:row!important;align-items:center;justify-content:center!important;gap:8px!important;position:fixed!important;left:50%!important;transform:translateX(-50%);bottom:calc(10px + env(safe-area-inset-bottom,0px))!important;width:auto!important;max-width:calc(100vw - 24px)!important;height:auto!important;padding:6px 10px!important;box-sizing:border-box!important;padding:8px!important;margin:0!important;z-index:50}.float-nav .nav-item{flex:0 0 44px!important;width:44px!important;height:44px!important;min-width:0!important;padding:0!important;margin:0!important;gap:0!important;box-sizing:border-box;border-radius:50%!important;justify-content:center!important;align-items:center!important;overflow:hidden}.float-nav .nav-item span{display:none!important}.float-nav .nav-item.active{border-radius:50%!important}.float-nav svg{width:25px!important;height:25px!important;flex:0 0 25px!important;margin:0 auto!important;transform:none!important;stroke-width:2.5!important}.float-nav .nav-item{color:#111111!important;line-height:0!important}.float-nav .nav-item.active{color:#1557b0!important}.float-nav{background:#e7e9ee!important;border-radius:999px!important;box-shadow:0 6px 20px rgba(0,0,0,.12);padding:8px 10px!important;gap:6px!important}.float-nav .nav-item{flex-direction:column!important;align-items:center!important;justify-content:center;gap:2px!important;padding:8px 14px!important;border-radius:999px;color:#222;font-size:11px}.float-nav .nav-item.active{background:#d8edfb!important;color:#3390ec!important;font-weight:600}.page.active{padding-bottom:120px}</style>' +
    '<div class="header"><div class="hd-side">' +
    '<button class="hd-btn" onclick="navigate(&#39;profile&#39;)" title="' + (i18n.lang === "fa" ? "حساب من" : "My account") + '">' + av + '</button>' +
    '<button class="hd-btn" onclick="navigate(&#39;' + gearTarget + '&#39;)" title="' + (i18n.lang === "fa" ? "تنظیمات" : "Settings") + '">' + gear + '</button>' +
    '</div><div class="logo" onclick="navigate(&#39;home&#39;)">' + SVG.logo + ' Irovan Meet</div></div>';
}

function toggleTheme() {
  const cur = localStorage.getItem("irovan_theme") || "light";
  localStorage.setItem("irovan_theme", cur === "light" ? "dark" : "light");
  render();
}

function toggleLang() {
  const order = ["fa", "en", "ar", "tr"];
  i18n.lang = order[(order.indexOf(i18n.lang) + 1) % order.length];
  localStorage.setItem("irovan_lang", i18n.lang);
  render();
}

// ==================== Home Page ====================
let homeSel = null;
let homeHistory = [];

function renderHome() {
  var fa = i18n.lang === 'fa';
  var h = renderHeader();
  var vidPlus = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="6" width="14" height="12" rx="2"/><path d="M22 8l-6 4 6 4z"/><path d="M9 10v4M7 12h4"/></svg>';
  var kbd = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><rect x="2" y="5" width="20" height="14" rx="2.5"/><path d="M6 9h.01M10 9h.01M14 9h.01M18 9h.01M6 13h.01M18 13h.01M9 16h6"/></svg>';
  var cal = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="16" rx="2.5"/><path d="M3 10h18M8 3v4M16 3v4"/></svg>';
  var ICON_JOIN = '<svg viewBox=\"0 0 24 24\" width=\"24\" height=\"24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"2\" y=\"5\" width=\"14\" height=\"14\" rx=\"3\"/><path d=\"M16 10l6-3v10l-6-3\"/></svg>';
  var ICON_CREATE = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>';
  var ICON_ACCOUNT = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M4 21v-1a6 6 0 0112 0v1"/></svg>';
  var newBtnStyle = 'display:inline-flex;align-items:center;gap:8px;border:0;border-radius:999px;padding:0 22px;height:52px;background:#5fd488;color:#052e14;font-weight:600;font-size:16px;font-family:inherit;cursor:pointer';
  var p = '<div class="page active" id="page-home"><div style="max-width:980px;margin:0 auto;padding:8px 16px 0">';
  // top row: New + join by code
  p += '<div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:12px;margin:14px 0 22px">';
  p += '<div style="flex:1;min-width:260px;max-width:560px;display:flex;align-items:center;gap:8px;height:52px;border-radius:999px;background:#d9d9d9;color:#111111;box-shadow:0 2px 6px rgba(0,0,0,.10);padding:0 8px 0 18px">';
  p += '<button style="' + newBtnStyle.replace('height:52px','height:40px') + '" onclick="navigate(&#39;create&#39;)">' + vidPlus + '<span>' + (fa ? 'جدید' : 'New') + '</span></button>';
  p += '<span style="color:#333333;display:flex">' + kbd + '</span>';
  p += '<style>#joinCode::placeholder{color:#333333;opacity:1;font-weight:800}#joinCode::-webkit-input-placeholder{color:#333333;opacity:1;font-weight:800}#joinCode::-moz-placeholder{color:#333333;opacity:1;font-weight:800}</style>';
  p += '<input type="text" id="joinCode" placeholder="' + (fa ? 'کد یا پیوند' : 'Code or link') + '" style="flex:1;min-width:0;border:0;outline:0;background:transparent;font-size:16px;font-weight:800;color:#111111;font-family:inherit;direction:ltr;text-align:' + (fa ? 'right' : 'left') + '" onkeydown="if(event.key===&#39;Enter&#39;)joinByCode()" oninput="document.getElementById(&#39;joinGo&#39;).style.color=this.value.trim()?&#39;#1557b0&#39;:&#39;#333333&#39;">';
  p += '<button id="joinGo" onclick="joinByCode()" style="border:0;background:none;color:#111111;font-weight:800;font-size:15px;font-family:inherit;cursor:pointer;padding:0 12px;height:40px">' + i18n.t('join') + '</button>';
  p += '</div></div>';
  // week strip
  p += '<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:10px">';
  p += '<div style="display:flex;align-items:center;gap:10px;font-size:20px;font-weight:600;color:var(--text)"><span style="color:var(--text-muted);display:flex">' + cal + '</span><span id="homeDateLabel"></span></div>';
  p += '<button onclick="pickHomeDay(0)" style="border:1px solid var(--border);background:none;color:var(--text-muted);border-radius:999px;padding:8px 18px;font-family:inherit;cursor:pointer">' + (fa ? 'امروز' : 'Today') + '</button>';
  p += '</div>';
  p += '<div id="homeWeek" style="display:flex;justify-content:space-between;gap:4px;padding:6px 0 14px;border-bottom:1px solid var(--border-soft)"></div>';
  // today's meetings / empty state
  p += '<div id="homeToday" style="padding:26px 0 10px"></div>';
  p += '</div>';
  var cur = sessionStorage.getItem("irovan_nav") || "create";
  var navT = function(label, icon, key, action) {
    return '<div class="nav-item' + (cur === key ? ' active' : '') + '" onclick="pickNav(this,&#39;' + key + '&#39;);' + action + '" style="display:flex;flex-direction:column;align-items:center;gap:4px;padding:8px 18px;border-radius:999px;cursor:pointer">' + icon + '<span style="font-size:12px">' + label + '</span></div>';
  };
  p += '<div class="float-nav" style="border-radius:999px;padding:8px 10px;gap:6px;background:#e7e9ee;box-shadow:0 6px 20px rgba(0,0,0,.12)">';
  p += navT(fa ? 'جلسه‌های من' : 'My meetings', ICON_JOIN, 'meetings', "navigate(&#39;meetings&#39;)");
  p += navT(fa ? 'ایجاد جلسه' : 'Create', ICON_CREATE, 'create', "navigate(&#39;create&#39;)");
  p += navT(fa ? 'حساب من' : 'My account', ICON_ACCOUNT, 'profile', "navigate(&#39;profile&#39;)");
  p += '</div></div>';
  return h + p;
}

function sameDay(a, b) {
  return a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate();
}

function paintHomeWeek() {
  var fa = i18n.lang === 'fa';
  var loc = fa ? 'fa-IR-u-ca-persian' : 'en-US';
  var today = new Date();
  var sel = homeSel || today;
  var weekStart = fa ? 6 : 0; // Saturday in Persian, Sunday in English
  var start = new Date(sel.getFullYear(), sel.getMonth(), sel.getDate() - ((sel.getDay() - weekStart + 7) % 7));
  var out = '';
  for (var i = 0; i < 7; i++) {
    var d = new Date(start.getFullYear(), start.getMonth(), start.getDate() + i);
    var on = sameDay(d, sel);
    out += '<div onclick="pickHomeDay(' + d.getTime() + ')" style="flex:1;max-width:84px;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:4px;padding:10px 0;border-radius:999px;cursor:pointer;' + (on ? 'background:#cfe8fb;color:#0b4f8a;' : 'color:var(--text-muted);') + '">' +
      '<span style="font-size:12px">' + d.toLocaleDateString(loc, { weekday: 'long' }) + '</span>' +
      '<b style="font-size:18px;font-weight:600">' + d.toLocaleDateString(loc, { day: 'numeric' }) + '</b></div>';
  }
  var wk = document.getElementById('homeWeek'); if (wk) wk.innerHTML = out;
  var lb = document.getElementById('homeDateLabel');
  if (lb) lb.textContent = sel.toLocaleDateString(loc, { weekday: 'long', day: 'numeric', month: 'long' });
}

function pickHomeDay(ms) {
  homeSel = ms ? new Date(ms) : null;
  paintHomeWeek();
  paintHomeToday();
}

function paintHomeToday() {
  var box = document.getElementById('homeToday');
  if (!box) return;
  var fa = i18n.lang === 'fa';
  var loc = fa ? 'fa-IR' : 'en-US';
  var day = homeSel || new Date();
  var isToday = sameDay(day, new Date());
  var list = homeHistory.filter(function(x) { return sameDay(new Date(x.joined_at), day); });
  if (list.length) {
    box.innerHTML = list.map(function(x) {
      return '<div style="background:var(--bg-card);border:1px solid var(--border-soft);border-radius:16px;padding:14px 16px;margin-bottom:10px;display:flex;justify-content:space-between;align-items:center;gap:10px"><div><div style="font-weight:600">' + (x.sched ? '⏰ ' : '') + esc(x.title) + '</div><div style="font-size:12px;color:var(--text-muted)">' + new Date(x.joined_at).toLocaleTimeString(loc, { hour: '2-digit', minute: '2-digit' }) + '</div></div><button class="btn-h primary" onclick="navigate(&#39;lobby&#39;,{roomId:&#39;' + esc(x.id) + '&#39;})">' + i18n.t('join') + '</button></div>';
    }).join('');
    return;
  }
  var art = '<svg viewBox="0 0 300 180" width="260" height="156" fill="none" stroke="#1f2a33" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" style="max-width:80%"><path d="M30 160h240"/><path d="M40 160v-52c0-22 18-34 38-30 22 6 34 30 34 82z" fill="#f4c9e6"/><path d="M118 160c-8-6-12-18-12-34v-18h54v18c0 16-6 28-16 34z" fill="#f6c443"/><path d="M160 118h14c8 0 8 14 0 14h-14"/><path d="M178 160l-14-98 6-2 18 100z" fill="#e8dd5a"/><path d="M200 160l16-62 80 4-30 58z" fill="#cdb7f5"/><path d="M226 126l16-18 22 4-14 22z"/><circle cx="238" cy="60" r="10" fill="#f6c443" stroke="none"/><path d="M118 100c-14-8-10-24 4-32s6-22-6-30"/><path d="M190 52c8-14 22-18 40-14"/></svg>';
  box.innerHTML = '<div style="text-align:center">' + art +
    '<h2 style="margin:18px 0 8px;font-size:24px;font-weight:600;color:var(--text)">' + (isToday ? (fa ? 'هیچ جلسه‌ای برای امروز زمان‌بندی نشده است' : 'No meetings scheduled for today') : (fa ? 'هیچ جلسه‌ای برای این روز ثبت نشده است' : 'No meetings on this day')) + '</h2>' +
    '<p style="margin:0 0 20px;color:var(--text-muted)">' + (fa ? 'جلسه‌ای ایجاد کنید یا از وقت آزادتان لذت ببرید' : 'Start a meeting or enjoy your free time') + '</p></div>';
}

var homeDayKey = "";
function homeDayNow() { var d = new Date(); return d.getFullYear() + "-" + d.getMonth() + "-" + d.getDate(); }
function homeRefreshDay() {
  if (currentPage !== "home") return;
  var k = homeDayNow();
  if (k !== homeDayKey) { homeDayKey = k; if (homeSel && sameDay(homeSel, new Date(Date.now() - 86400000))) homeSel = null; paintHomeWeek(); paintHomeToday(); }
}
async function initHome() {
  homeHistory = [];
  homeDayKey = homeDayNow();
  if (!window.__homeTimer) {
    window.__homeTimer = setInterval(homeRefreshDay, 30000);
    document.addEventListener("visibilitychange", function() { if (!document.hidden) homeRefreshDay(); });
  }
  paintHomeWeek();
  paintHomeToday();
  if (currentUser && API.token) {
    try {
      var r = await API.req("/api/history");
      if (r && r.ok) { homeHistory = r.history || []; paintHomeToday(); }
    } catch(e) {}
    try {
      var sc = await API.req("/api/schedule");
      if (sc && sc.ok) {
        (sc.items || []).forEach(function(it) { homeHistory.push({ id: it.id, title: it.title, joined_at: it.at, sched: true }); });
        paintHomeToday();
      }
    } catch(e) {}
  }
}

async function joinByCode() {
  var code = document.getElementById("joinCode").value.trim();
  var low = code.toLowerCase();
  var i = low.indexOf("room=");
  if (i >= 0) code = code.slice(i + 5).split("&")[0];
  else if (low.indexOf("/j/") >= 0) code = code.slice(low.indexOf("/j/") + 3).split(/[?#]/)[0];
  else if (low.indexOf("/room/") >= 0) code = code.split("/room/")[1].split(/[?#]/)[0];
  code = code.split("-").join("").split(" ").join("").toUpperCase().slice(0, 8);
  if (!code) return toast(i18n.t("enterCode2"));
  navigate("lobby", { roomId: code });
}

// ==================== Auth pages (Vercel-style, full screen) ====================
const VAUTH_CSS = \`<style>
/* v3.21: Yunamo-style light auth screens — dotted background, centered logo,
   white card with outlined social buttons, OR divider, forgot-password link,
   gray-filled inputs, green (#097f5d) primary button */
.vauth{position:fixed;inset:0;z-index:300;background:#eef1ef;color:#1f2937;display:flex;flex-direction:column;overflow-y:auto;overflow-x:hidden;font-family:inherit;color-scheme:light;-webkit-tap-highlight-color:transparent;background-image:radial-gradient(rgba(9,127,93,.10) 1.2px,transparent 1.2px);background-size:22px 22px}
.vauth *{box-sizing:border-box}
.vauth-box{width:100%;max-width:430px;margin:auto;padding:44px 20px calc(56px + env(safe-area-inset-bottom,0px))}
.vauth-logo{display:flex;justify-content:center;margin-bottom:18px}
.vauth-logo img{width:64px!important;height:64px!important;border-radius:16px!important;box-shadow:0 6px 24px rgba(9,127,93,.16);background:#fff}
.vauth-box h1{font-size:26px;font-weight:800;line-height:1.5;text-align:center;color:#101828;margin:0 0 10px}
.vauth-sub{font-size:14px;color:#667085;text-align:center;margin:0 0 26px;line-height:1.8}
.vauth-card{background:#fff;border-radius:22px;padding:22px 20px;box-shadow:0 8px 30px rgba(16,24,40,.08);border:1px solid #eef0ee}
.vauth .auth-error{color:#dc2626;font-size:13px;text-align:center;margin:0 0 10px;min-height:18px}
.vbtn{width:100%;padding:13px 16px;border-radius:12px;border:1px solid #d7dbd9;background:#fff;color:#1f2937;font-size:15px;font-weight:700;font-family:inherit;display:flex;align-items:center;justify-content:center;gap:10px;cursor:pointer;margin-bottom:12px;transition:background .15s,border-color .15s,transform .1s}
.vbtn:hover{background:#f7f9f8;border-color:#b9c1bd}
.vbtn:active{transform:scale(.99)}
.vbtn:disabled{opacity:.45;cursor:default}
.vbtn svg{width:20px;height:20px;flex:none}
.vbtn-primary{background:#097f5d;border-color:#097f5d;color:#fff;font-weight:700;margin-top:6px}
.vbtn-primary:hover{background:#0a8f68;border-color:#0a8f68}
.vfield{margin-bottom:16px}
.vfield-row{display:flex;align-items:baseline;justify-content:space-between;margin-bottom:8px}
.vfield label{font-size:13.5px;font-weight:600;color:#344054;margin:0}
.vfield .vforgot{font-size:12.5px;font-weight:700;color:#097f5d;cursor:pointer;text-decoration:none}
.vfield .vopt{font-size:12px;color:#98a2b3;font-weight:500}
.vfield input{width:100%;padding:13px 14px;border-radius:12px;background:#f4f5f3;border:1px solid #e7e9e6;color:#101828;font-size:15px;font-family:inherit;outline:none;transition:border-color .15s,box-shadow .15s}
.vfield input:focus{border-color:#097f5d;background:#fff;box-shadow:0 0 0 4px rgba(9,127,93,.12)}
.vauth-or{display:flex;align-items:center;gap:14px;margin:6px 0 18px;color:#98a2b3;font-size:12px;letter-spacing:1px}
.vauth-or::before,.vauth-or::after{content:"";flex:1;height:1px;background:#e4e7e5}
.vauth-link{text-align:center;margin-top:22px;font-size:14px;color:#475467}
.vauth-link a{color:#097f5d;font-weight:700;cursor:pointer;text-decoration:none}
.vauth-terms{text-align:center;margin:14px 0 0;font-size:12.5px;color:#98a2b3;line-height:1.9}
.vauth-back{display:block;text-align:center;margin-top:16px;font-size:13.5px;color:#097f5d;font-weight:700;cursor:pointer}
.votp-code{letter-spacing:10px;text-align:center;font-size:22px;font-weight:700;direction:ltr}
.votp-hint{font-size:12.5px;color:#667085;margin:0 0 14px;text-align:center;line-height:1.9}
.votp-resend{text-align:center;margin-top:12px;font-size:13px;color:#667085;min-height:18px}
.votp-resend a{color:#097f5d;font-weight:700;cursor:pointer}
@media (max-width:380px){.vauth-box{padding-left:14px;padding-right:14px}.vauth-card{padding:18px 14px}}
</style>\`;

function renderLogin() {
  const fa = i18n.lang === "fa";
  return VAUTH_CSS + \`
  <div class="vauth" dir="\${fa ? "rtl" : "ltr"}">
    <div class="vauth-box">
      <div class="vauth-logo">\${SVG.logo}</div>
      <h1>\${fa ? "به Irovan Meet خوش آمدید" : "Welcome to Irovan Meet"}</h1>
      <p class="vauth-sub">\${fa ? "برای ورود به <b style='color:#101828'>irovanai.cv</b> وارد شوید" : "Sign in to continue to <b style='color:#101828'>irovanai.cv</b>"}</p>
      <div class="vauth-card">
        <div class="auth-error" id="loginErr"></div>
        <button class="vbtn" id="gBtn1" style="display:none" onclick="googleAuth()">\${G_LOGO} \${fa ? "ادامه با گوگل" : "Continue with Google"}</button>
        <button class="vbtn" id="otpModeBtn" style="display:none" onclick="authMode('otp')"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="2.5" y="5" width="19" height="14" rx="3"/><path d="M3 7l9 6 9-6"/></svg> \${fa ? "ادامه با کد ایمیل" : "Continue with email code"}</button>
        <div class="vauth-or" id="gOr1" style="display:none"><span>\${fa ? "یا" : "OR"}</span></div>
        <div id="panePw">
          <div class="vfield"><label>\${i18n.t("email")}</label><input type="email" id="loginEmail" placeholder="you@example.com" dir="ltr"></div>
          <div class="vfield"><div class="vfield-row"><label>\${i18n.t("password")}</label><a class="vforgot" onclick="authMode('otp')">\${fa ? "فراموشی رمز؟" : "Forgot password?"}</a></div><input type="password" id="loginPass" placeholder="\${fa ? "رمز خود را وارد کنید" : "Enter your password"}" dir="ltr"></div>
          <button class="vbtn vbtn-primary" id="loginBtn" onclick="doLogin()">\${i18n.t("signIn")}</button>
        </div>
        <div id="paneOtp" style="display:none">
          <div class="vfield"><label>\${i18n.t("email")}</label><input type="email" id="otpEmail" placeholder="you@example.com" dir="ltr"></div>
          <button class="vbtn vbtn-primary" id="otpSendBtn" onclick="sendOtp()">\${fa ? "ارسال کد ورود" : "Send code"}</button>
          <div id="otpStep2" style="display:none;margin-top:18px">
            <p class="votp-hint" id="otpHint"></p>
            <div class="vfield"><input type="text" id="otpCode" inputmode="numeric" maxlength="6" class="votp-code" placeholder="------" oninput="this.value=this.value.replace(/[^0-9]/g,'')" onkeydown="if(event.key==='Enter')verifyOtp()"></div>
            <button class="vbtn vbtn-primary" id="otpVerifyBtn" onclick="verifyOtp()">\${fa ? "ورود" : "Sign in"}</button>
            <p class="votp-resend" id="otpResend"></p>
          </div>
          <p class="votp-hint" style="margin-top:14px">\${fa ? "اگر حساب ندارید، با تأیید کد به‌طور خودکار حساب برایتان ساخته می‌شود" : "No account? One is created automatically when the code is verified"}</p>
          <a class="vauth-back" onclick="authMode('pw')">\${fa ? "بازگشت به ورود با رمز عبور" : "Back to password sign-in"}</a>
        </div>
      </div>
      <p class="vauth-link">\${i18n.t("noAccount")} <a href="/register" onclick="event.preventDefault();navigate('register')">\${i18n.t("register")}</a></p>
      <p class="vauth-terms">\${fa ? "با ادامه، قوانین استفاده از Irovan Meet را می‌پذیرید" : "By continuing you agree to the Irovan Meet terms of use"}</p>
    </div>
  </div>\`;
}

function renderRegister() {
  const fa = i18n.lang === "fa";
  return VAUTH_CSS + \`
  <div class="vauth" dir="\${fa ? "rtl" : "ltr"}">
    <div class="vauth-box">
      <div class="vauth-logo">\${SVG.logo}</div>
      <h1>\${fa ? "حساب Irovan Meet بسازید" : "Create your Irovan Meet account"}</h1>
      <p class="vauth-sub">\${fa ? "رایگان است و کمتر از یک دقیقه طول می‌کشد" : "It's free and takes less than a minute"}</p>
      <div class="vauth-card">
        <div class="auth-error" id="regErr"></div>
        <button class="vbtn" id="gBtn2" style="display:none" onclick="googleAuth()">\${G_LOGO} \${fa ? "ادامه با گوگل" : "Continue with Google"}</button>
        <div class="vauth-or" id="gOr2" style="display:none"><span>\${fa ? "یا" : "OR"}</span></div>
        <div class="vfield"><label>\${i18n.t("name")}</label><input type="text" id="regName" placeholder="\${fa ? "نام نمایشی شما" : "Your display name"}"></div>
        <div class="vfield"><label>\${i18n.t("email")}</label><input type="email" id="regEmail" placeholder="you@example.com" dir="ltr"></div>
        <div class="vfield"><div class="vfield-row"><label>\${i18n.t("password")}</label><span class="vopt">\${fa ? "حداقل ۶ کاراکتر" : "At least 6 characters"}</span></div><input type="password" id="regPass" placeholder="\${fa ? "یک رمز امن انتخاب کنید" : "Choose a strong password"}" dir="ltr"></div>
        <button class="vbtn vbtn-primary" id="regBtn" onclick="doRegister()">\${fa ? "ساخت حساب" : "Create account"}</button>
      </div>
      <p class="vauth-link">\${i18n.t("haveAccount")} <a href="/login" onclick="event.preventDefault();navigate('login')">\${i18n.t("signIn")}</a></p>
      <p class="vauth-terms">\${fa ? "با ثبت‌نام، قوانین استفاده از Irovan Meet را می‌پذیرید" : "By registering you agree to the Irovan Meet terms of use"}</p>
    </div>
  </div>\`;
}
const G_LOGO = '<svg viewBox="0 0 48 48"><path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/><path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/><path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/><path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/></svg>';
let googleReady = false;
let otpReady = false;
let otpTimer = null;
async function checkGoogle() {
  try { const r = await API.req("/api/auth/config"); googleReady = !!(r && r.ok && r.google); otpReady = !!(r && r.ok && r.emailOtp); } catch (e) { googleReady = false; otpReady = false; }
  for (let i = 1; i <= 2; i++) {
    const o = document.getElementById("gOr" + i), b = document.getElementById("gBtn" + i);
    if (o) o.style.display = (googleReady || (i === 1 && otpReady)) ? "flex" : "none";
    if (b) b.style.display = googleReady ? "flex" : "none";
  }
  const ob = document.getElementById("otpModeBtn");
  if (ob) ob.style.display = otpReady ? "flex" : "none";
}
function authMode(m) {
  const pw = document.getElementById("panePw"), otp = document.getElementById("paneOtp");
  if (!pw || !otp) return;
  const o = m === "otp";
  pw.style.display = o ? "none" : "block";
  otp.style.display = o ? "block" : "none";
  const gb = document.getElementById("gBtn1"), or1 = document.getElementById("gOr1"), ob = document.getElementById("otpModeBtn");
  if (gb) gb.style.display = (!o && googleReady) ? "flex" : "none";
  if (ob) ob.style.display = (!o && otpReady) ? "flex" : "none";
  if (or1) or1.style.display = (!o && (googleReady || otpReady)) ? "flex" : "none";
  const err = document.getElementById("loginErr");
  if (err) err.textContent = "";
  if (o) { const s2 = document.getElementById("otpStep2"); if (s2) s2.style.display = "none"; }
}
async function sendOtp() {
  const email = document.getElementById("otpEmail").value.trim();
  const err = document.getElementById("loginErr");
  const btn = document.getElementById("otpSendBtn");
  if (!email) { err.textContent = i18n.lang === "fa" ? "ایمیل را وارد کنید" : "Enter your email"; return; }
  err.textContent = "";
  btnLoad(btn, true);
  const r = await API.req("/api/auth/email-otp/request", "POST", { email });
  btnLoad(btn, false);
  if (!r.ok) { err.textContent = r.error; return; }
  const s2 = document.getElementById("otpStep2");
  if (s2) s2.style.display = "block";
  const hint = document.getElementById("otpHint");
  if (hint) hint.textContent = i18n.lang === "fa" ? ("کد ۶ رقمی به " + email + " ارسال شد") : ("A 6-digit code was sent to " + email);
  try { document.getElementById("otpCode").focus(); } catch (e) {}
  startOtpCountdown(60);
  toast(i18n.lang === "fa" ? "کد ارسال شد" : "Code sent");
}
function startOtpCountdown(sec) {
  const el = document.getElementById("otpResend");
  if (!el) return;
  if (otpTimer) clearInterval(otpTimer);
  let left = sec;
  const tick = () => {
    if (left > 0) { el.textContent = i18n.lang === "fa" ? ("ارسال مجدد تا " + left + " ثانیه") : ("Resend in " + left + "s"); left--; }
    else { clearInterval(otpTimer); otpTimer = null; el.innerHTML = i18n.lang === "fa" ? "کد نرسید؟ <a onclick='sendOtp()'>ارسال دوباره</a>" : "No code? <a onclick='sendOtp()'>Resend</a>"; }
  };
  tick();
  otpTimer = setInterval(tick, 1000);
}
async function verifyOtp() {
  const email = document.getElementById("otpEmail").value.trim();
  const code = document.getElementById("otpCode").value.trim();
  const err = document.getElementById("loginErr");
  const btn = document.getElementById("otpVerifyBtn");
  if (!email || code.length !== 6) { err.textContent = i18n.lang === "fa" ? "کد ۶ رقمی را وارد کنید" : "Enter the 6-digit code"; return; }
  err.textContent = "";
  btnLoad(btn, true);
  const r = await API.req("/api/auth/email-otp/verify", "POST", { email, code });
  btnLoad(btn, false);
  if (r.ok) {
    API.setToken(r.token); currentUser = r.user;
    toast(i18n.lang === "fa" ? (r.created ? "حساب ساخته شد؛ خوش آمدید" : "خوش آمدید") : (r.created ? "Account created; welcome" : "Welcome"));
    { const pp = pendingPage; pendingPage = null; navigate(pp || "dashboard"); }
    setTimeout(bcConnect, 600);
  }
  else err.textContent = r.error;
}
function googleAuth() { location.href = "/api/auth/google/start" + (window.AndroidIromeet ? "?app=1" : ""); }

async function doLogin() {
  const email = document.getElementById("loginEmail").value.trim();
  const pass = document.getElementById("loginPass").value;
  const err = document.getElementById("loginErr");
  const btn = document.getElementById("loginBtn");
  if (!email || !pass) { err.textContent = i18n.t("email") + " " + i18n.t("password"); return; }
  btnLoad(btn, true);
  const r = await API.req("/api/auth/login", "POST", { email, password: pass });
  btnLoad(btn, false);
  if (r.ok) { API.setToken(r.token); currentUser = r.user; toast(i18n.lang==="fa"?"خوش آمدید":"Welcome"); { const pp = pendingPage; pendingPage = null; navigate(pp || "dashboard"); } setTimeout(bcConnect, 600); }
  else err.textContent = r.error;
}

async function doRegister() {
  const name = document.getElementById("regName").value.trim();
  const email = document.getElementById("regEmail").value.trim();
  const pass = document.getElementById("regPass").value;
  const err = document.getElementById("regErr");
  const btn = document.getElementById("regBtn");
  if (!name || !email || !pass) { err.textContent = i18n.lang==="fa"?"تمام فیلدها الزامی":"All fields required"; return; }
  btnLoad(btn, true);
  const r = await API.req("/api/auth/register", "POST", { name, email, password: pass });
  btnLoad(btn, false);
  if (r.ok) { API.setToken(r.token); currentUser = r.user; toast(i18n.lang==="fa"?"ثبت‌نام موفق":"Registered"); { const pp = pendingPage; pendingPage = null; navigate(pp || "dashboard"); } setTimeout(bcConnect, 600); }
  else err.textContent = r.error;
}

async function doLogout() {
  await API.req("/api/auth/logout", "POST");
  API.setToken(""); currentUser = null;
  navigate("home");
}

// ==================== Create Meeting ====================
function renderCreate() {
  return \`\${renderHeader()}
  <div class="page active">
    <div class="auth-page">
      <div class="auth-card">
        <h2>\${i18n.t("createMeeting")}</h2>
        <p class="sub">\${i18n.lang==="fa"?"جلسه جدید ایجاد کنید":"Create a new meeting"}</p>
        <div class="field"><label>\${i18n.t("meetingTitle")}</label><input type="text" id="meetTitle" placeholder="\${i18n.t("meetingTitle")}"></div>
        <div class="field"><label>\${i18n.t("yourName")}</label><input type="text" id="meetHost" placeholder="\${i18n.t("yourName")}" value="\${currentUser?esc(currentUser.name):""}"></div>
        <div class="field"><label>\${i18n.t("password")} (\${i18n.lang==="fa"?"اختیاری":"optional"})</label><input type="password" id="meetPass" placeholder="••••••••" dir="ltr"></div>
        <div class="field"><label>\${i18n.t("capacity")}</label><input type="number" id="meetCap" value="10" min="2" max="50"></div>
        <div class="field" style="display:flex;align-items:center;gap:8px"><input type="checkbox" id="meetGuest" checked> <label style="margin:0">\${i18n.t("allowGuests")}</label></div>
        <div class="field"><label>\${i18n.lang==="fa"?"زمان‌بندی (اختیاری)":"Schedule (optional)"}</label><input type="datetime-local" id="meetSched" dir="ltr"></div>
        <div class="field"><label>\${i18n.lang==="fa"?"اعتبار لینک":"Link validity"}</label><select id="meetExp" class="device-select" style="width:100%;margin:0">
          <option value="0">\${i18n.lang==="fa"?"بدون محدودیت":"No limit"}</option>
          <option value="2">\${i18n.lang==="fa"?"۲ ساعت":"2 hours"}</option>
          <option value="6">\${i18n.lang==="fa"?"۶ ساعت":"6 hours"}</option>
          <option value="24">\${i18n.lang==="fa"?"۲۴ ساعت":"24 hours"}</option>
          <option value="168">\${i18n.lang==="fa"?"۷ روز":"7 days"}</option>
        </select></div>
        <button class="btn-submit" id="createBtn" onclick="createMeeting()">\${i18n.t("create")}</button>
      </div>
    </div>
  </div>\`;
}

async function createMeeting() {
  if (!currentUser) { navigate("create"); return; }
  const title = document.getElementById("meetTitle").value.trim() || "جلسه";
  const host_name = document.getElementById("meetHost").value.trim() || "مهمان";
  const password = document.getElementById("meetPass").value;
  const capacity = Math.min(Math.max(parseInt(document.getElementById("meetCap").value) || 10, 2), 50);
  const allow_guests = document.getElementById("meetGuest").checked;
  const schedRaw = document.getElementById("meetSched").value;
  const schedAt = schedRaw ? new Date(schedRaw).getTime() : 0;
  const expires_hours = parseFloat(document.getElementById("meetExp").value) || 0;
  const btn = document.getElementById("createBtn");
  btnLoad(btn, true);
  const r = await API.req("/api/rooms/create", "POST", { title, host_name, password, capacity, allow_guests, scheduled_at: schedAt || undefined, expires_hours: expires_hours || undefined });
  btnLoad(btn, false);
  if (!r.ok) { toast(r.error); return; }
  if (schedAt && schedAt > Date.now() + 60000) {
    const link = location.origin + "/j/" + prettyCode(r.room.id);
    try { await navigator.clipboard.writeText(link); } catch(e) {}
    toast(T("جلسه زمان‌بندی شد و لینک کپی شد", "Meeting scheduled, link copied"));
    homeSel = new Date(schedAt);
    navigate("home");
    return;
  }
  meetingState.isHost = true;
  navigate("lobby", { roomId: r.room.id, title: r.room.title });
}

// ==================== Pre-join Lobby ====================
function renderLobby(params) {
  return \`\${renderHeader(false)}
  <style>
    html,body{height:100%}
    .lobby-wrap{position:fixed;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px;box-sizing:border-box;background:linear-gradient(165deg,#e8f1fd 0%,#f7faff 45%,#e9f7ef 100%);overflow:hidden;z-index:10}
    .lobby-blob{position:absolute;border-radius:50%;filter:blur(80px);opacity:.55;pointer-events:none}
    .blob-1{width:320px;height:320px;background:#bcd8f7;top:-90px;right:-70px}
    .blob-2{width:280px;height:280px;background:#bfe8cd;bottom:-90px;left:-60px}
    .lobby-inner{position:relative;z-index:1;width:100%;max-width:420px;display:flex;flex-direction:column;gap:18px}
    .lobby-hello{font-size:26px;font-weight:800;color:#1f2d3d;text-align:center}
    .lobby-sub{font-size:14px;color:#6b7b8c;text-align:center;margin-top:-8px}
    .lobby-name{width:100%;box-sizing:border-box;border:1.5px solid #dfe6ee;border-radius:999px;padding:18px 22px;font-size:18px;background:#ffffff;outline:none;font-family:inherit;transition:border-color .2s,box-shadow .2s;text-align:center;box-shadow:0 6px 24px rgba(26,115,232,.08)}
    .lobby-name:focus{border-color:#3390ec;box-shadow:0 0 0 5px rgba(51,144,236,.14)}
    .btn-join-room{width:100%;border:0;border-radius:999px;padding:18px;font-size:18px;font-weight:800;color:#fff;background:linear-gradient(135deg,#4285f4,#1a73e8);cursor:pointer;font-family:inherit;box-shadow:0 10px 26px rgba(26,115,232,.35);transition:transform .15s}
    .btn-join-room:active{transform:scale(.97)}
    .av-big-wrap{display:flex;flex-direction:column;align-items:center;gap:8px}
    .av-big{width:96px;height:96px;border-radius:50%;background:#e9eef5;box-shadow:0 0 0 5px #1e2530 inset,0 8px 22px rgba(26,115,232,.18);overflow:hidden;position:relative}
    .av-big img{width:100%;height:100%;object-fit:cover;display:block}
    .av-cam{border:0;background:rgba(30,37,48,.75);color:#fff;border-radius:999px;padding:6px 14px;font-size:12px;font-family:inherit;font-weight:600;cursor:pointer;margin-top:-22px;position:relative;z-index:2;box-shadow:0 4px 12px rgba(0,0,0,.25)}
    .av-row{display:flex;gap:10px;justify-content:center;flex-wrap:wrap}
    .av-item{width:46px;height:46px;border-radius:50%;overflow:hidden;border:2.5px solid transparent;cursor:pointer;padding:0;background:#e9eef5;transition:transform .15s,border-color .15s}
    .av-item img{width:100%;height:100%;object-fit:cover;display:block}
    .av-item.sel{border-color:#3fd06c;transform:scale(1.12);box-shadow:0 4px 14px rgba(63,208,108,.4)}
    .av-item:active{transform:scale(.95)}
  </style>
  <div class="lobby-wrap">
    <div class="lobby-blob blob-1"></div>
    <div class="lobby-blob blob-2"></div>
    <div class="lobby-inner">
      <div class="lobby-hello">\${esc(params.title || "جلسه")}</div>
      <div class="lobby-sub">برای ورود، نام خود را بنویسید</div>
      <div class="av-big-wrap"><div class="av-big" id="avBig"><img id="avBigImg" alt="" src=""></div><button type="button" class="av-cam" onclick="pickAvatar(avSel)">اختیار</button></div>
      <div class="av-row" id="avRow"></div>
      <input class="lobby-name" id="lobbyName" placeholder="نام شما" value="\${currentUser?esc(currentUser.name):""}">
      <input class="lobby-name" id="lobbyPass" type="password" placeholder="رمز جلسه" dir="ltr" style="display:none">
      <button class="btn-join-room" onclick="joinRoom('\${params.roomId}', '\${esc(params.title||"")}')">\${i18n.t("joinNow")}</button>
    </div>
  </div>\`;
}


const LOBBY_AVATARS = ["data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDAgMTAwIj48Y2lyY2xlIGN4PSI1MCIgY3k9IjUwIiByPSI1MCIgZmlsbD0iI2ZkZThkNyIvPjxjaXJjbGUgY3g9IjUwIiBjeT0iNDIiIHI9IjIwIiBmaWxsPSIjZjNjNmE1Ii8+PHBhdGggZD0iTTM0IDM0IGExNiAxNCAwIDAgMSAzMiAwIGExOCAxMCAwIDAgMCAtMzIgMCIgZmlsbD0iI2M5YzJiYSIvPjxwYXRoIGQ9Ik0zNiA0OCBhMTQgMTIgMCAwIDAgMjggMCBhMTQgMTYgMCAwIDEgLTI4IDAiIGZpbGw9IiNjOWMyYmEiLz48Y2lyY2xlIGN4PSI0MyIgY3k9IjQyIiByPSIyIiBmaWxsPSIjM2EzYTNhIi8+PGNpcmNsZSBjeD0iNTciIGN5PSI0MiIgcj0iMiIgZmlsbD0iIzNhM2EzYSIvPjxwYXRoIGQ9Ik00NiA1MCBhNCAzLjQgMCAwIDAgOCAwIiBmaWxsPSJub25lIiBzdHJva2U9IiNiMDZhNTUiIHN0cm9rZS13aWR0aD0iMS44IiBzdHJva2UtbGluZWNhcD0icm91bmQiLz48cGF0aCBkPSJNMjggMTAwIGEyMiAyMiAwIDAgMSA0NCAwIHoiIGZpbGw9IiNlOGU2ZTEiLz48L3N2Zz4=", "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDAgMTAwIj48Y2lyY2xlIGN4PSI1MCIgY3k9IjUwIiByPSI1MCIgZmlsbD0iI2ZkZThkNyIvPjxjaXJjbGUgY3g9IjUwIiBjeT0iNDIiIHI9IjIwIiBmaWxsPSIjZjNjNmE1Ii8+PHBhdGggZD0iTTMwIDQwIGEyMCAyMiAwIDAgMSA0MCAwIGwwIDI2IGE4IDggMCAwIDEgLTggOCBsLTYgMCBhMjYgMzAgMCAwIDAgLTQgLTE4IGEyMCAyMCAwIDAgMSAtMTAgMiBhMjAgMjAgMCAwIDEgLTEwIC0yIGEyNiAzMCAwIDAgMCAtNCAxOCBsLTYgMCBhOCA4IDAgMCAxIC04IC04IHoiIGZpbGw9IiMzZDJjMjMiLz48cGF0aCBkPSJNMzIgMzggYTE4IDE4IDAgMCAxIDM2IDAgYTE4IDI0IDAgMCAwIC0zNiAwIiBmaWxsPSIjM2QyYzIzIi8+PGNpcmNsZSBjeD0iNDMiIGN5PSI0MiIgcj0iMiIgZmlsbD0iIzNhM2EzYSIvPjxjaXJjbGUgY3g9IjU3IiBjeT0iNDIiIHI9IjIiIGZpbGw9IiMzYTNhM2EiLz48Y2lyY2xlIGN4PSI0MyIgY3k9IjQyIiByPSI1LjUiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzU1NSIgc3Ryb2tlLXdpZHRoPSIxLjYiLz48Y2lyY2xlIGN4PSI1NyIgY3k9IjQyIiByPSI1LjUiIGZpbGw9Im5vbmUiIHN0cm9rZT0iIzU1NSIgc3Ryb2tlLXdpZHRoPSIxLjYiLz48bGluZSB4MT0iNDguNSIgeTE9IjQyIiB4Mj0iNTEuNSIgeTI9IjQyIiBzdHJva2U9IiM1NTUiIHN0cm9rZS13aWR0aD0iMS42Ii8+PHBhdGggZD0iTTQ2IDUwIGE0IDMuNCAwIDAgMCA4IDAiIGZpbGw9Im5vbmUiIHN0cm9rZT0iI2IwNmE1NSIgc3Ryb2tlLXdpZHRoPSIxLjgiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPjxwYXRoIGQ9Ik0yOCAxMDAgYTIyIDIyIDAgMCAxIDQ0IDAgeiIgZmlsbD0iI2UwNWE2MyIvPjwvc3ZnPg==", "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDAgMTAwIj48Y2lyY2xlIGN4PSI1MCIgY3k9IjUwIiByPSI1MCIgZmlsbD0iI2ZkZThkNyIvPjxjaXJjbGUgY3g9IjUwIiBjeT0iNDIiIHI9IjIwIiBmaWxsPSIjZWViZDkzIi8+PHBhdGggZD0iTTMxIDQwIGExOSAxOSAwIDAgMSAzOCAwIGExOSAxMiAwIDAgMCAtMzggMCIgZmlsbD0iIzI0MWExMiIvPjxwYXRoIGQ9Ik0zMSA0MCBhMTkgMTkgMCAwIDEgMzggMCBsMCAtNiBhMTkgMTYgMCAwIDAgLTM4IDAgeiIgZmlsbD0iIzI0MWExMiIvPjxjaXJjbGUgY3g9IjQzIiBjeT0iNDIiIHI9IjIiIGZpbGw9IiMzYTNhM2EiLz48Y2lyY2xlIGN4PSI1NyIgY3k9IjQyIiByPSIyIiBmaWxsPSIjM2EzYTNhIi8+PHBhdGggZD0iTTQ2IDUwIGE0IDMuNCAwIDAgMCA4IDAiIGZpbGw9Im5vbmUiIHN0cm9rZT0iI2IwNmE1NSIgc3Ryb2tlLXdpZHRoPSIxLjgiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPjxwYXRoIGQ9Ik0yOCAxMDAgYTIyIDIyIDAgMCAxIDQ0IDAgeiIgZmlsbD0iI2YzZjFlYyIvPjwvc3ZnPg==", "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDAgMTAwIj48Y2lyY2xlIGN4PSI1MCIgY3k9IjUwIiByPSI1MCIgZmlsbD0iI2ZkZThkNyIvPjxjaXJjbGUgY3g9IjUwIiBjeT0iNDIiIHI9IjIwIiBmaWxsPSIjZjZkMGFlIi8+PHBhdGggZD0iTTMwIDQwIGEyMCAyMiAwIDAgMSA0MCAwIGwwIDI2IGE4IDggMCAwIDEgLTggOCBsLTYgMCBhMjYgMzAgMCAwIDAgLTQgLTE4IGEyMCAyMCAwIDAgMSAtMTAgMiBhMjAgMjAgMCAwIDEgLTEwIC0yIGEyNiAzMCAwIDAgMCAtNCAxOCBsLTYgMCBhOCA4IDAgMCAxIC04IC04IHoiIGZpbGw9IiNkOWEwM2YiLz48cGF0aCBkPSJNMzIgMzggYTE4IDE4IDAgMCAxIDM2IDAgYTE4IDI0IDAgMCAwIC0zNiAwIiBmaWxsPSIjZDlhMDNmIi8+PGNpcmNsZSBjeD0iNDMiIGN5PSI0MiIgcj0iMiIgZmlsbD0iIzNhM2EzYSIvPjxjaXJjbGUgY3g9IjU3IiBjeT0iNDIiIHI9IjIiIGZpbGw9IiMzYTNhM2EiLz48cGF0aCBkPSJNNDYgNTAgYTQgMy40IDAgMCAwIDggMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjYjA2YTU1IiBzdHJva2Utd2lkdGg9IjEuOCIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIi8+PHBhdGggZD0iTTI4IDEwMCBhMjIgMjIgMCAwIDEgNDQgMCB6IiBmaWxsPSIjZTliMGJhIi8+PC9zdmc+", "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDAgMTAwIj48Y2lyY2xlIGN4PSI1MCIgY3k9IjUwIiByPSI1MCIgZmlsbD0iI2ZkZThkNyIvPjxjaXJjbGUgY3g9IjUwIiBjeT0iNDIiIHI9IjIwIiBmaWxsPSIjZThiMTg0Ii8+PHBhdGggZD0iTTMxIDQyIGExOSAxOSAwIDAgMSAzOCAwIGExOSAyMCAwIDAgMCAtOCAtMTQgYTE5IDE0IDAgMCAwIC0zMCAxNCIgZmlsbD0iIzFlMTYxMSIvPjxjaXJjbGUgY3g9IjQzIiBjeT0iNDIiIHI9IjIiIGZpbGw9IiMzYTNhM2EiLz48Y2lyY2xlIGN4PSI1NyIgY3k9IjQyIiByPSIyIiBmaWxsPSIjM2EzYTNhIi8+PHBhdGggZD0iTTQ2IDUwIGE0IDMuNCAwIDAgMCA4IDAiIGZpbGw9Im5vbmUiIHN0cm9rZT0iI2IwNmE1NSIgc3Ryb2tlLXdpZHRoPSIxLjgiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIvPjxwYXRoIGQ9Ik0yOCAxMDAgYTIyIDIyIDAgMCAxIDQ0IDAgeiIgZmlsbD0iIzdmYzc5YSIvPjwvc3ZnPg==", "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxMDAgMTAwIj48Y2lyY2xlIGN4PSI1MCIgY3k9IjUwIiByPSI1MCIgZmlsbD0iI2ZkZThkNyIvPjxjaXJjbGUgY3g9IjUwIiBjeT0iNDIiIHI9IjIwIiBmaWxsPSIjZjBjMTljIi8+PHBhdGggZD0iTTI4IDQ2IGEyMiAyNCAwIDAgMSA0NCAwIGwwIDMwIGExMCAxMCAwIDAgMSAtMTAgMTAgbC0yNCAwIGExMCAxMCAwIDAgMSAtMTAgLTEwIHoiIGZpbGw9IiMzZjZmYjUiLz48ZWxsaXBzZSBjeD0iNTAiIGN5PSI0MiIgcng9IjE3IiByeT0iMTgiIGZpbGw9IiNmMGMxOWMiLz48cGF0aCBkPSJNMzMgMzggYTE3IDE5IDAgMCAxIDM0IDAgYTE3IDI1IDAgMCAwIC0zNCAwIiBmaWxsPSIjM2Y2ZmI1Ii8+PGNpcmNsZSBjeD0iNDMiIGN5PSI0MiIgcj0iMiIgZmlsbD0iIzNhM2EzYSIvPjxjaXJjbGUgY3g9IjU3IiBjeT0iNDIiIHI9IjIiIGZpbGw9IiMzYTNhM2EiLz48cGF0aCBkPSJNNDYgNTAgYTQgMy40IDAgMCAwIDggMCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSIjYjA2YTU1IiBzdHJva2Utd2lkdGg9IjEuOCIgc3Ryb2tlLWxpbmVjYXA9InJvdW5kIi8+PHBhdGggZD0iTTI4IDEwMCBhMjIgMjIgMCAwIDEgNDQgMCB6IiBmaWxsPSIjZTJhM2FiIi8+PC9zdmc+"];
let avSel = -1;
function pickAvatar(i) {
  avSel = i;
  const img = document.getElementById("avBigImg");
  if (img && i >= 0 && i < LOBBY_AVATARS.length) img.src = LOBBY_AVATARS[i];
  document.querySelectorAll(".av-item").forEach(function(b, k) { b.classList.toggle("sel", k === i); });
  try { localStorage.setItem("irovanAvatar", String(i)); } catch(e) {}
}

function copyCode(btn) {
  try {
    const code = meetingState && meetingState.roomId ? meetingState.roomId : (document.querySelector(".code-chip b") || {}).textContent || "";
    navigator.clipboard.writeText(code).then(function() {
      btn.textContent = "\u2713";
      setTimeout(function() { btn.textContent = "کپی"; }, 1500);
    }).catch(function() {});
  } catch(e) {}
}

let lobbyStream = null;
let lobbyMicOn = true, lobbyCamOn = false;

function startLobbyMeter() {
  try {
    const track = lobbyStream && lobbyStream.getAudioTracks()[0];
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!track || !AC) return;
    const ctx = new AC();
    const an = ctx.createAnalyser();
    an.fftSize = 512;
    ctx.createMediaStreamSource(new MediaStream([track])).connect(an);
    const buf = new Uint8Array(an.fftSize);
    const timer = setInterval(function() {
      const bar = document.getElementById("lobbyMeterBar");
      if (!bar) { clearInterval(timer); ctx.close(); return; }
      an.getByteTimeDomainData(buf);
      let sum = 0;
      for (let i = 0; i < buf.length; i++) { const x = (buf[i] - 128) / 128; sum += x * x; }
      const level = Math.min(1, Math.sqrt(sum / buf.length) * 4);
      bar.style.width = Math.round(level * 100) + "%";
    }, 100);
  } catch(e) {}
}

async function initLobby(params) {
  setTimeout(function(){ var el=document.getElementById("lobbyName"); if(el&&!el.value) el.focus(); },300);
  try {
    const row=document.getElementById("avRow");
    if (row) {
      row.innerHTML = LOBBY_AVATARS.map(function(u,k){ return '<button type="button" class="av-item" onclick="pickAvatar('+k+')"><img src="'+u+'" alt=""></button>'; }).join("");
      let saved=-1;
      try { saved=parseInt(localStorage.getItem("irovanAvatar")||"-1",10); } catch(e) {}
      if (saved>=0 && saved<LOBBY_AVATARS.length) pickAvatar(saved); else pickAvatar(0);
    }
  } catch(e) {}
  try {
    const info = await API.req("/api/rooms/" + params.roomId);
    if (info.ok && info.room && info.room.needs_password) {
      const pw = document.getElementById("lobbyPass");
      if (pw) pw.style.display = "";
    }
  } catch(e) {}
}

function toggleLobbyMic() {
  lobbyMicOn = !lobbyMicOn;
  if (lobbyStream) lobbyStream.getAudioTracks().forEach(t => t.enabled = lobbyMicOn);
  const btn = document.getElementById("lobbyMic");
  btn.className = "tool-btn " + (lobbyMicOn ? "on" : "off");
  btn.innerHTML = (lobbyMicOn ? SVG.mic : SVG.micOff) + "<span>" + (lobbyMicOn ? (i18n.lang === "fa" ? "میکروفون روشن" : "Mic on") : (i18n.lang === "fa" ? "میکروفون خاموش" : "Mic off")) + "</span>";
}

function toggleLobbyCam() {
  lobbyCamOn = !lobbyCamOn;
  if (lobbyStream) lobbyStream.getVideoTracks().forEach(t => t.enabled = lobbyCamOn);
  const btn = document.getElementById("lobbyCam");
  btn.className = "tool-btn " + (lobbyCamOn ? "on" : "off");
  btn.innerHTML = (lobbyCamOn ? SVG.video : SVG.videoOff) + "<span>" + (lobbyCamOn ? (i18n.lang === "fa" ? "دوربین روشن" : "Camera on") : (i18n.lang === "fa" ? "دوربین خاموش" : "Camera off")) + "</span>";
}

async function changeCamera() {
  const deviceId = document.getElementById("camSelect").value;
  if (!deviceId || !lobbyStream) return;
  lobbyStream.getVideoTracks().forEach(t => t.stop());
  lobbyStream = await navigator.mediaDevices.getUserMedia({ video: Object.assign({ width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30, max: 30 } }, deviceId ? { deviceId: { exact: deviceId } } : {}), audio: audioConstraints() });
  initLobby({});
}

async function changeMic() {
  const deviceId = document.getElementById("micSelect").value;
  if (!deviceId || !lobbyStream) return;
  // Keep video, replace audio
  const newStream = await navigator.mediaDevices.getUserMedia({ audio: audioConstraints(deviceId) });
  lobbyStream.removeTrack(lobbyStream.getAudioTracks()[0]);
  lobbyStream.addTrack(newStream.getAudioTracks()[0]);
}

async function joinRoom(roomId, title) {
  const name = document.getElementById("lobbyName").value.trim() || "مهمان";
  // Stop lobby stream - will be re-acquired in meeting
  if (lobbyStream) { lobbyStream.getTracks().forEach(t => t.stop()); lobbyStream = null; }
  const pwEl = document.getElementById("lobbyPass");
  const password = pwEl ? pwEl.value : "";
  // Verify the password with the server before entering (also fails early for wrong passwords)
  const jr = await API.req("/api/rooms/join", "POST", { room_id: roomId, password, name });
  if (!jr.ok) return toast(jr.error || "خطا در ورود");
  navigate("meeting", { roomId, title, name, password, micOn: lobbyMicOn, camOn: lobbyCamOn, hostPremium: !!(jr.room && jr.room.host_premium) });
}

// ==================== Meeting Room ====================
function renderMeeting(params) {
  var p = params || {};
  var title = p.title || p.roomId || 'جلسه';
  var roomId = p.roomId || '';
  
  // Build meeting HTML using string concatenation (no template literals = no escaping issues)
  var html = '<div class="meeting-page">';
  
  // Header: 3 clean zones - title, live stats, actions
  var faH = i18n.lang === 'fa';
  html += '<div class="meeting-header" dir="' + (faH ? 'rtl' : 'ltr') + '">';
  html += '<div class="mh-title">' + esc(title) + '</div>';
  html += '<div class="mh-center" id="mhCenter"></div>';
  html += '<div class="mh-actions">';
  html += '<span class="mh-pill" style="margin-left:6px"><span class="mh-ic">' + SVG.users + '</span><span id="meetCount">0</span></span>';
  html += '<button id="endAllBtn" class="end-all" onclick="endMeetingForAll()" title="' + (faH ? "پایان جلسه برای همه" : "End the meeting for everyone") + '">' + SVG.phoneOff + '<span>' + (faH ? "پایان برای همه" : "End for all") + '</span></button>';
  html += '</div></div>';
  
  // Video grid
  html += '<div class="video-grid" id="videoGrid" data-count="0"></div>';
  
  // Bottom call bar (Telegram-style: Speaker / Camera / Mic / Message / Leave)
  html += '<style>' +
    '.tg-bar{position:fixed;left:0;right:0;bottom:0;display:flex;justify-content:space-around;align-items:flex-start;padding:14px 8px calc(14px + env(safe-area-inset-bottom,0px));background:var(--bg-card,#1f2a33);border-radius:22px 22px 0 0;z-index:50;direction:ltr}' +
    '.tg-item{display:flex;flex-direction:column;align-items:center;gap:6px;min-width:44px;color:#fff;font-size:12px;cursor:pointer;background:none;border:0;font-family:inherit}' +
    '.tg-circle{width:46px;height:46px;border-radius:50%;display:flex;align-items:center;justify-content:center;background:#3a4a57;transition:transform .15s ease,background .2s ease}' +
    '.tg-circle:active{transform:scale(.92)}' +
    '.tg-circle.on-blue{background:#3390ec}' +
    '.tg-circle.leave{background:#e53935}' +
    '.tg-circle.off{background:#3a4a57}' +
    '.tg-circle svg{width:24px;height:24px}' +
    '.tg-circle.react-big{width:54px;height:54px;margin-top:-6px}' +
    '.tg-circle.react-big svg{width:32px;height:32px}' +
    '.tg-label{white-space:nowrap}' +
    '.end-all{display:none;align-items:center;gap:6px;border:0;border-radius:999px;padding:8px 14px 8px 10px;background:#e53935;color:#fff;font-weight:600;font-size:13px;font-family:inherit;cursor:pointer;box-shadow:0 4px 14px rgba(229,57,53,.45);transition:transform .15s}' +
    '.end-all:active{transform:scale(.95)}.end-all svg{width:20px;height:20px;flex:none}' +
    '</style>';
  html += '<div class="tg-bar">';
  html += '<button class="tg-item" onclick="toggleSpeaker()"><span class="tg-circle on-blue" id="ctrlSpeaker">' + SVG.speaker + '</span><span class="tg-label" id="lblSpeaker">' + (i18n.lang === 'fa' ? 'بلندگو' : 'Speaker') + '</span></button>';
  html += '<button class="tg-item" id="ctrlCamBtn" onclick="toggleCam()"><span class="tg-circle off" id="ctrlCam">' + SVG.videoOff + '</span><span class="tg-label" id="lblCam">' + (i18n.lang === 'fa' ? 'دوربین' : 'Camera') + '</span></button>';
  html += '<button class="tg-item" id="ctrlMicBtn" onclick="toggleMic()"><span class="tg-circle" id="ctrlMic">' + SVG.mic + '</span><span class="tg-label" id="lblMic">' + (i18n.lang === 'fa' ? 'میکروفن' : 'Mic') + '</span></button>';
  html += '<button class="tg-item" id="reactBtn" onclick="toggleReactions()"><span class="tg-circle react-big" id="reactCircle">' + SVG.smile + '</span><span class="tg-label">' + (i18n.lang === 'fa' ? 'واکنش' : 'React') + '</span></button>';
  html += '<button class="tg-item" id="ctrlFlipBtn" onclick="flipCamera()"><span class="tg-circle" id="ctrlFlip">' + SVG.camFront + '</span><span class="tg-label" id="lblFlip">' + (i18n.lang === 'fa' ? 'دوربین جلو' : 'Front cam') + '</span></button>';
  html += '<button class="tg-item" onclick="toggleChat()"><span class="tg-circle" id="chatCircle" style="position:relative">' + SVG.chat + '</span><span class="tg-label">' + (i18n.lang === 'fa' ? 'پیام' : 'Message') + '</span></button>';
  html += '<button class="tg-item" onclick="toggleMore()"><span class="tg-circle" id="ctrlMore">' + SVG.more + '</span><span class="tg-label">' + (i18n.lang === 'fa' ? 'بیشتر' : 'More') + '</span></button>';
  html += '<button class="tg-item" onclick="leaveMeeting()"><span class="tg-circle leave">' + SVG.phoneOff + '</span><span class="tg-label">' + (i18n.lang === 'fa' ? 'خروج' : 'Leave') + '</span></button>';
  html += '</div>';
  // "More" sheet: hand, layout, noise, blur, captions, whiteboard, record, lock ...
  var mi = function(id, icon, label, fn, host) {
    return '<button class="more-item" id="' + id + '" onclick="' + fn + '"' + (host ? ' data-host="1" style="display:none"' : '') + '><span class="mi">' + icon + '</span><span class="ml">' + label + '</span></button>';
  };
  var fa2 = i18n.lang === 'fa';
  var ms = function(t) { return '<div class="more-sec">' + t + '</div>'; };
  html += '<div class="more-scrim" id="moreScrim" onclick="closeMore()"></div>';
  html += '<div class="more-sheet" id="moreSheet" dir="' + (fa2 ? 'rtl' : 'ltr') + '">' +
    ms(fa2 ? 'نمایش و دوربین' : 'View & camera') +
    mi('mLayout', SVG.presenter, fa2 ? 'حالت سخنران' : 'Speaker view', 'toggleLayout()') +
    mi('mParts', SVG.users, fa2 ? 'شرکت‌کنندگان' : 'Participants', 'closeMore();toggleParticipants()') +
    mi('mFlip', SVG.cameraIcon, fa2 ? 'چرخش دوربین' : 'Flip camera', 'closeMore();flipCamera()') +
    mi('mBg', SVG.image, fa2 ? 'پس‌زمینه' : 'Background', 'closeMore();openBgDialog()') +
    mi('mBlur', SVG.droplet, fa2 ? 'تار کردن' : 'Blur', 'toggleBlur()') +
    mi('mHand', SVG.hand, fa2 ? 'بالا بردن دست' : 'Raise hand', 'toggleHand()') +
    ms(fa2 ? 'ابزارها' : 'Tools') +
    mi('mCap', SVG.captions, fa2 ? 'زیرنویس' : 'Captions', 'toggleCaptions()') +
    mi('mTr', SVG.captions, fa2 ? 'ترجمه زیرنویس' : 'Translate', 'toggleCapTranslate()') +
    mi('mPresent', SVG.film, fa2 ? 'نمایش محتوا' : 'Share content', 'closeMore();openPresentDialog()') +
    mi('mWb', SVG.pen, fa2 ? 'تخته سفید' : 'Whiteboard', 'wbOpen(true)') +
    mi('mShare', SVG.screenShare, fa2 ? 'اشتراک صفحه' : 'Share screen', 'closeMore();toggleScreenShare()') +
    mi('mPoll', SVG.clipboard, fa2 ? 'نظرسنجی' : 'Poll', 'closeMore();startPoll()', true) +
    ms(fa2 ? 'جلسه' : 'Meeting') +
    mi('mLink', SVG.link, fa2 ? 'کپی لینک' : 'Copy link', 'closeMore();copyMeetingLink()') +
    mi('mRec', SVG.rec, fa2 ? 'ضبط جلسه' : 'Record', 'toggleRecording()', true) +
    mi('mLock', SVG.lock, fa2 ? 'قفل جلسه' : 'Lock meeting', 'toggleLock()', true) +
    mi('mMuteAll', SVG.bellOff, fa2 ? 'بی‌صدا کردن همه' : 'Mute all', 'muteAll()', true) +
    '</div>';
  html += '<div class="rec-badge" id="recBadge">' + SVG.rec + ' ' + (fa2 ? 'در حال ضبط' : 'Recording') + '</div>';
  html += '<div class="cap-bar" id="capBar"></div>';
  // Reaction bar
  html += '<div class="reaction-bar" id="reactionBar" style="display:none;position:absolute;bottom:80px;left:50%;transform:translateX(-50%);background:#2d2d2d;border-radius:24px;padding:8px;gap:4px;z-index:50">';
  var emojis = ['❤️','👍','👎','🔥','🥰','👏','😁'];
  for (var i = 0; i < emojis.length; i++) {
    html += '<button class="react-emoji" onclick="sendReaction(&#39;'+emojis[i]+'&#39;)" aria-label="react">'+reactImg(emojis[i],34)+'</button>';
  }
  html += '</div>';
  
  // Chat panel (bubbles on top, rounded input at the bottom)
  var cfa = i18n.lang === 'fa';
  html += '<div class="chat-panel" id="chatPanel" dir="' + (cfa ? 'rtl' : 'ltr') + '">';
  html += '<div class="chat-top"><div class="chat-pill"><div class="chat-pill-av">' + SVG.logo + '</div><div class="chat-pill-txt"><b>' + (cfa ? 'چت جلسه' : 'Meeting chat') + '</b><span><i class="chat-dot"></i>' + (cfa ? 'همهٔ شرکت‌کنندگان' : 'Everyone in the meeting') + '</span></div></div>';
  html += '<button class="chat-close" onclick="toggleChat()" title="Close"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button></div>';
  html += '<div class="chat-messages" id="chatMessages"></div>';
  html += '<div class="chat-input">';
  html += '<button class="ci-send" onclick="sendChat()" title="' + i18n.t('send') + '">' + SVG.send + '</button>';
  html += '<input type="text" id="chatInput" placeholder="' + (cfa ? 'پیام خود را بنویسید...' : 'Type a message...') + '" onkeydown="if(event.key===&#39;Enter&#39;)sendChat()">';
  html += '<button class="ci-attach" onclick="document.getElementById(&#39;chatFileInput&#39;).click()" title="' + (cfa ? 'ارسال تصویر یا فایل' : 'Send image or file') + '"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="9" cy="9" r="2"/><path d="M21 15l-5-5L5 21"/></svg></button>';
  html += '<input type="file" id="chatFileInput" hidden onchange="sendChatFile(this)">';
  html += '</div></div>';
  
  // Participants panel
  html += '<div class="part-panel" id="partPanel">';
  html += '<div class="part-header"><span>' + i18n.t('participants') + '</span><button class="icon-btn" onclick="toggleParticipants()">' + SVG.x + '</button></div>';
  html += '<div class="part-list" id="partList"></div>';
  html += '</div>';
  
  html += '</div>';
  
  return html;
}

async function initMeeting(params) {
  meetingState.roomId = params.roomId;
  try { callKeepAlive._room = params.roomId; callKeepAlive.start(params.title || ""); } catch(e) {}
  meetingState.micOn = params.micOn !== false;
  meetingState.camOn = params.camOn === true;
  meetingState.startTime = Date.now();
  // Freemium time limit removed — meetings are unlimited
  meetingState.peers = new Map();
  meetingState.participants = [];
  // Remember this meeting so a page REFRESH returns to it instead of the home
  // page (cleared on intentional leave). The server reconnect logic reuses the
  // same seat, so everyone else keeps the same tile.
  try { sessionStorage.setItem("meetRejoin", JSON.stringify({ roomId: params.roomId, title: params.title || "", name: params.name || "", password: params.password || "", micOn: meetingState.micOn, camOn: meetingState.camOn, ts: Date.now() })); } catch(e) {}
  // Keep the rejoin marker FRESH for the whole meeting (sliding window), so a
  // refresh still returns to the meeting even after it runs for hours
  try { if (window.__rejoinBump) clearInterval(window.__rejoinBump); window.__rejoinBump = setInterval(function() { try { var s = JSON.parse(sessionStorage.getItem("meetRejoin") || "null"); if (s && s.roomId === meetingState.roomId) { s.ts = Date.now(); sessionStorage.setItem("meetRejoin", JSON.stringify(s)); } } catch(e) {} }, 20000); } catch(e) {}

  // Get user media
  try {
    // ALWAYS request both video and audio so SDP has both m-lines
    // Then disable tracks that are off
    if (lobbyStream) { lobbyStream.getTracks().forEach(function(t) { t.stop(); }); lobbyStream = null; }
    meetingState.localStream = await navigator.mediaDevices.getUserMedia(mediaConstraints());
    // Apply initial state
    meetingState.localStream.getAudioTracks().forEach(t => t.enabled = meetingState.micOn);
    meetingState.localStream.getVideoTracks().forEach(t => t.enabled = meetingState.camOn);
    // Noise cancellation, echo cancellation and gain control are always on
    const at = meetingState.localStream.getAudioTracks()[0];
    if (at && at.applyConstraints) at.applyConstraints({ echoCancellation: true, noiseSuppression: true, autoGainControl: true }).catch(function() {});
    gateMicTrack(meetingState.localStream);
  } catch(e) {
    toast(i18n.t("allowCamera"));
    // Try with just audio (no video device available)
    try {
      meetingState.localStream = await navigator.mediaDevices.getUserMedia({ video: false, audio: audioConstraints() });
      meetingState.camOn = false;
      gateMicTrack(meetingState.localStream);
    } catch(e2) {
      toast(i18n.t("allowCamera"));
    }
  }

  // Display local video
  addVideoTile("local", params.name || (i18n.t("you")), true, meetingState.isHost);
  startQualityMonitor();
  // Start the local picture explicitly; some phones leave it paused until the camera is toggled
  const localVid = document.querySelector("#tile-local video");
  if (localVid) { localVid.play().catch(function() {}); setTimeout(function() { localVid.play().catch(function() {}); }, 800); }
  resetFeatures();
  applyHostUI();
  startDecorate();
  monitorSpeaking("tile-local", meetingState.localStream);

  // Connect WebSocket (auto-reconnects on network drop)
  openSocket(params);

  // Update controls
  updateControls();
  
  // Start ping
  startPing();
}


// ==================== Connection management ====================
function openSocket(params) {
  meetingState.params = params;
  const wsUrl = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/" + params.roomId +
    "?name=" + encodeURIComponent(params.name || "مهمان") +
    "&user_id=" + encodeURIComponent(currentUser?.id || "") +
    "&is_host=" + meetingState.isHost + "&token=" + encodeURIComponent(API.token || "") +
    "&pw=" + encodeURIComponent(params.password || "");
  const ws = new WebSocket(wsUrl);
  meetingState.ws = ws;

  ws.onopen = () => {
    meetingState.retry = 0;
    // Announce our real mic/cam state so other participants see the truth,
    // not just the server default (e.g. user toggled before joining)
    try { ws.send(JSON.stringify({ type: "mic-toggle", micOn: meetingState.micOn })); } catch(e) {}
    try { ws.send(JSON.stringify({ type: "cam-toggle", camOn: meetingState.camOn })); } catch(e) {}
  };
  ws.onmessage = async (event) => {
    try { await handleWsMessage(JSON.parse(event.data), params.name); } catch(e) { console.log("WS msg error:", e); }
  };
  ws.onclose = (ev) => {
    // Ignore closes caused by leaving the meeting or by a newer socket
    if (currentPage !== "meeting" || meetingState.ws !== ws) return;
    // 4001 "replaced": the same account joined from another tab/device and
    // took over this seat. Do NOT auto-reconnect - that would make the two
    // devices kick each other in an endless loop. Leave the meeting instead.
    if (ev && ev.code === 4001) {
      meetingState.peers.forEach(p => { if (p.pc) p.pc.close(); });
      meetingState.peers.clear();
      showMeetingOverlay();
      toast(i18n.lang === "fa"
        ? "حساب شما در مرورگر یا دستگاه دیگری وارد جلسه شد"
        : "Your account joined the meeting from another device");
      setTimeout(() => { if (currentPage === "meeting" && meetingState.ws === ws) leaveMeeting(); }, 2500);
      return;
    }
    meetingState.peers.forEach(p => { if (p.pc) p.pc.close(); });
    meetingState.peers.clear();
    showMeetingOverlay();
    const attempt = meetingState.retry || 0;
    meetingState.retry = attempt + 1;
    const delay = Math.min(10000, 1000 * Math.pow(2, attempt));
    toast(i18n.lang === "fa" ? "اتصال قطع شد، در حال اتصال مجدد..." : "Connection lost, reconnecting...");
    setTimeout(() => {
      if (currentPage === "meeting" && meetingState.ws === ws) openSocket(params);
    }, delay);
  };
  ws.onerror = () => { console.log("WebSocket error"); };
  // Best effort when the page unloads (refresh / tab close): send a SOFT leave
  // - the server holds the seat for 15s, so a refresh rejoins silently into the
  // same seat, while a real close is reported as "left" after 15s.
  if (!meetingState._pagehideBound) {
    meetingState._pagehideBound = true;
    window.addEventListener("pagehide", () => {
      try { if (meetingState.ws && meetingState.ws.readyState === 1) meetingState.ws.send(JSON.stringify({ type: "leave", soft: true })); } catch(e) {}
    });
  }
}

// Green ring on a tile while its audio level is above a small threshold
function monitorSpeaking(tileId, stream) {
  const VIC = '<div class="voice-ic"><svg viewBox="0 0 24 24" fill="#fff"><rect x="2.5" y="10" width="3.6" height="6" rx="1.8"/><rect x="10.2" y="5" width="3.6" height="14" rx="1.8"/><rect x="17.9" y="10" width="3.6" height="6" rx="1.8"/></svg></div>';
  try {
    const track = stream && stream.getAudioTracks()[0];
    if (!track) return;
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    // One shared AudioContext for all tiles - too many contexts cause audio glitches on mobile
    let ctx = meetingState._ac;
    if (!ctx || ctx.state === "closed") { try { ctx = new AC(); meetingState._ac = ctx; } catch(e) { return; } }
    if (ctx.state === "suspended") { try { ctx.resume(); } catch(e) {} }
    const analyser = ctx.createAnalyser();
    analyser.fftSize = 512;
    ctx.createMediaStreamSource(new MediaStream([track])).connect(analyser);
    const buf = new Uint8Array(analyser.fftSize);
    const timer = setInterval(() => {
      const el = document.getElementById(tileId);
      if (!el) { clearInterval(timer); try { analyser.disconnect(); } catch(e) {} return; }
      analyser.getByteTimeDomainData(buf);
      let sum = 0;
      for (let i = 0; i < buf.length; i++) { const x = (buf[i] - 128) / 128; sum += x * x; }
      const level = Math.sqrt(sum / buf.length);
      // Remember when a REMOTE voice is loud on this device - the mic gate uses
      // this to duck our outgoing audio and stop the speaker->mic echo loop
      if (tileId !== "tile-local" && level > 0.06) meetingState._remoteVoiceAt = Date.now();
      // small corner icon that moves with the voice volume + green ring
      if (!el.querySelector(".voice-ic")) el.insertAdjacentHTML("beforeend", VIC);
      el.style.boxShadow = level > 0.04 ? "0 0 0 3px #34a853" : "none";
      const lv = level > 0.04 ? Math.min(1, (level - 0.04) * 4) : 0;
      if (lv > 0) { el.classList.add("speaking"); el.style.setProperty("--lv", lv.toFixed(3)); }
      else { el.classList.remove("speaking"); el.style.setProperty("--lv", "0"); }
      if (level > 0.04) {
        const now = Date.now();
        if (meetingState.lastSpeaker === tileId) meetingState.lastSpeakerAt = now;
        else if (now - (meetingState.lastSpeakerAt || 0) > 1500) { meetingState.lastSpeaker = tileId; meetingState.lastSpeakerAt = now; updateMainTile(); }
      }
    }, 150);
  } catch(e) { console.log("speaking monitor:", e.message); }
}

function clearRemoteTiles() {
  document.querySelectorAll('.video-tile[id^="tile-"]').forEach(t => {
    if (t.id !== "tile-local") t.remove();
  });
}

// Speaker: mute / unmute everyone else on this device
let speakerHintShown = false;
function toggleSpeaker() {
  meetingState.speakerOn = !meetingState.speakerOn;
  document.querySelectorAll("#videoGrid video").forEach(v => {
    if (v.srcObject !== meetingState.localStream) v.muted = !meetingState.speakerOn;
  });
  const btn = document.getElementById("ctrlSpeaker");
  if (btn) {
    btn.className = "tg-circle " + (meetingState.speakerOn ? "on-blue" : "off");
    btn.innerHTML = meetingState.speakerOn ? SVG.speaker : SVG.speakerOff;
  }
  if (meetingState.ws && meetingState.ws.readyState === 1) {
    meetingState.ws.send(JSON.stringify({ type: "speaker-toggle", speakerOn: meetingState.speakerOn }));
  }
  if (meetingState.speakerOn && !speakerHintShown) {
    speakerHintShown = true;
    toast(i18n.lang === "fa" ? "برای جلوگیری از پیچیدن صدا، هدفون استفاده کنید" : "Use headphones to avoid echo");
  }
  refreshBadges("local");
}

// Small warning icons on a tile: mic off / speaker off (visible to everyone)
function badgeIcon(svg) {
  return '<span style="display:inline-flex;width:14px;height:14px;margin-inline-start:4px;color:#ff6b6b">' +
    svg.replace(/width="\d+"/, "").replace(/height="\d+"/, "") + '</span>';
}

function refreshBadges(guestId) {
  const tile = document.getElementById(guestId === "local" ? "tile-local" : "tile-" + guestId);
  if (!tile) return;
  const tag = tile.querySelector(".name-tag");
  if (!tag) return;
  const p = guestId === "local"
    ? { micOn: meetingState.micOn, speakerOn: meetingState.speakerOn }
    : (meetingState.participants.find(x => x.guestId === guestId) || {});
  const nameEl = tag.querySelector("span");
  let badges = "";
  if (p.micOn === false) badges += badgeIcon(SVG.micOff);
  if (p.speakerOn === false) badges += badgeIcon(SVG.speakerOff);
  tag.innerHTML = (nameEl ? nameEl.outerHTML : "") + badges;
}

function updateParticipantSpeaker(guestId, on) {
  const p = meetingState.participants.find(x => x.guestId === guestId);
  if (p) p.speakerOn = !!on;
  refreshBadges(guestId);
  const who = p ? p.name : "";
  toast((who ? who + ": " : "") + (on
    ? (i18n.lang === "fa" ? "بلندگو روشن شد" : "speaker is on")
    : (i18n.lang === "fa" ? "بلندگو بسته است" : "speaker is off")));
  renderParticipantList();
}

function showWaitingOverlay(show) {
  let el = document.getElementById("waitOverlay");
  if (!show) { if (el) el.remove(); return; }
  if (el) return;
  el = document.createElement("div");
  el.id = "waitOverlay";
  el.style.cssText = "position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;z-index:100;color:#fff;font-size:18px";
  el.textContent = i18n.lang === "fa" ? "در انتظار تأیید میزبان..." : "Waiting for host approval...";
  document.body.appendChild(el);
}

function sendWs(obj) {
  if (meetingState.ws && meetingState.ws.readyState === 1) meetingState.ws.send(JSON.stringify(obj));
}

function showJoinRequest(msg) {
  let box = document.getElementById("joinReqs");
  if (!box) {
    box = document.createElement("div");
    box.id = "joinReqs";
    box.style.cssText = "position:fixed;top:64px;left:50%;transform:translateX(-50%);display:flex;flex-direction:column;gap:8px;z-index:101;width:min(92vw,360px)";
    document.body.appendChild(box);
  }
  const card = document.createElement("div");
  card.style.cssText = "background:#1f2a33;color:#fff;padding:12px 14px;border-radius:14px;display:flex;gap:10px;align-items:center;justify-content:space-between;box-shadow:0 6px 20px rgba(0,0,0,.35);direction:rtl";
  const label = document.createElement("span");
  label.textContent = msg.name + (i18n.lang === "fa" ? " می‌خواهد بپیوندد" : " wants to join");
  const btns = document.createElement("div");
  btns.style.cssText = "display:flex;gap:6px";
  const ok = document.createElement("button");
  ok.textContent = i18n.lang === "fa" ? "تأیید" : "Admit";
  ok.style.cssText = "border:0;border-radius:8px;padding:6px 12px;color:#fff;background:#3390ec;cursor:pointer";
  const no = document.createElement("button");
  no.textContent = i18n.lang === "fa" ? "رد" : "Deny";
  no.style.cssText = "border:0;border-radius:8px;padding:6px 12px;color:#fff;background:#e53935;cursor:pointer";
  ok.onclick = () => { sendWs({ type: "admit", requestId: msg.requestId }); card.remove(); };
  no.onclick = () => { sendWs({ type: "deny", requestId: msg.requestId }); card.remove(); };
  btns.append(ok, no);
  card.append(label, btns);
  box.appendChild(card);
}

async function handleWsMessage(msg, myName) {
  switch(msg.type) {
    case "room-full":
      toast(i18n.lang === "fa" ? "ظرفیت جلسه (۱۰ نفر) تکمیل است" : "Meeting is full (10 people)");
      navigate("home");
      break;

    case "present":
      applyPresent(msg.present);
      break;

    case "present-ctl":
      applyPresentCtl(msg);
      break;

    case "room-state":
      hideMeetingOverlay();
      showWaitingOverlay(false);
      if (msg.present) setTimeout(function() { applyPresent(msg.present); }, 400);
      clearRemoteTiles();
      meetingState.sessionId = msg.sessionId;
      meetingState.participants = msg.participants || [];
      if (msg.isHost) { meetingState.isHost = true; applyHostUI(); }
      meetingState.participants.forEach(function(p) { if (p.handUp) meetingState.hands[p.guestId] = true; });
      if (msg.locked) onLockState(true, true);
      if (msg.recording) onRecording(true, true);
      wbLoad(msg.wb);
      if (msg.chatHistory) {
        msg.chatHistory.forEach(m => {
          if (m.fileUrl || m.fileData || m.hasFile) addChatMessage(m.name, m.text, m.created_at, false, m.fileUrl || m.fileData, m.fileType);
          else addChatMessage(m.name, m.text, m.created_at);
        });
      }
      updateParticipantCount();
      renderParticipantList();
      // Wait a bit for local stream to be ready, then connect to peers
      setTimeout(async () => {
        for (const p of meetingState.participants) {
          if (!meetingState.peers.has(p.guestId)) {
            console.log("Connecting to existing peer:", p.guestId, p.name);
            await createPeerConnection(p.guestId, p.name, true);
          }
        }
      }, 500);
      break;

    case "user-joined": {
      // Reconnect of a user we still have (grace period kept the seat)
      const exP = meetingState.participants.find(p => p.guestId === msg.guestId);
      if (exP) {
        exP.name = msg.name; exP.isHost = msg.isHost;
        hideTileConnecting(msg.guestId);
        const oldPeer = meetingState.peers.get(msg.guestId);
        if (oldPeer) { try { oldPeer.pc.close(); } catch(e) {} meetingState.peers.delete(msg.guestId); }
        updateParticipantCount();
        renderParticipantList();
        toast(msg.name + (i18n.lang==="fa"?" دوباره متصل شد":" reconnected"));
        break; // the rejoining client sends fresh offers
      }
      // New user joined - they will send us an offer
      // Heal stale duplicates: if this account is somehow already in the list
      // under an old guestId, drop the old entry first.
      const dup = meetingState.participants.find(p => p.userId && msg.userId && p.userId === msg.userId);
      if (dup) {
        meetingState.participants = meetingState.participants.filter(p => p !== dup);
        const t0 = document.getElementById("tile-" + dup.guestId);
        if (t0) t0.remove();
        const dp = meetingState.peers.get(dup.guestId);
        if (dp) { try { dp.pc.close(); } catch(e) {} meetingState.peers.delete(dup.guestId); }
      }
      meetingState.participants.push({ guestId: msg.guestId, name: msg.name, userId: msg.userId, isHost: msg.isHost, micOn: true, camOn: false });
      addVideoTile(msg.guestId, msg.name, false, msg.isHost);
      updateParticipantCount();
      renderParticipantList();
      toast(msg.name + (i18n.lang==="fa"?" پیوست":" joined"));
      break;
    }

    case "user-disconnected":
      // A participant lost their network - keep the tile, show "connecting..."
      showTileConnecting(msg.guestId);
      break;

    case "host-audio":
      // Host turned our microphone ON or OFF
      meetingState.micOn = !!msg.on;
      if (meetingState.localStream) meetingState.localStream.getAudioTracks().forEach(t => { t.enabled = meetingState.micOn; });
      updateControls();
      toast(msg.on ? T("میزبان میکروفون شما را روشن کرد", "The host unmuted you") : T("میزبان میکروفون شما را بست", "The host muted you"));
      break;

    case "host-video":
      // Host turned our camera ON or OFF
      meetingState.camOn = !!msg.on;
      if (meetingState.localStream) meetingState.localStream.getVideoTracks().forEach(t => { t.enabled = meetingState.camOn; });
      updateControls();
      toast(msg.on ? T("میزبان دوربین شما را روشن کرد", "The host turned your camera on") : T("میزبان دوربین شما را بست", "The host turned your camera off"));
      break;

    case "participant-media":
      updateParticipantMic(msg.guestId, msg.micOn);
      updateParticipantCam(msg.guestId, msg.camOn);
      break;

    case "user-left":
      hideTileConnecting(msg.guestId);
      removeVideoTile(msg.guestId);
      meetingState.participants = meetingState.participants.filter(p => p.guestId !== msg.guestId);
      const peer = meetingState.peers.get(msg.guestId);
      if (peer) { peer.pc.close(); meetingState.peers.delete(msg.guestId); }
      if (msg.left && msg.name) toast(msg.name + (i18n.lang==="fa" ? " جلسه را ترک کرد" : " left the meeting"));
      updateParticipantCount();
      renderParticipantList();
      break;

    case "participant-count":
      document.getElementById("meetCount").textContent = msg.count + " " + (i18n.lang==="fa"?"نفر":"participants");
      break;

    case "pong":
      const ping = Date.now() - pingSent;
      const timerEl = document.getElementById("mhCenter");
      if (timerEl) {
        // Antenna signal bars in the header center
        let pingEl = document.getElementById("pingDisplay");
        if (!pingEl) {
          pingEl = document.createElement("span");
          pingEl.id = "pingDisplay";
          pingEl.style.cssText = "margin-right:12px;font-size:12px;color:#34a853";
          timerEl.appendChild(pingEl);
        }
        // Antenna-style signal bars instead of the numeric ping
        const level = ping < 100 ? 4 : ping < 200 ? 3 : ping < 350 ? 2 : 1;
        const color = level >= 3 ? "#34a853" : level === 2 ? "#fbbc04" : "#ea4335";
        let bars = "";
        for (let bi = 1; bi <= 4; bi++) {
          const bh = 3 + bi * 3;
          bars += '<span style="display:inline-block;width:3px;height:' + bh + 'px;border-radius:1px;margin-left:1px;background:' + (bi <= level ? color : "rgba(128,128,128,.35)") + '"></span>';
        }
        pingEl.innerHTML = '<span title="کیفیت شبکه - تأخیر: ' + ping + 'ms" style="display:inline-flex;align-items:flex-end;height:15px;vertical-align:-2px">' + bars + '</span>';
      }
      break;

    case "offer":
      await handleOffer(msg);
      break;

    case "answer":
      await handleAnswer(msg);
      break;

    case "ice-candidate":
      await handleIceCandidate(msg);
      break;

    case "chat": {
      const mine = !!msg.guestId && msg.guestId === meetingState.sessionId;
      const isFile = !!(msg.fileUrl || msg.fileData);
      if (isFile) addChatMessage(mine ? (currentUser?.name || "من") : msg.name, msg.text || msg.fileName, msg.created_at, mine, msg.fileUrl || msg.fileData, msg.fileType);
      else addChatMessage(mine ? (currentUser?.name || "من") : msg.name, msg.text, msg.created_at, mine);
      if (!mine) {
        const panel = document.getElementById("chatPanel");
        const open = panel && panel.classList.contains("open");
        if (!open) {
          setChatUnread(chatUnread + 1);
          const preview = isFile ? (msg.fileName || "📎") : String(msg.text || "");
          toast(msg.name + ": " + preview.slice(0, 60));
          if (document.hidden && "Notification" in window && Notification.permission === "granted") {
            try { callKeepAlive.incoming(msg.name, preview.slice(0, 120)); } catch(e) {}
          }
        }
        if (false) {
          const box = document.getElementById("chatMessages");
          const bub = box && box.lastElementChild;
          translateIncoming(msg.text).then(function(tr) {
            if (tr && bub) {
              const d = document.createElement("div");
              d.style.cssText = "margin-top:4px;font-size:12px;opacity:.85;border-top:1px solid rgba(255,255,255,.2);padding-top:4px";
              d.textContent = tr;
              bub.appendChild(d);
            }
          });
        }
      }
      break;
    }

    case "reaction":
      showReaction(msg.emoji, msg.name);
      break;

    case "mic-toggle":
      updateParticipantMic(msg.guestId, msg.micOn);
      break;

    case "speaker-toggle":
      updateParticipantSpeaker(msg.guestId, msg.speakerOn);
      break;

    case "cam-toggle":
      updateParticipantCam(msg.guestId, msg.camOn);
      break;

    case "screen-share":
      updateScreenShare(msg.guestId, msg.sharing);
      break;

    case "room-ended":
      toast(i18n.t("ended"));
      leaveMeeting();
      break;

    case "waiting":
      showWaitingOverlay(true);
      break;

    case "admitted":
      showWaitingOverlay(false);
      toast(i18n.lang === "fa" ? "میزبان شما را پذیرفت" : "Admitted by host");
      break;

    case "denied":
      showWaitingOverlay(false);
      toast(i18n.lang === "fa" ? "ورود شما توسط میزبان رد شد" : "Your request was declined");
      leaveMeeting();
      break;

    case "join-request":
      try { callKeepAlive.incoming(msg.name || "کاربر", "می‌خواهد به جلسه بپیوندد"); } catch(e) {}
      showJoinRequest(msg);
      break;

    case "poll":
      renderPoll(msg.poll);
      break;

    case "poll-ended":
      if (currentPoll && currentPoll.id === msg.pollId) { currentPoll = null; const pb = document.getElementById("pollBox"); if (pb) pb.remove(); }
      break;

    case "meeting-ended":
      toast(i18n.lang === "fa" ? "میزبان جلسه را پایان داد" : "The host ended the meeting");
      leaveMeeting();
      break;

    case "hand": onHand(msg); break;
    case "caption":
      if (cap.on) capShow(msg.name, msg.text);
      if (cap.on && capTranslateOn && msg.final && msg.text) {
        translateIncoming(msg.text).then(function(tr) { if (tr) capShow(msg.name + " ↔", tr); });
      }
      break;
    case "wb":
      (msg.segs || []).forEach(function(s) { wb.segs.push(s); if (wb.open) wbDraw(s); });
      break;
    case "wb-clear": wb.segs = []; wbRedraw(); break;
    case "wb-open": toast(msg.name + T(" تخته سفید را باز کرد", " opened the whiteboard")); wbOpen(false); break;
    case "force-mute":
      if (meetingState.micOn) { toggleMic(); toast(T("میزبان میکروفون شما را بست", "The host muted you")); }
      break;
    case "lock-state": onLockState(!!msg.locked); break;
    case "recording": onRecording(!!msg.on); break;
    case "room-locked":
      toast(T("این جلسه قفل است و ورود جدید ممکن نیست", "This meeting is locked"));
      leaveMeeting();
      break;

    case "kicked":
      toast(i18n.t("kicked"));
      leaveMeeting();
      break;
  }
}

// ==================== WebRTC ====================
// Checks that our camera and mic are really being sent to this peer after connecting.
// If nothing is sent, re-attach the local tracks to the existing transceivers and renegotiate.
async function ensureOutgoingMedia(peer) {
  const pc = peer.pc;
  await new Promise(r => setTimeout(r, 4000));
  if (pc.connectionState !== "connected" || !meetingState.localStream) return;
  let sentBytes = 0;
  try {
    const stats = await pc.getStats();
    stats.forEach(st => { if (st.type === "outbound-rtp" && !st.isRemote) sentBytes += st.bytesSent || 0; });
  } catch(e) { return; }
  console.log("Outgoing media bytes to", peer.guestId, ":", sentBytes);
  if (sentBytes > 0) return;

  console.log("No outgoing media detected, re-attaching local tracks to", peer.guestId);
  for (const t of pc.getTransceivers()) {
    const kind = t.receiver && t.receiver.track ? t.receiver.track.kind : null;
    const local = meetingState.localStream.getTracks().find(x => x.kind === kind);
    if (!local) continue;
    try {
      await t.sender.replaceTrack(local);
      t.direction = "sendrecv";
    } catch(e) { console.log("replaceTrack failed:", e.message); }
  }
  try {
    const offer = await pc.createOffer();
    offer.sdp = boostSdp(offer.sdp); await pc.setLocalDescription(offer);
    await waitForIceGathering(pc, 500);
    meetingState.ws.send(JSON.stringify({
      type: "offer",
      targetId: peer.guestId,
      offer: { type: pc.localDescription.type, sdp: pc.localDescription.sdp }
    }));
  } catch(e) { console.log("renegotiation failed:", e.message); }
}

// Keep the media stream stable and sharp: audio gets a healthy 64 kbps Opus
// budget, video is capped at 2.5 Mbps so a weak link degrades gently instead of
// collapsing the picture, and the encoder balances resolution vs framerate.
function applySenderQuality(pc) {
  try {
    (pc.getSenders() || []).forEach(function(s) {
      if (!s || !s.track) return;
      try {
        const p = s.getParameters();
        if (!p.encodings || !p.encodings.length) p.encodings = [{}];
        if (s.track.kind === "audio") p.encodings[0].maxBitrate = 40000;
        else { p.encodings[0].maxBitrate = 2500000; p.degradationPreference = "balanced"; }
        s.setParameters(p).catch(function() {});
      } catch(e) {}
    });
  } catch(e) {}
}

// Prefer hardware codecs: phones encode/decode H.264 in hardware, while VP9/AV1
// run on the CPU - software encoding is exactly what makes the picture soft and
// the video lag on mobile. Order: H264, VP8, then everything else.
function preferHardwareVideo(pc) {
  try {
    if (!window.RTCRtpSender || !RTCRtpSender.getCapabilities) return;
    const caps = RTCRtpSender.getCapabilities("video");
    if (!caps || !caps.codecs || !caps.codecs.length) return;
    const rank = function(c) {
      const m = (c.mimeType || "").toLowerCase();
      if (m === "video/h264") return 0;
      if (m === "video/vp8") return 1;
      if (m === "video/vp9") return 2;
      return 3;
    };
    const ordered = caps.codecs.slice().sort(function(a, b) { return rank(a) - rank(b); });
    pc.getTransceivers().forEach(function(t) {
      if (t.sender && t.sender.track && t.sender.track.kind === "video" && typeof t.setCodecPreferences === "function") {
        try { t.setCodecPreferences(ordered); } catch(e) {}
      }
    });
  } catch(e) {}
}

async function createPeerConnection(guestId, name, isInitiator) {
  if (meetingState.peers.has(guestId)) {
    console.log("Peer already exists:", guestId);
    return;
  }

  // Fetch TURN/STUN config from the worker (cached)
  const config = await getRtcConfig();
  console.log("Using RTC config for", guestId, "- servers:", config.iceServers.length);

  const pc = new RTCPeerConnection(config);
  const peer = { pc, guestId, name, state: "new", remoteSet: false, pendingIce: [], restartCount: 0 };
  
  console.log("Creating PeerConnection for", guestId, name, "initiator:", isInitiator);

  // Add our camera and microphone with addTrack(). Do not use addTransceiver(track) here:
  // Chromium does not bind transceivers created that way to the m-lines of an incoming
  // offer, so the side that answers sent nothing ("recvonly") and its picture stayed black.
  // A kind we do not have is pre-added only by the initiator, so its offer still carries
  // both m-lines; on the answering side the remote offer creates the transceiver.
  if (meetingState.localStream) {
    const audioTracks = meetingState.localStream.getAudioTracks();
    const videoTracks = meetingState.localStream.getVideoTracks();
    // Audio
    if (audioTracks.length > 0) {
      pc.addTrack(audioTracks[0], meetingState.localStream);
    } else if (isInitiator) {
      pc.addTransceiver("audio", { direction: "recvonly" });
    }
    // Video
    if (videoTracks.length > 0) {
      pc.addTrack(videoTracks[0], meetingState.localStream);
    } else if (isInitiator) {
      pc.addTransceiver("video", { direction: "recvonly" });
    }
    // Add any additional tracks (e.g., screen share)
    const allTracks = [...audioTracks, ...videoTracks];
    meetingState.localStream.getTracks().forEach(track => {
      if (!allTracks.includes(track)) {
        pc.addTrack(track, meetingState.localStream);
      }
    });
  } else if (isInitiator) {
    // No camera/mic available: still receive the other side's media
    pc.addTransceiver("audio", { direction: "recvonly" });
    pc.addTransceiver("video", { direction: "recvonly" });
  }
  applySenderQuality(pc);
  preferHardwareVideo(pc);

  // If we are sharing our screen right now, send it to the newcomer as well
  if (meetingState.screenStream) {
    const st = meetingState.screenStream.getVideoTracks()[0];
    const vs = videoSenderOf(pc);
    if (st && vs) vs.replaceTrack(st).catch(function() {});
    setTimeout(function() { sendWs({ type: "screen-share", sharing: true }); }, 1500);
  }

  // Handle remote stream - attach each track as it arrives
  pc.ontrack = (event) => {
    console.log("★ ontrack fired! track:", event.track.kind, "from:", guestId, "streams:", event.streams.length);
    try { event.receiver.playoutDelayHint = 0; } catch(e) {}
    try { event.receiver.jitterBufferTarget = event.track.kind === "audio" ? 60 : 0; } catch(e) {}
    const stream = event.streams[0] || new MediaStream([event.track]);
    remoteStreams.set(guestId, stream);
    // Stash stream on peer so we can reattach if tile is rebuilt
    peer.remoteStream = stream;
    recAddStream(stream);
    
    // Ensure tile exists
    let tile = document.getElementById("tile-" + guestId);
    if (!tile) {
      const p = meetingState.participants.find(p => p.guestId === guestId);
      addVideoTile(guestId, p ? p.name : name, false, p ? p.isHost : false);
      tile = document.getElementById("tile-" + guestId);
    }
    
    if (tile && event.track.kind === "audio") monitorSpeaking("tile-" + guestId, stream);
    if (tile) {
      tile.classList.remove("no-cam");
      // Find or create video element
      let video = tile.querySelector("video");
      if (!video) {
        video = document.createElement("video");
        video.autoplay = true;
        video.playsInline = true;
        video.muted = !meetingState.speakerOn;
        video.style.cssText = "width:100%;height:100%;object-fit:cover;";
        // Keep name-tag
        const nameTag = tile.querySelector(".name-tag");
        tile.innerHTML = "";
        tile.appendChild(video);
        if (nameTag) tile.appendChild(nameTag);
      }
      // Audio and video arrive as two ontrack events. Assigning srcObject again restarts the
      // element and cancels a play() that is still pending, so only assign a different stream.
      if (video.srcObject !== stream) video.srcObject = stream;
      // Start playback; sound is only given up if the browser really blocks unmuted autoplay
      const tryPlay = () => {
        video.play().then(() => {
          console.log("  Video playing for", guestId);
        }).catch(e => {
          console.log("  Video play error:", e && e.name ? e.name : e);
          if (e && e.name === "NotAllowedError") {
            // Autoplay with sound is blocked on this device: play without sound
            video.muted = true;
            video.play().catch(function() {});
          }
        });
      };
      tryPlay();
      // Retry once after a tick (sometimes srcObject isn't ready immediately)
      setTimeout(tryPlay, 200);
    }
  };

  // ICE candidates - send to peer via WebSocket signaling
  pc.onicecandidate = (event) => {
    if (event.candidate) {
      meetingState.ws.send(JSON.stringify({
        type: "ice-candidate",
        targetId: guestId,
        candidate: event.candidate.toJSON ? event.candidate.toJSON() : {
          candidate: event.candidate.candidate,
          sdpMid: event.candidate.sdpMid,
          sdpMLineIndex: event.candidate.sdpMLineIndex
        }
      }));
    } else {
      // End-of-candidates - ICE gathering complete
      console.log("ICE gathering complete for", guestId);
    }
  };

  // Connection state tracking with visible status + auto-restart
  pc.oniceconnectionstatechange = () => {
    console.log("ICE (" + guestId + "):", pc.iceConnectionState);
    updateConnectionStatus(guestId, pc.iceConnectionState);
    if (pc.iceConnectionState === "failed") {
      peer.restartCount = (peer.restartCount || 0) + 1;
      console.log("ICE failed, restart #" + peer.restartCount);
      if (peer.restartCount <= 3) {
        // Auto-restart ICE with backoff
        setTimeout(() => {
          try { pc.restartIce(); } catch(e) { console.log("restartIce error:", e); }
        }, peer.restartCount * 1000);
      } else {
        // Give up auto-restart; show a manual button
        toast(i18n.lang === "fa" ? "اتصال تصویر ناموفق - دکمه «اتصال مجدد» را بزنید" : "Video connection failed - press Reconnect");
        showReconnectButton();
      }
    }
  };
  
  pc.onconnectionstatechange = () => {
    console.log("Conn (" + guestId + "):", pc.connectionState);
    if (pc.connectionState === "connected") { tuneMedia(pc); ensureOutgoingMedia(peer); }
    if (pc.connectionState === "failed") {
      // Already handled by iceconnectionstatechange, but log
      console.log("Peer connection failed for", guestId);
    }
  };

  meetingState.peers.set(guestId, peer);
  if (meetingState.earlyIce && meetingState.earlyIce[guestId]) {
    meetingState.earlyIce[guestId].forEach(function(c) {
      try { peer.pendingIce.push(new RTCIceCandidate({ candidate: c.candidate || "", sdpMid: c.sdpMid || null, sdpMLineIndex: c.sdpMLineIndex !== undefined ? c.sdpMLineIndex : null })); } catch(e) {}
    });
    delete meetingState.earlyIce[guestId];
  }

  // If initiator, create and send offer
  if (isInitiator) {
    try {
      console.log("Creating offer for", guestId);
      const offer = await pc.createOffer();
      offer.sdp = boostSdp(offer.sdp); await pc.setLocalDescription(offer);
      // Wait for ICE gathering to complete (or timeout after 2s) before sending
      // This is "ICE trickle = false" mode - more reliable on flaky networks
      await waitForIceGathering(pc, 500);
      console.log("Sending offer to", guestId, "(SDP length:", pc.localDescription.sdp.length, ")");
      meetingState.ws.send(JSON.stringify({
        type: "offer",
        targetId: guestId,
        offer: { type: pc.localDescription.type, sdp: pc.localDescription.sdp }
      }));
    } catch(e) {
      console.log("Offer error:", e);
    }
  }
}

// Wait for ICE gathering to complete (trickle=false mode for reliability)
function waitForIceGathering(pc, timeoutMs) {
  return new Promise(resolve => {
    if (pc.iceGatheringState === "complete") { resolve(); return; }
    let timer = null;
    const check = () => {
      if (pc.iceGatheringState === "complete") {
        if (timer) clearTimeout(timer);
        pc.removeEventListener("icegatheringstatechange", check);
        resolve();
      }
    };
    pc.addEventListener("icegatheringstatechange", check);
    timer = setTimeout(() => {
      pc.removeEventListener("icegatheringstatechange", check);
      resolve(); // timeout - send what we have
    }, timeoutMs);
  });
}

// Manual ICE restart - re-creates the offer with iceRestart: true
async function manualReconnect() {
  console.log("Manual reconnect triggered");
  toast(i18n.lang === "fa" ? "در حال اتصال مجدد..." : "Reconnecting...");
  let reconnected = 0;
  for (const [guestId, peer] of meetingState.peers) {
    try {
      peer.restartCount = 0;
      const pc = peer.pc;
      // Force ICE restart by creating a new offer with iceRestart
      const offer = await pc.createOffer({ iceRestart: true });
      offer.sdp = boostSdp(offer.sdp); await pc.setLocalDescription(offer);
      await waitForIceGathering(pc, 500);
      meetingState.ws.send(JSON.stringify({
        type: "offer",
        targetId: guestId,
        offer: { type: pc.localDescription.type, sdp: pc.localDescription.sdp }
      }));
      reconnected++;
    } catch(e) {
      console.log("Reconnect error for", guestId, e);
    }
  }
  if (reconnected === 0) {
    toast(i18n.lang === "fa" ? "هیچ همتای فعالی برای اتصال مجدد یافت نشد" : "No active peers to reconnect");
  }
}

// Floating "Reconnect" button shown when ICE keeps failing
function showReconnectButton() {
  if (document.getElementById("reconnectBtn")) return;
  const btn = document.createElement("button");
  btn.id = "reconnectBtn";
  btn.innerHTML = '<span style="display:inline-flex;width:16px;height:16px">' + SVG.refresh + '</span><span style="margin-inline-start:6px">' + (i18n.lang === "fa" ? "اتصال مجدد تصویر" : "Reconnect Video") + '</span>';
  btn.style.cssText = "position:fixed;bottom:90px;left:50%;transform:translateX(-50%);z-index:200;background:#1a73e8;color:#fff;border:none;padding:10px 18px;border-radius:24px;font-size:14px;font-weight:600;box-shadow:0 4px 12px rgba(0,0,0,.3);cursor:pointer";
  btn.onclick = () => {
    btn.remove();
    manualReconnect();
  };
  document.body.appendChild(btn);
}

async function markRemoteSet(peer) {
  peer.remoteSet = true;
  const queued = peer.pendingIce || [];
  peer.pendingIce = [];
  for (const c of queued) {
    try { await peer.pc.addIceCandidate(c); } catch(e) { console.log("ICE flush error:", e.message); }
  }
}

// After a remote offer has been applied, put our camera and microphone on the transceivers
// that the offer's m-lines are bound to, so our first answer is "sendrecv" and the picture
// and sound of this side reach the other one right away.
function attachLocalTracks(pc) {
  const local = meetingState.localStream ? meetingState.localStream.getTracks() : [];
  const screen = meetingState.screenStream ? meetingState.screenStream.getVideoTracks() : [];
  const bound = pc.getTransceivers().filter(t => t.mid !== null && !t.stopped);
  const used = new Set();
  for (const t of bound) if (t.sender.track) used.add(t.sender.track);
  const moved = [];
  for (const t of bound) {
    // Only an m-line the other side wants to receive, on a transceiver that sends nothing yet
    if (t.sender.track || t.direction === "inactive" || t.direction === "stopped") continue;
    const kind = t.receiver.track ? t.receiver.track.kind : "";
    const track = kind === "video" && screen.length ? screen[0] : (local.find(x => x.kind === kind) || null);
    if (!track || used.has(track)) continue;
    try {
      t.sender.replaceTrack(track).catch(function() {});
      t.direction = "sendrecv";
      used.add(track);
      moved.push(track);
    } catch(e) { console.log("attach track failed:", e.message); }
  }
  // A transceiver that no m-line was bound to must not keep the same track for a later offer
  for (const t of pc.getTransceivers()) {
    if (t.mid === null && !t.stopped && t.sender.track && moved.includes(t.sender.track)) {
      try { t.sender.replaceTrack(null).catch(function() {}); t.stop(); } catch(e) {}
    }
  }
}

async function handleOffer(msg) {
  const fromId = msg.fromId;
  console.log("Received offer from", fromId, msg.fromName);
  let peer = meetingState.peers.get(fromId);
  if (!peer) {
    // Create peer connection as receiver (not initiator)
    await createPeerConnection(fromId, msg.fromName || "کاربر", false);
    peer = meetingState.peers.get(fromId);
  }
  if (!peer) { console.log("Failed to create peer for offer"); return; }
  
  try {
    const offer = msg.offer.sdp ? msg.offer : new RTCSessionDescription(msg.offer);
    await peer.pc.setRemoteDescription(offer);
    attachLocalTracks(peer.pc);
    await markRemoteSet(peer);
    console.log("Remote description set, creating answer");
    const answer = await peer.pc.createAnswer();
    answer.sdp = boostSdp(answer.sdp); await peer.pc.setLocalDescription(answer);
    // Wait for ICE gathering so the answer includes all candidates
    await waitForIceGathering(peer.pc, 250);
    console.log("Sending answer to", fromId, "(SDP length:", peer.pc.localDescription.sdp.length, ")");
    meetingState.ws.send(JSON.stringify({
      type: "answer",
      targetId: fromId,
      answer: { type: peer.pc.localDescription.type, sdp: peer.pc.localDescription.sdp }
    }));
  } catch(e) {
    console.log("Offer handling error:", e);
  }
}

async function handleAnswer(msg) {
  console.log("Received answer from", msg.fromId);
  const peer = meetingState.peers.get(msg.fromId);
  if (peer) {
    try {
      const answer = msg.answer.sdp ? msg.answer : new RTCSessionDescription(msg.answer);
      await peer.pc.setRemoteDescription(answer);
      await markRemoteSet(peer);
      console.log("Answer set successfully");
    } catch(e) {
      console.log("Answer error:", e);
    }
  } else {
    console.log("Peer not found for answer:", msg.fromId);
  }
}

async function handleIceCandidate(msg) {
  const peer = meetingState.peers.get(msg.fromId);
  if (!peer) {
    meetingState.earlyIce = meetingState.earlyIce || {};
    (meetingState.earlyIce[msg.fromId] = meetingState.earlyIce[msg.fromId] || []).push(msg.candidate);
    return;
  }
  if (peer) {
    try {
      const c = msg.candidate;
      const candidate = new RTCIceCandidate({
        candidate: c.candidate || "",
        sdpMid: c.sdpMid || null,
        sdpMLineIndex: c.sdpMLineIndex !== undefined ? c.sdpMLineIndex : null
      });
      if (!peer.remoteSet) peer.pendingIce.push(candidate);
      else await peer.pc.addIceCandidate(candidate);
    } catch(e) {
      console.log("ICE candidate error (expected during renegotiation):", e.message);
    }
  }
}

// ==================== Video Tiles ====================
function addVideoTile(id, name, isLocal, isHost) {
  const grid = document.getElementById("videoGrid");
  const tile = document.createElement("div");
  tile.className = "video-tile";
  tile.id = "tile-" + id;
  if (isLocal) {
    if (meetingState.localStream && meetingState.camOn) {
      const video = document.createElement("video");
      video.srcObject = meetingState.localStream;
      video.autoplay = true; video.muted = true; video.playsInline = true;
      video.style.width = "100%"; video.style.height = "100%"; video.style.objectFit = "cover"; video.style.transform = "scaleX(-1)";
      tile.appendChild(video);
    } else {
      tile.className = "video-tile no-cam";
      tile.innerHTML = '<div class="avatar">' + esc(name.charAt(0).toUpperCase()) + '</div>';
    }
  }
  const tag = document.createElement("div");
  tag.className = "name-tag";
  tag.innerHTML = '<span>' + esc(name) + (isLocal ? ' (' + i18n.t("you") + ')' : '') + '</span>' +
    (isHost ? '<span class="host-badge">' + i18n.t("host") + '</span>' : '');
  tile.appendChild(tag);
  if (isHost && !isLocal) {
    const badge = document.createElement("div");
    badge.className = "host-badge";
    badge.textContent = i18n.t("host");
    tile.appendChild(badge);
  }
  tile.addEventListener("click", function() { toggleTileFull(tile); });
  grid.appendChild(tile);
  grid.setAttribute("data-count", grid.children.length);
}

// Click a participant's picture to see it full screen; click again (or Esc) to go back
function toggleTileFull(tile) {
  const wasOn = tile.getAttribute("data-full") === "1";
  document.querySelectorAll('.video-tile[data-full="1"]').forEach(function(t) { t.removeAttribute("data-full"); });
  if (document.fullscreenElement) { try { document.exitFullscreen(); } catch(e) {} }
  if (wasOn) return;
  tile.setAttribute("data-full", "1");
  try { if (tile.requestFullscreen) tile.requestFullscreen().catch(function() {}); } catch(e) {}
}
document.addEventListener("fullscreenchange", function() {
  if (!document.fullscreenElement) document.querySelectorAll('.video-tile[data-full="1"]').forEach(function(t) { t.removeAttribute("data-full"); });
});

function removeVideoTile(id) {
  const tile = document.getElementById("tile-" + id);
  if (tile) tile.remove();
  const grid = document.getElementById("videoGrid");
  grid.setAttribute("data-count", grid.children.length);
}

// ==================== Controls ====================
function toggleMic() {
  meetingState.micOn = !meetingState.micOn;
  if (meetingState.localStream) {
    meetingState.localStream.getAudioTracks().forEach(t => t.enabled = meetingState.micOn);
  }
  // Update all peer senders
  for (const [id, peer] of meetingState.peers) {
    const audioSender = peer.pc.getSenders().find(s => s.track && s.track.kind === "audio");
    if (audioSender && audioSender.track) {
      audioSender.track.enabled = meetingState.micOn;
    }
  }
  if (meetingState.ws && meetingState.ws.readyState === 1) {
    meetingState.ws.send(JSON.stringify({ type: "mic-toggle", micOn: meetingState.micOn }));
  }
  updateControls();
  refreshBadges("local");
  // Update local tile name tag
  const localTile = document.getElementById("tile-local");
  if (localTile) {
    const tag = localTile.querySelector(".name-tag");
    if (tag) {
      const micIcon = meetingState.micOn ? '' : '<span class="mic-off">' + SVG.micOff.replace('width="20"','width="14"') + '</span>';
      tag.innerHTML = '<span>' + i18n.t("you") + '</span>' + micIcon;
    }
  }
}

// Switch between the front and back camera; other participants get the new picture on the same connection
// ---- Background effects
const BG = { mode: "off", color: "#1f2d3d", seg: null, canvas: null, video: null, camTrack: null, outTrack: null, busy: false, raf: null };
const SEG_CDN = "https://cdn.jsdelivr.net/npm/@mediapipe/selfie_segmentation@0.1.1675465747/";

function loadSegmenter() {
  return new Promise(function(resolve, reject) {
    if (window.SelfieSegmentation) return resolve();
    const sc = document.createElement("script");
    sc.src = SEG_CDN + "selfie_segmentation.js";
    sc.onload = function() { resolve(); };
    sc.onerror = function() { reject(new Error("load")); };
    document.head.appendChild(sc);
  });
}

function drawBgFrame(res) {
  const c = BG.canvas;
  if (!c) return;
  const g = c.getContext("2d");
  g.save();
  g.clearRect(0, 0, c.width, c.height);
  g.drawImage(res.segmentationMask, 0, 0, c.width, c.height);
  g.globalCompositeOperation = "source-in";
  g.drawImage(res.image, 0, 0, c.width, c.height);
  g.globalCompositeOperation = "destination-over";
  if (BG.mode === "image" && BG.img && BG.img.complete) {
    g.drawImage(BG.img, 0, 0, c.width, c.height);
  } else if (BG.mode === "blur") {
    g.filter = "blur(10px)";
    g.drawImage(res.image, 0, 0, c.width, c.height);
    g.filter = "none";
  } else {
    g.fillStyle = BG.color;
    g.fillRect(0, 0, c.width, c.height);
  }
  g.restore();
}

async function bgLoop() {
  if (BG.mode === "off" || !BG.video) return;
  if (!BG.busy && BG.video.readyState >= 2) {
    BG.busy = true;
    try { await BG.seg.send({ image: BG.video }); } catch(e) {}
    BG.busy = false;
  }
  BG.raf = requestAnimationFrame(bgLoop);
}

// Puts a new video track into the call: our local preview and every peer connection
async function swapVideoTrack(nt) {
  const ls = meetingState.localStream;
  if (!ls) return;
  const old = ls.getVideoTracks()[0];
  nt.enabled = meetingState.camOn;
  for (const [id, peer] of meetingState.peers) {
    const sender = peer.pc.getSenders().find(function(x) { return x.track && x.track.kind === "video"; });
    if (sender) await sender.replaceTrack(nt).catch(function() {});
  }
  if (old && old !== nt) ls.removeTrack(old);
  if (!ls.getVideoTracks().includes(nt)) ls.addTrack(nt);
  const tv = document.querySelector("#tile-local video");
  if (tv) { tv.srcObject = null; tv.srcObject = ls; tv.style.transform = "none"; tv.play().catch(function() {}); }
}

async function applyBackground(mode, color) {
  const fa = i18n.lang === "fa";
  if (mode === "off") {
    BG.mode = "off";
    if (BG.raf) cancelAnimationFrame(BG.raf);
    if (BG.camTrack) await swapVideoTrack(BG.camTrack);
    if (BG.video) BG.video.pause();
    return;
  }
  const cam = meetingState.localStream && meetingState.localStream.getVideoTracks()[0];
  if (!cam) return toast(fa ? "دوربینی فعال نیست" : "No active camera");
  try { await loadSegmenter(); }
  catch(e) { return toast(fa ? "بارگذاری موتور حذف پس‌زمینه انجام نشد (اینترنت را بررسی کنید)" : "Could not load the background engine"); }
  if (!BG.seg) {
    BG.seg = new window.SelfieSegmentation({ locateFile: function(f) { return SEG_CDN + f; } });
    BG.seg.setOptions({ modelSelection: 1 });
    BG.seg.onResults(drawBgFrame);
  }
  BG.camTrack = BG.camTrack || cam;
  BG.mode = mode;
  BG.color = color || BG.color;
  if (!BG.video) {
    BG.video = document.createElement("video");
    BG.video.muted = true; BG.video.playsInline = true; BG.video.autoplay = true;
    BG.video.srcObject = new MediaStream([BG.camTrack]);
    await BG.video.play().catch(function() {});
  }
  if (!BG.canvas) { BG.canvas = document.createElement("canvas"); BG.canvas.width = 640; BG.canvas.height = 360; }
  if (!BG.outTrack) BG.outTrack = BG.canvas.captureStream(24).getVideoTracks()[0];
  await swapVideoTrack(BG.outTrack);
  if (!BG.raf) BG.raf = requestAnimationFrame(bgLoop); else bgLoop();
}

function pickBgImage() {
  const inp = document.createElement("input");
  inp.type = "file";
  inp.accept = "image/*";
  inp.onchange = function() {
    const file = inp.files && inp.files[0];
    if (!file) return;
    BG.img = new Image();
    BG.img.onload = function() { applyBackground("image"); };
    BG.img.src = URL.createObjectURL(file);
  };
  inp.click();
}

function openBgDialog() {
  if (document.getElementById("bgForm")) return;
  const fa = i18n.lang === "fa";
  const f = document.createElement("div");
  f.id = "bgForm";
  f.style.cssText = "position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:120;padding:16px";
  const btn = function(label, mode, color) {
    return '<button data-mode="' + mode + '" data-color="' + (color || "") + '" class="btn-h" style="width:100%;margin-bottom:8px">' + label + '</button>';
  };
  f.innerHTML = '<div style="background:#fff;color:#1f2d3d;border-radius:18px;padding:18px;width:min(92vw,320px);direction:' + (fa ? "rtl" : "ltr") + '">' +
    '<div style="font-weight:700;margin-bottom:12px">' + (fa ? "پس‌زمینه" : "Background") + '</div>' +
    btn(fa ? "بدون تغییر" : "No change", "off") +
    btn(fa ? "تار کردن پس‌زمینه" : "Blur background", "blur") +
    btn(fa ? "حذف پس‌زمینه (سیاه)" : "Remove background (dark)", "color", "#1f2d3d") +
    btn(fa ? "پس‌زمینه آبی" : "Blue background", "color", "#2b6cb0") +
    btn(fa ? "عکس دلخواه از گالری" : "My photo from gallery", "image") +
    btn(fa ? "پس‌زمینه سبز" : "Green background", "color", "#2e7d32") +
    '<button id="bgClose" class="btn-h" style="width:100%">' + (fa ? "بستن" : "Close") + '</button></div>';
  document.body.appendChild(f);
  f.querySelectorAll("button[data-mode]").forEach(function(b) {
    b.addEventListener("click", function() {
      const color = b.getAttribute("data-color");
      const md = b.getAttribute("data-mode");
      f.remove();
      if (md === "image") return pickBgImage();
      applyBackground(md, color || undefined);
    });
  });
  document.getElementById("bgClose").addEventListener("click", function() { f.remove(); });
}

async function flipCamera() {
  const fa = i18n.lang === "fa";
  const ls = meetingState.localStream;
  const old = ls && ls.getVideoTracks()[0];
  if (!old) return toast(fa ? "دوربینی برای چرخش پیدا نشد" : "No camera to switch");
  if (meetingState.screenStream) return toast(fa ? "ابتدا اشتراک صفحه را پایان دهید" : "Stop screen sharing first");
  if (BG.mode !== "off") return toast(fa ? "ابتدا پس‌زمینه را خاموش کنید" : "Turn the background effect off first");
  const st = old.getSettings ? old.getSettings() : {};
  const curId = st.deviceId;
  const wide = { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30, max: 30 } };
  let cams = [];
  try { cams = (await navigator.mediaDevices.enumerateDevices()).filter(function(d) { return d.kind === "videoinput"; }); } catch(e) {}
  // meetingState.facing is the source of truth: many phones do not report
  // facingMode/deviceId in track settings, so deriving "current" from settings
  // kept the camera stuck on the front (selfie) camera and it never flipped back.
  const cur = meetingState.facing || st.facingMode || "user";
  const next = cur === "environment" ? "user" : "environment";
  // ideal-only picture constraints: a strict max frameRate/size can make the
  // BACK camera overconstrained (front opens, back throws and never comes).
  const wide2 = { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } };
  const other = curId ? cams.find(function(d) { return d.deviceId && d.deviceId !== curId; }) : null;
  const tries = [];
  tries.push({ video: Object.assign({ facingMode: { exact: next } }, wide2), facing: next });
  if (other) tries.push({ video: Object.assign({ deviceId: { exact: other.deviceId } }, wide2), facing: cur === "environment" ? "user" : "environment" });
  tries.push({ video: Object.assign({ facingMode: { ideal: next } }, wide2), facing: next });
  if (curId) tries.push({ video: Object.assign({ deviceId: { exact: curId } }, wide2), facing: cur }); // last resort: reopen the current camera
  old.stop(); // many phones cannot open a second camera while the first is still open
  let nt = null, usedFacing = null;
  for (const t of tries) {
    for (let a = 0; a < 2 && !nt; a++) {
      if (a) await new Promise(function(r) { setTimeout(r, 350); }); // the just-stopped camera needs a beat to release
      try {
        nt = (await navigator.mediaDevices.getUserMedia({ video: t.video })).getVideoTracks()[0];
        if (nt) usedFacing = t.facing;
      } catch(e) {}
    }
    if (nt) break;
  }
  if (!nt) return toast(fa ? "امکان چرخش دوربین نیست" : "Could not switch camera");
  nt.enabled = meetingState.camOn;
  await swapVideoTrack(nt);
  const facing = (nt.getSettings && nt.getSettings().facingMode) || usedFacing || next;
  meetingState.facing = facing;
  setFlipBtn(facing);
  const tv = document.querySelector("#tile-local video");
  if (tv) tv.style.transform = facing === "environment" ? "none" : "scaleX(-1)";
  toast(fa ? (facing === "environment" ? "دوربین عقب" : "دوربین جلو") : (facing === "environment" ? "Back camera" : "Front camera"));
}

function toggleCam() {
  meetingState.camOn = !meetingState.camOn;
  if (meetingState.localStream) {
    meetingState.localStream.getVideoTracks().forEach(t => t.enabled = meetingState.camOn);
  }
  // Update all peer senders
  for (const [id, peer] of meetingState.peers) {
    const videoSender = peer.pc.getSenders().find(s => s.track && s.track.kind === "video");
    if (videoSender && videoSender.track && !meetingState.screenStream) {
      videoSender.track.enabled = meetingState.camOn;
    }
  }
  if (meetingState.ws && meetingState.ws.readyState === 1) {
    meetingState.ws.send(JSON.stringify({ type: "cam-toggle", camOn: meetingState.camOn }));
  }
  // Update local tile
  const tile = document.getElementById("tile-local");
  if (tile && !meetingState.screenStream) {
    if (meetingState.camOn && meetingState.localStream) {
      tile.className = "video-tile";
      const video = document.createElement("video");
      video.srcObject = meetingState.localStream;
      video.autoplay = true; video.muted = true; video.playsInline = true;
      video.style.width = "100%"; video.style.height = "100%"; video.style.objectFit = "cover"; video.style.transform = "scaleX(-1)";
      tile.innerHTML = ""; tile.appendChild(video);
      const tag = document.createElement("div"); tag.className = "name-tag"; tag.innerHTML = '<span>' + i18n.t("you") + '</span>';
      tile.appendChild(tag);
    } else {
      tile.className = "video-tile no-cam";
      tile.innerHTML = '<div class="avatar">' + (currentUser?.name || "M").charAt(0).toUpperCase() + '</div>';
      const tag = document.createElement("div"); tag.className = "name-tag"; tag.innerHTML = '<span>' + i18n.t("you") + '</span>';
      tile.appendChild(tag);
    }
  }
  updateControls();
}

// Raise the video bandwidth estimator's starting point so quality is high from the first second
function boostSdp(sdp) {
  try {
    var NL = sdp.indexOf("\\r\\n") >= 0 ? "\\r\\n" : "\\n";
    var lines = sdp.split(NL);
    var codecPt = {}, hasFmtp = {};
    lines.forEach(function(l) {
      if (l.indexOf("a=rtpmap:") === 0) {
        var sp = l.indexOf(" ");
        var name = l.slice(sp + 1).split("/")[0].toUpperCase();
        if (name === "VP8" || name === "VP9" || name === "H264" || name === "AV1") codecPt[l.slice(9, sp)] = true;
      }
      if (l.indexOf("a=fmtp:") === 0) hasFmtp[l.slice(7, l.indexOf(" "))] = true;
    });
    var ext = "x-google-min-bitrate=200;x-google-start-bitrate=1000;x-google-max-bitrate=3500";
    var opusPt = {};
    lines.forEach(function(l) {
      if (l.indexOf("a=rtpmap:") === 0 && l.toLowerCase().indexOf(" opus/48000") > 0) opusPt[l.slice(9, l.indexOf(" "))] = true;
    });
    var opusWant = { "minptime": "20", "useinbandfec": "1", "usedtx": "0", "stereo": "0", "sprop-stereo": "0", "maxaveragebitrate": "40000", "maxplaybackrate": "48000", "cbr": "0" };
    var out = [];
    lines.forEach(function(l) {
      if (l.indexOf("a=fmtp:") === 0 && opusPt[l.slice(7, l.indexOf(" "))]) {
        var sp0 = l.indexOf(" ");
        var kv = {}, order = [];
        l.slice(sp0 + 1).split(";").forEach(function(x) { var e = x.indexOf("="); if (e > 0) { var k = x.slice(0, e).trim(); if (!(k in kv)) order.push(k); kv[k] = x.slice(e + 1).trim(); } });
        Object.keys(opusWant).forEach(function(k) { if (!(k in kv)) order.push(k); kv[k] = opusWant[k]; });
        out.push(l.slice(0, sp0 + 1) + order.map(function(k) { return k + "=" + kv[k]; }).join(";"));
        return;
      }
      if (l.indexOf("a=fmtp:") === 0) {
        var pt = l.slice(7, l.indexOf(" "));
        if (codecPt[pt] && l.indexOf("x-google-start-bitrate") < 0) l = l + ";" + ext;
        out.push(l);
        return;
      }
      out.push(l);
      if (l.indexOf("a=rtpmap:") === 0) {
        var pt2 = l.slice(9, l.indexOf(" "));
        if (codecPt[pt2] && !hasFmtp[pt2]) out.push("a=fmtp:" + pt2 + " " + ext);
      }
    });
    return out.join(NL);
  } catch(e) { return sdp; }
}

// Highest quality + lowest delay: big bitrate, no extra buffering on the receiving side
function tuneMedia(pc) {
  try {
    const sender = videoSenderOf(pc);
    if (sender && sender.track) {
      const isScreen = !!(meetingState.screenStream && meetingState.screenStream.getVideoTracks()[0] === sender.track);
      try { sender.track.contentHint = isScreen ? "detail" : "motion"; } catch(e) {}
      const p = sender.getParameters();
      if (!p.encodings || !p.encodings.length) p.encodings = [{}];
      const nPeers = meetingState.peers ? meetingState.peers.size : 1;
      // Mesh call: every extra person multiplies upload, so share the uplink to keep voice and video smooth
      p.encodings[0].maxBitrate = isScreen ? 3500000 : (nPeers <= 2 ? 3000000 : nPeers <= 5 ? 2000000 : 1200000);
      p.encodings[0].scaleResolutionDownBy = (!isScreen && nPeers >= 8) ? 1.5 : 1;
      p.encodings[0].maxFramerate = 30;
      p.encodings[0].priority = "high";
      p.encodings[0].networkPriority = "high";
      // "balanced" lets the encoder drop resolution/framerate on weak links
      // instead of starving the whole stream (video never arriving)
      p.degradationPreference = "balanced";
      sender.setParameters(p).catch(function() {});
    }
    const aSender = pc.getSenders().find(function(x) { return x.track && x.track.kind === "audio"; });
    if (aSender) {
      const ap = aSender.getParameters();
      if (!ap.encodings || !ap.encodings.length) ap.encodings = [{}];
      ap.encodings[0].maxBitrate = 40000;
      ap.encodings[0].priority = "high";
      ap.encodings[0].networkPriority = "high";
      aSender.setParameters(ap).catch(function() {});
    }
    pc.getReceivers().forEach(function(r) {
      const kind = r.track ? r.track.kind : "";
      try { r.playoutDelayHint = 0; } catch(e) {}
      try { r.jitterBufferTarget = kind === "audio" ? 60 : 0; } catch(e) {}
    });
  } catch(e) {}
}

function videoSenderOf(pc) {
  const t = pc.getTransceivers().find(function(x) { return x.receiver && x.receiver.track && x.receiver.track.kind === "video"; });
  return t ? t.sender : null;
}

async function renegotiatePeer(peer) {
  try {
    const pc = peer.pc;
    const offer = await pc.createOffer();
    offer.sdp = boostSdp(offer.sdp); await pc.setLocalDescription(offer);
    await waitForIceGathering(pc, 500);
    sendWs({ type: "offer", targetId: peer.guestId, offer: { type: pc.localDescription.type, sdp: pc.localDescription.sdp } });
  } catch(e) { console.log("renegotiation failed:", e.message); }
}

// Sends a video track (screen or camera) to every participant
async function setOutgoingVideo(track) {
  for (const [id, peer] of meetingState.peers) {
    const t = peer.pc.getTransceivers().find(function(x) { return x.receiver && x.receiver.track && x.receiver.track.kind === "video"; });
    if (!t) continue;
    try {
      await t.sender.replaceTrack(track);
      if (track && (t.direction === "recvonly" || t.direction === "inactive")) {
        t.direction = "sendrecv";
        await renegotiatePeer(peer);
      }
    } catch(e) { console.log("setOutgoingVideo failed:", e.message); }
  }
  meetingState.peers.forEach(function(p) { tuneMedia(p.pc); });
}

function setFlipBtn(facing) {
  const i = document.getElementById("ctrlFlip");
  const l = document.getElementById("lblFlip");
  const fa = i18n.lang === "fa";
  const back = facing === "environment";
  if (i) i.innerHTML = back ? SVG.camBack : SVG.camFront;
  if (l) l.textContent = back ? (fa ? "دوربین عقب" : "Back cam") : (fa ? "دوربین جلو" : "Front cam");
}

function setScreenButton(on) {
  const c = document.getElementById("ctrlScreen");
  const l = document.getElementById("lblScreen");
  if (c) c.className = "tg-circle" + (on ? " on-blue" : "");
  if (l) l.textContent = on ? (i18n.lang === "fa" ? "توقف" : "Stop") : (i18n.lang === "fa" ? "اشتراک صفحه" : "Share");
}

function rebuildLocalTile() {
  const tile = document.getElementById("tile-local");
  if (!tile) return;
  const tag = document.createElement("div"); tag.className = "name-tag"; tag.innerHTML = '<span>' + i18n.t("you") + '</span>';
  if (meetingState.camOn && meetingState.localStream && meetingState.localStream.getVideoTracks().length) {
    tile.className = "video-tile";
    const video = document.createElement("video");
    video.srcObject = meetingState.localStream;
    video.autoplay = true; video.muted = true; video.playsInline = true;
    video.style.width = "100%"; video.style.height = "100%"; video.style.objectFit = "cover"; video.style.transform = "scaleX(-1)";
    tile.innerHTML = ""; tile.appendChild(video);
  } else {
    tile.className = "video-tile no-cam";
    tile.innerHTML = '<div class="avatar">' + (currentUser?.name || "M").charAt(0).toUpperCase() + '</div>';
  }
  tile.appendChild(tag);
}

async function stopScreenShare() {
  if (!meetingState.screenStream) return;
  const stream = meetingState.screenStream;
  meetingState.screenStream = null;
  // inside the Android app: stop the native MediaProjection service too
  try { if (window.AndroidIromeet && AndroidIromeet.stopScreenShare) AndroidIromeet.stopScreenShare(); } catch(e) {}
  stream.getTracks().forEach(function(t) { t.onended = null; t.stop(); });
  const cam = meetingState.localStream ? meetingState.localStream.getVideoTracks()[0] : null;
  await setOutgoingVideo(cam || null);
  rebuildLocalTile();
  sendWs({ type: "screen-share", sharing: false });
  setScreenButton(false);
}

// v3.15: native screen sharing inside the Android app. The WebView has no
// getDisplayMedia, so the app mirrors the screen through MediaProjection into
// a loopback HTTP server (http://127.0.0.1:<port>/frame.jpg, latest JPEG).
// We pull frames into a <canvas> and expose canvas.captureStream() as the
// screen track — the whole meeting pipeline (replaceTrack) stays untouched.
// The app dispatches 'ir-native-screen-stop' when sharing ends (user stops it
// from the system cast notification, or the service is killed).
function irNativeScreenStream() {
  return new Promise(function(resolve, reject) {
    if (!window.AndroidIromeet || !AndroidIromeet.startScreenShare) return reject(new Error("no bridge"));
    var done = false;
    var poll = setInterval(function() {
      var port = 0;
      try { port = AndroidIromeet.screenPort(); } catch(e) {}
      if (port > 0) {
        finish();
        var base = "http://127.0.0.1:" + port;
        var canvas = document.createElement("canvas");
        var ctx = canvas.getContext("2d");
        var img = new Image();
        img.crossOrigin = "anonymous"; // loopback server sends CORS: * — keeps the canvas untainted
        var live = true;
        function next() { if (live) img.src = base + "/frame.jpg?t=" + Date.now(); }
        img.onload = function() {
          if (img.naturalWidth > 0 && (canvas.width !== img.naturalWidth || canvas.height !== img.naturalHeight)) {
            canvas.width = img.naturalWidth; canvas.height = img.naturalHeight;
          }
          if (img.naturalWidth > 0) ctx.drawImage(img, 0, 0);
          setTimeout(next, 66); // ~15 fps pull; WebRTC itself runs at captureStream(15)
        };
        img.onerror = function() { setTimeout(next, 250); };
        next();
        var stream = canvas.captureStream(15);
        window.addEventListener("ir-native-screen-stop", function() {
          live = false;
          stream.getVideoTracks().forEach(function(t) {
            try { t.enabled = false; t.stop(); } catch(e) {}
            try { if (t.onended) t.onended(); } catch(e) {}
          });
        }, { once: true });
        resolve(stream);
      }
    }, 250);
    var to = setTimeout(function() { finish(); reject(new Error("timeout")); }, 90000);
    function finish() { if (done) return; done = true; clearInterval(poll); clearTimeout(to); }
    AndroidIromeet.startScreenShare();
  });
}

async function toggleScreenShare() {
  if (meetingState.screenStream) { await stopScreenShare(); return; }
  var stream = null;
  if (window.AndroidIromeet && AndroidIromeet.startScreenShare) {
    // Android app: native MediaProjection path (WebView has no getDisplayMedia)
    try {
      stream = await irNativeScreenStream();
    } catch(e) {
      return toast(i18n.lang === "fa" ? "اشتراک صفحه لغو شد" : "Screen share cancelled");
    }
  } else if (window.AndroidIromeet && !AndroidIromeet.startScreenShare) {
    // old APK: the bridge exists but has no screen-share methods
    return toast(i18n.lang === "fa" ? "برای اشتراک صفحه، اپ را به نسخه ۳.۱۵ یا جدیدتر به‌روز کنید" : "Update the app to v3.15+ for screen sharing");
  } else if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) {
    return toast(i18n.lang === "fa" ? "مرورگر شما از اشتراک صفحه پشتیبانی نمی‌کند (روی کامپیوتر امتحان کنید)" : "Your browser does not support screen sharing (try a desktop browser)");
  } else {
    try {
      stream = await navigator.mediaDevices.getDisplayMedia({ video: { frameRate: { ideal: 30, max: 30 }, width: { ideal: 1920 }, height: { ideal: 1080 } }, audio: false });
    } catch(e) {
      meetingState.screenStream = null;
      toast(i18n.lang === "fa" ? "اشتراک صفحه لغو شد" : "Screen share cancelled");
      return;
    }
  }
  {
    const screenTrack = stream.getVideoTracks()[0];
    if (!screenTrack) return;
    meetingState.screenStream = stream;
    screenTrack.enabled = true;
    await setOutgoingVideo(screenTrack);
    const tile = document.getElementById("tile-local");
    if (tile) {
      tile.className = "video-tile screen-share";
      const video = document.createElement("video");
      video.srcObject = stream;
      video.autoplay = true; video.muted = true; video.playsInline = true;
      video.style.width = "100%"; video.style.height = "100%"; video.style.objectFit = "contain"; video.style.background = "#000"; video.style.transform = "none";
      tile.innerHTML = ""; tile.appendChild(video);
      const tag = document.createElement("div"); tag.className = "name-tag";
      tag.innerHTML = '<span>' + i18n.t("screenShare") + ' (' + i18n.t("you") + ')</span>';
      tile.appendChild(tag);
    }
    sendWs({ type: "screen-share", sharing: true });
    setScreenButton(true);
    toast(i18n.lang === "fa" ? "اشتراک صفحه شروع شد" : "Screen sharing started");
    // Browser's own "Stop sharing" button
    screenTrack.onended = function() { stopScreenShare(); };
  }
}

function updateControls() {
  const micBtn = document.getElementById("ctrlMic");
  const camBtn = document.getElementById("ctrlCam");
  const micLbl = document.getElementById("lblMic");
  const camLbl = document.getElementById("lblCam");
  if (micBtn) {
    micBtn.innerHTML = meetingState.micOn ? SVG.mic : SVG.micOff;
    micBtn.className = "tg-circle " + (meetingState.micOn ? "" : "off");
  }
  if (camBtn) {
    camBtn.innerHTML = meetingState.camOn ? SVG.video : SVG.videoOff;
    camBtn.className = "tg-circle " + (meetingState.camOn ? "on-blue" : "off");
  }
  if (micLbl) micLbl.textContent = meetingState.micOn ? "Mic" : "Unmute";
  if (camLbl) camLbl.textContent = meetingState.camOn ? "Camera" : "Start video";
}

function updateParticipantCount() {
  const count = meetingState.participants.length + 1;
  document.getElementById("meetCount").textContent = count + " " + (i18n.lang==="fa"?"نفر":"participants");
  // Also update the grid count
  const grid = document.getElementById("videoGrid");
  if (grid) grid.setAttribute("data-count", count);
}

function updateParticipantMic(guestId, micOn) {
  const p = meetingState.participants.find(p => p.guestId === guestId);
  if (p) p.micOn = micOn;
  refreshBadges(guestId);
  const tile = document.getElementById("tile-" + guestId);
  if (tile) {
    const tag = tile.querySelector(".name-tag");
    if (tag) {
      const nameSpan = tag.querySelector("span");
      if (nameSpan) {
        const micIcon = micOn ? '' : '<span class="mic-off">' + SVG.micOff + '</span>';
        // Preserve existing name
      }
    }
  }
  renderParticipantList();
}

const remoteStreams = new Map();

function updateParticipantCam(guestId, camOn) {
  const p = meetingState.participants.find(p => p.guestId === guestId);
  if (p) p.camOn = camOn;
  const tile = document.getElementById("tile-" + guestId);
  if (tile) {
    if (!camOn) {
      const p2 = meetingState.participants.find(p => p.guestId === guestId);
      tile.className = "video-tile no-cam";
      tile.innerHTML = '<div class="avatar">' + esc((p2?.name || "U").charAt(0).toUpperCase()) + '</div>';
      const tag = document.createElement("div"); tag.className = "name-tag";
      tag.innerHTML = '<span>' + esc(p2?.name || "") + '</span>';
      tile.appendChild(tag);
    } else {
      // Camera came back on: rebuild the picture from the stream we already receive
      const stream = remoteStreams.get(guestId);
      if (stream && stream.getVideoTracks().length) {
        const p3 = meetingState.participants.find(p => p.guestId === guestId);
        const video = document.createElement("video");
        video.autoplay = true; video.playsInline = true;
        video.muted = !meetingState.speakerOn;
        video.srcObject = stream;
        video.style.width = "100%"; video.style.height = "100%"; video.style.objectFit = "cover";
        tile.className = "video-tile";
        tile.innerHTML = "";
        tile.appendChild(video);
        video.play().catch(function() {});
        const tag = document.createElement("div"); tag.className = "name-tag";
        tag.innerHTML = '<span>' + esc(p3?.name || "") + '</span>';
        tile.appendChild(tag);
      }
    }
  }
}

function updateScreenShare(guestId, sharing) {
  const tile = document.getElementById("tile-" + guestId);
  if (tile) {
    if (sharing) tile.classList.add("screen-share");
    else tile.classList.remove("screen-share");
    const v = tile.querySelector("video");
    if (v) { v.style.objectFit = sharing ? "contain" : "cover"; v.style.background = sharing ? "#000" : ""; }
  }
}

// ==================== Chat ====================
function toggleChat() {
  const panel = document.getElementById("chatPanel");
  panel.classList.toggle("open");
  if (panel.classList.contains("open")) setChatUnread(0);
  ensureTranslateBtn();
  if (panel.classList.contains("open")) {
    document.getElementById("partPanel").classList.remove("open");
    document.getElementById("chatInput").focus();
  }
}

let chatUnread = 0;
function setChatUnread(n) {
  chatUnread = n;
  const c = document.getElementById("chatCircle");
  if (!c) return;
  let badge = document.getElementById("chatBadge");
  if (!n) { if (badge) badge.remove(); return; }
  if (!badge) {
    badge = document.createElement("i");
    badge.id = "chatBadge";
    badge.style.cssText = "position:absolute;top:-4px;right:-4px;min-width:18px;height:18px;border-radius:9px;background:#e53935;color:#fff;font-size:11px;display:flex;align-items:center;justify-content:center;padding:0 4px;font-style:normal";
    c.appendChild(badge);
  }
  badge.textContent = n;
}

// ---- Live translation of incoming chat messages
let translateOn = false;
const trCache = {};
function trLabel() {
  const fa = i18n.lang === "fa";
  return (fa ? "ترجمه زنده: " : "Live translation: ") + (translateOn ? (fa ? "روشن" : "on") : (fa ? "خاموش" : "off"));
}
function ensureTranslateBtn() {
  return; // translation now lives in the live captions
  const panel = document.getElementById("chatPanel");
  if (!panel || document.getElementById("trBtn")) return;
  const b = document.createElement("button");
  b.id = "trBtn";
  b.style.cssText = "margin:8px;padding:6px 12px;border-radius:999px;border:0;color:#fff;cursor:pointer;font-size:12px;background:#3a4a57";
  b.textContent = trLabel();
  b.addEventListener("click", function() {
    translateOn = !translateOn;
    b.style.background = translateOn ? "#3390ec" : "#3a4a57";
    b.textContent = trLabel();
  });
  panel.insertBefore(b, panel.firstChild);
}
async function translateIncoming(text) {
  if (!text || !translateOn) return null;
  const key = i18n.lang + "|" + text;
  if (trCache[key]) return trCache[key];
  const r = await API.req("/api/translate", "POST", { text: text, target: i18n.lang });
  if (r && r.ok) { trCache[key] = r.text; return r.text; }
  if (r && r.error) toast(r.error);
  return null;
}

function sendChat() {
  const input = document.getElementById("chatInput");
  const text = input.value.trim();
  if (!text) return;
  meetingState.ws.send(JSON.stringify({ type: "chat", text }));
  input.value = "";
}

// Send file in chat
async function sendChatFile(input) {
  const file = input.files[0];
  input.value = "";
  if (!file) return;
  if (file.size > 24 * 1024 * 1024) return toast(i18n.lang === "fa" ? "حداکثر حجم فایل ۲۴ مگابایت" : "Max 24 MB");
  if (!API.token) return toast(i18n.lang === "fa" ? "برای ارسال فایل وارد حساب شوید" : "Log in to send files");
  toast(i18n.lang === "fa" ? "در حال ارسال فایل..." : "Uploading...");
  try {
    const r = await fetch("/api/files/upload?name=" + encodeURIComponent(file.name), {
      method: "PUT",
      headers: { "Authorization": "Bearer " + API.token, "Content-Type": file.type || "application/octet-stream" },
      body: file
    });
    const data = await r.json();
    if (!data.ok) return toast(data.error || "خطا در ارسال فایل");
    const type = file.type.startsWith("image/") ? "image" : file.type.startsWith("video/") ? "video" : file.type.startsWith("audio/") ? "audio" : "file";
    sendWs({ type: "chat", text: file.name, fileUrl: data.url, fileType: type, fileName: file.name });
    // the server echoes the file message back to everyone, including this device
  } catch(e) {
    toast(i18n.lang === "fa" ? "خطا در ارسال فایل" : "Upload failed");
  }
}

function openLightbox(src) {
  const o = document.createElement("div");
  o.style.cssText = "position:fixed;inset:0;background:rgba(0,0,0,.93);z-index:300;display:flex;align-items:center;justify-content:center;cursor:zoom-out";
  const im = document.createElement("img");
  im.src = src; im.style.cssText = "max-width:100vw;max-height:100vh;object-fit:contain";
  o.appendChild(im);
  o.onclick = function() { o.remove(); };
  document.body.appendChild(o);
}

function addChatMessage(name, text, time, isMe, fileData, fileType) {
  const msgs = document.getElementById("chatMessages");
  if (!msgs) return;
  const div = document.createElement("div");
  div.className = "chat-msg " + (isMe ? "me" : "other");
  const t = new Date(time || Date.now());
  const timeStr = t.toLocaleTimeString(i18n.lang === "fa" ? "fa-IR" : "en-US", { hour: "2-digit", minute: "2-digit", hour12: false });
  let c = '<div class="bubble">';
  if (!isMe) c += '<div class="sender">' + esc(name) + '</div>';
  if (fileData && fileType === "image") {
    c += '<img data-authsrc="' + esc(fileData) + '" alt="" loading="lazy" onclick="openLightbox(this.src)">';
  } else if (fileData && fileType === "video") {
    c += '<video data-authsrc="' + esc(fileData) + '" controls playsinline></video>';
  } else if (fileData && fileType === "audio") {
    c += '<audio data-authsrc="' + esc(fileData) + '" controls style="width:100%"></audio>';
  } else if (fileData) {
    c += '<div class="text"><a href="' + esc(fileData) + '" download="' + esc(text) + '" style="color:inherit;text-decoration:underline">' + SVG.clip + ' ' + esc(text) + '</a></div>';
  } else {
    c += '<div class="text">' + esc(text) + '</div>';
  }
  c += '<div class="time">' + timeStr + '</div></div>';
  div.innerHTML = c;
  loadChatImages(div);
  msgs.appendChild(div);
  msgs.scrollTop = msgs.scrollHeight;
}

// ==================== Participants ====================
function toggleParticipants() {
  const panel = document.getElementById("partPanel");
  panel.classList.toggle("open");
  if (panel.classList.contains("open")) setChatUnread(0);
  ensureTranslateBtn();
  if (panel.classList.contains("open")) {
    document.getElementById("chatPanel").classList.remove("open");
    renderParticipantList();
  }
}

function renderParticipantList() {
  const list = document.getElementById("partList");
  if (!list) return;
  const myName = (currentUser && currentUser.name) || (meetingState.params && meetingState.params.name) || T("مهمان", "Guest");
  let h = '<div class="part-item"><div class="av">' + esc(myName.charAt(0).toUpperCase()) + '</div><div class="info"><div class="name">' + esc(myName) + ' (' + i18n.t("you") + ')</div><div class="role">' + (meetingState.isHost ? i18n.t("host") : "") + '</div></div>' + (meetingState.hands.local ? '<span style="width:20px;height:20px;display:inline-flex;color:#fbbc04">' + SVG.hand + '</span>' : '') + '</div>';
  meetingState.participants.forEach(function(p) {
    h += '<div class="part-item"><div class="av">' + esc((p.name || "U").charAt(0).toUpperCase()) + '</div><div class="info"><div class="name">' + esc(p.name) + '</div><div class="role">' + (p.isHost ? i18n.t("host") : "") + '</div></div>' +
      (meetingState.hands[p.guestId] ? '<span style="width:20px;height:20px;display:inline-flex;color:#fbbc04">' + SVG.hand + '</span>' : '') +
      (meetingState.isHost && !p.isHost ?
        '<button class="icon-btn" title="' + (p.micOn === false ? T("روشن کردن میکروفون", "Unmute mic") : T("بستن میکروفون", "Mute mic")) + '" onclick="hostMedia(&#39;' + p.guestId + '&#39;,&#39;audio&#39;,' + (p.micOn === false ? 'true' : 'false') + ')"><span style="width:18px;height:18px;display:inline-flex;color:' + (p.micOn === false ? 'var(--danger)' : 'inherit') + '">' + (p.micOn === false ? SVG.micOff : SVG.mic) + '</span></button>' +
        '<button class="icon-btn" title="' + (p.camOn === false ? T("روشن کردن دوربین", "Turn camera on") : T("بستن دوربین", "Turn camera off")) + '" onclick="hostMedia(&#39;' + p.guestId + '&#39;,&#39;video&#39;,' + (p.camOn === false ? 'true' : 'false') + ')"><span style="width:18px;height:18px;display:inline-flex;color:' + (p.camOn === false ? 'var(--danger)' : 'inherit') + '">' + (p.camOn === false ? SVG.videoOff : SVG.video) + '</span></button>' +
        '<button class="icon-btn" title="' + T("حذف از جلسه", "Remove") + '" onclick="kickUser(&#39;' + p.guestId + '&#39;)"><span style="width:18px;height:18px;display:inline-flex;color:var(--danger)">' + SVG.x + '</span></button>' : '') +
      '</div>';
  });
  list.innerHTML = h;
}

function copyMeetingLink() {
  const link = location.origin + "/j/" + prettyCode(meetingState.roomId);
  navigator.clipboard.writeText(link).then(() => toast(i18n.t("linkCopied")));
}

// Connection status display
function updateConnectionStatus(guestId, state) {
  const tile = document.getElementById("tile-" + guestId);
  if (tile) {
    let badge = tile.querySelector(".conn-status");
    if (!badge) {
      badge = document.createElement("div");
      badge.className = "conn-status";
      badge.style.cssText = "position:absolute;top:10px;left:10px;width:10px;height:10px;border-radius:50%;z-index:5;box-shadow:0 0 0 2px rgba(0,0,0,.35)";
      tile.appendChild(badge);
    }
    const states = {
      "new": { color: "#9aa0a6" },
      "checking": { color: "#fbbc04" },
      "connected": { color: "#34a853" },
      "completed": { color: "#34a853" },
      "failed": { color: "#ea4335" },
      "disconnected": { color: "#fbbc04" },
      "closed": { color: "#ea4335" }
    };
    const s = states[state] || states["new"];
    badge.textContent = "";
    badge.style.background = s.color;
  }
}

// Ping system
let pingInterval = null;
let pingSent = 0;

function startPing() {
  if (pingInterval) clearInterval(pingInterval);
  pingInterval = setInterval(() => {
    if (meetingState.ws && meetingState.ws.readyState === 1) {
      pingSent = Date.now();
      meetingState.ws.send(JSON.stringify({ type: "ping" }));
    }
  }, 3000);
}

function stopPing() {
  if (pingInterval) { clearInterval(pingInterval); pingInterval = null; }
}

// Fixed pretty emoji images (Twemoji) so reactions look identical on every device
var REACT_IMG={"❤️":"data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAzNiAzNiI+PHBhdGggZmlsbD0iI0REMkU0NCIgZD0iTTM1Ljg4NSAxMS44MzNjMC01LjQ1LTQuNDE4LTkuODY4LTkuODY3LTkuODY4LTMuMzA4IDAtNi4yMjcgMS42MzMtOC4wMTggNC4xMjktMS43OTEtMi40OTYtNC43MS00LjEyOS04LjAxNy00LjEyOS01LjQ1IDAtOS44NjggNC40MTctOS44NjggOS44NjggMCAuNzcyLjA5OCAxLjUyLjI2NiAyLjI0MUMxLjc1MSAyMi41ODcgMTEuMjE2IDMxLjU2OCAxOCAzNC4wMzRjNi43ODMtMi40NjYgMTYuMjQ5LTExLjQ0NyAxNy42MTctMTkuOTU5LjE3LS43MjEuMjY4LTEuNDY5LjI2OC0yLjI0MnoiLz48L3N2Zz4=","👍":"data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAzNiAzNiI+PHBhdGggZmlsbD0iI0ZGREI1RSIgZD0iTTM0Ljk1NiAxNy45MTZjMC0uNTAzLS4xMi0uOTc1LS4zMjEtMS40MDQtMS4zNDEtNC4zMjYtNy42MTktNC4wMS0xNi41NDktNC4yMjEtMS40OTMtLjAzNS0uNjM5LTEuNzk4LS4xMTUtNS42NjguMzQxLTIuNTE3LTEuMjgyLTYuMzgyLTQuMDEtNi4zODItNC40OTggMC0uMTcxIDMuNTQ4LTQuMTQ4IDEyLjMyMi0yLjEyNSA0LjY4OC02Ljg3NSAyLjA2Mi02Ljg3NSA2Ljc3MXYxMC43MTljMCAxLjgzMy4xOCAzLjU5NSAyLjc1OCAzLjg4NUM4LjE5NSAzNC4yMTkgNy42MzMgMzYgMTEuMjM4IDM2aDE4LjA0NGMxLjgzOCAwIDMuMzMzLTEuNDk2IDMuMzMzLTMuMzM0IDAtLjc2Mi0uMjY3LTEuNDU2LS42OTgtMi4wMTggMS4wMi0uNTcxIDEuNzItMS42NDkgMS43Mi0yLjg5OSAwLS43Ni0uMjY2LTEuNDU0LS42OTYtMi4wMTUgMS4wMjMtLjU3IDEuNzI1LTEuNjQ5IDEuNzI1LTIuOTAxIDAtLjkwOS0uMzY4LTEuNzMzLS45NjEtMi4zMzYuNzU3LS42MTEgMS4yNTEtMS41MzUgMS4yNTEtMi41ODF6Ii8+PHBhdGggZmlsbD0iI0VFOTU0NyIgZD0iTTIzLjAyIDIxLjI0OWg4LjYwNGMxLjE3IDAgMi4yNjgtLjYyNiAyLjg2Ni0xLjYzMy4yNDYtLjQxNS4xMDktLjk1Mi0uMzA3LTEuMTk5LS40MTUtLjI0Ny0uOTUyLS4xMDgtMS4xOTkuMzA3LS4yODMuNDc5LS44MDYuNzc1LTEuMzYxLjc3NWgtOC44MWMtLjg3MyAwLTEuNTgzLS43MS0xLjU4My0xLjU4M3MuNzEtMS41ODMgMS41ODMtMS41ODNIMjguN2MuNDgzIDAgLjg3NS0uMzkyLjg3NS0uODc1cy0uMzkyLS44NzUtLjg3NS0uODc1aC01Ljg4OGMtMS44MzggMC0zLjMzMyAxLjQ5NS0zLjMzMyAzLjMzMyAwIDEuMDI1LjQ3NSAxLjkzMiAxLjIwNSAyLjU0NC0uNjE1LjYwNS0uOTk4IDEuNDQ1LS45OTggMi4zNzMgMCAxLjAyOC40NzggMS45MzggMS4yMTIgMi41NDktLjYxMS42MDQtLjk5IDEuNDQxLS45OSAyLjM2NyAwIDEuMTIuNTU5IDIuMTA4IDEuNDA5IDIuNzEzLS41MjQuNTg5LS44NTIgMS4zNTYtLjg1MiAyLjIwNCAwIDEuODM4IDEuNDk1IDMuMzMzIDMuMzMzIDMuMzMzaDUuNDg0YzEuMTcgMCAyLjI2OS0uNjI1IDIuODY3LTEuNjMyLjI0Ny0uNDE1LjExLS45NTItLjMwNS0xLjE5OS0uNDE2LS4yNDUtLjk1My0uMTEtMS4xOTkuMzA1LS4yODUuNDc5LS44MDguNzc2LTEuMzYzLjc3NmgtNS40ODRjLS44NzMgMC0xLjU4My0uNzEtMS41ODMtMS41ODNzLjcxLTEuNTgzIDEuNTgzLTEuNTgzaDYuNTA2YzEuMTcgMCAyLjI3LS42MjYgMi44NjctMS42MzMuMjQ3LS40MTYuMTEtLjk1My0uMzA1LTEuMTk5LS40MTktLjI1MS0uOTU0LS4xMS0xLjE5OS4zMDUtLjI4OS40ODctLjc5OS43NzctMS4zNjMuNzc3aC03LjA2M2MtLjg3MyAwLTEuNTgzLS43MTEtMS41ODMtMS41ODRzLjcxLTEuNTgzIDEuNTgzLTEuNTgzaDguMDkxYzEuMTcgMCAyLjI2OS0uNjI1IDIuODY3LTEuNjMyLjI0Ny0uNDE1LjExLS45NTItLjMwNS0xLjE5OS0uNDE3LS4yNDYtLjk1My0uMTEtMS4xOTkuMzA1LS4yODkuNDg2LS43OTkuNzc2LTEuMzYzLjc3NkgyMy4wMmMtLjg3MyAwLTEuNTgzLS43MS0xLjU4My0xLjU4M3MuNzA5LTEuNTg0IDEuNTgzLTEuNTg0eiIvPjwvc3ZnPg==","👎":"data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAzNiAzNiI+PHBhdGggZmlsbD0iI0ZGREI1RSIgZD0iTTM0Ljk1NiAxOC4wODRjMCAuNTAzLS4xMi45NzUtLjMyMSAxLjQwNC0xLjM0MSA0LjMyNi03LjYxOSA0LjAxLTE2LjU0OSA0LjIyMS0xLjQ5My4wMzUtLjYzOSAxLjc5OC0uMTE1IDUuNjY4LjM0MSAyLjUxNy0xLjI4MiA2LjM4Mi00LjAxIDYuMzgyLTQuNDk4IDAtLjE3MS0zLjU0OC00LjE0OC0xMi4zMjItMi4xMjUtNC42ODgtNi44NzUtMi4wNjItNi44NzUtNi43NzFWNS45NDhjMC0xLjgzMy4xOC0zLjU5NSAyLjc1OC0zLjg4NUM4LjE5NSAxLjc4MSA3LjYzMyAwIDExLjIzOCAwaDE4LjA0NGMxLjgzOCAwIDMuMzMzIDEuNDk2IDMuMzMzIDMuMzM0IDAgLjc2Mi0uMjY3IDEuNDU2LS42OTggMi4wMTggMS4wMi41NzEgMS43MiAxLjY0OSAxLjcyIDIuODk5IDAgLjc2LS4yNjYgMS40NTQtLjY5NiAyLjAxNSAxLjAyMy41NyAxLjcyNSAxLjY0OSAxLjcyNSAyLjkwMSAwIC45MDktLjM2OCAxLjczMy0uOTYxIDIuMzM2Ljc1Ny42MTEgMS4yNTEgMS41MzUgMS4yNTEgMi41ODF6Ii8+PHBhdGggZmlsbD0iI0VFOTU0NyIgZD0iTTIzLjAyIDE0Ljc1MWg4LjYwNGMxLjE3IDAgMi4yNjguNjI2IDIuODY2IDEuNjMzLjI0Ni40MTUuMTA5Ljk1Mi0uMzA3IDEuMTk5LS40MTUuMjQ3LS45NTIuMTA4LTEuMTk5LS4zMDctLjI4My0uNDc5LS44MDYtLjc3NS0xLjM2MS0uNzc1aC04LjgxYy0uODczIDAtMS41ODMuNzEtMS41ODMgMS41ODNzLjcxIDEuNTgzIDEuNTgzIDEuNTgzSDI4LjdjLjQ4MyAwIC44NzUuMzkyLjg3NS44NzVzLS4zOTIuODc1LS44NzUuODc1aC01Ljg4OGMtMS44MzggMC0zLjMzMy0xLjQ5NS0zLjMzMy0zLjMzMyAwLTEuMDI1LjQ3NS0xLjkzMiAxLjIwNS0yLjU0NC0uNjE1LS42MDUtLjk5OC0xLjQ0NS0uOTk4LTIuMzczIDAtMS4wMjguNDc4LTEuOTM4IDEuMjEyLTIuNTQ5LS42MTEtLjYwNC0uOTktMS40NDEtLjk5LTIuMzY3IDAtMS4xMi41NTktMi4xMDggMS40MDktMi43MTMtLjUyNC0uNTg5LS44NTItMS4zNTYtLjg1Mi0yLjIwNCAwLTEuODM4IDEuNDk1LTMuMzMzIDMuMzMzLTMuMzMzaDUuNDg0YzEuMTcgMCAyLjI2OS42MjUgMi44NjcgMS42MzIuMjQ3LjQxNS4xMS45NTItLjMwNSAxLjE5OS0uNDE2LjI0NS0uOTUzLjExLTEuMTk5LS4zMDUtLjI4NS0uNDc5LS44MDgtLjc3Ni0xLjM2My0uNzc2aC01LjQ4NGMtLjg3MyAwLTEuNTgzLjcxLTEuNTgzIDEuNTgzcy43MSAxLjU4MyAxLjU4MyAxLjU4M2g2LjUwNmMxLjE3IDAgMi4yNy42MjYgMi44NjcgMS42MzMuMjQ3LjQxNi4xMS45NTMtLjMwNSAxLjE5OS0uNDE5LjI1MS0uOTU0LjExLTEuMTk5LS4zMDUtLjI4OS0uNDg3LS43OTktLjc3Ny0xLjM2My0uNzc3aC03LjA2M2MtLjg3MyAwLTEuNTgzLjcxMS0xLjU4MyAxLjU4NHMuNzEgMS41ODMgMS41ODMgMS41ODNoOC4wOTFjMS4xNyAwIDIuMjY5LjYyNSAyLjg2NyAxLjYzMi4yNDcuNDE1LjExLjk1Mi0uMzA1IDEuMTk5LS40MTcuMjQ2LS45NTMuMTEtMS4xOTktLjMwNS0uMjg5LS40ODYtLjc5OS0uNzc2LTEuMzYzLS43NzZIMjMuMDJjLS44NzMgMC0xLjU4My43MS0xLjU4MyAxLjU4M3MuNzA5IDEuNTg0IDEuNTgzIDEuNTg0eiIvPjwvc3ZnPg==","🔥":"data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAzNiAzNiI+PHBhdGggZmlsbD0iI0Y0OTAwQyIgZD0iTTM1IDE5YzAtMi4wNjItLjM2Ny00LjAzOS0xLjA0LTUuODY4LS40NiA1LjM4OS0zLjMzMyA4LjE1Ny02LjMzNSA2Ljg2OC0yLjgxMi0xLjIwOC0uOTE3LTUuOTE3LS43NzctOC4xNjQuMjM2LTMuODA5LS4wMTItOC4xNjktNi45MzEtMTEuNzk0IDIuODc1IDUuNS4zMzMgOC45MTctMi4zMzMgOS4xMjUtMi45NTguMjMxLTUuNjY3LTIuNTQyLTQuNjY3LTcuMDQyLTMuMjM4IDIuMzg2LTMuMzMyIDYuNDAyLTIuMzMzIDkgMS4wNDIgMi43MDgtLjA0MiA0Ljk1OC0yLjU4MyA1LjIwOC0yLjg0LjI4LTQuNDE4LTMuMDQxLTIuOTYzLTguMzMzQzIuNTIgMTAuOTY1IDEgMTQuODA1IDEgMTljMCA5LjM4OSA3LjYxMSAxNyAxNyAxN3MxNy03LjYxMSAxNy0xN3oiLz48cGF0aCBmaWxsPSIjRkZDQzREIiBkPSJNMjguMzk0IDIzLjk5OWMuMTQ4IDMuMDg0LTIuNTYxIDQuMjkzLTQuMDE5IDMuNzA5LTIuMTA2LS44NDMtMS41NDEtMi4yOTEtMi4wODMtNS4yOTFzLTIuNjI1LTUuMDgzLTUuNzA4LTZjMi4yNSA2LjMzMy0xLjI0NyA4LjY2Ny0zLjA4IDkuMDg0LTEuODcyLjQyNi0zLjc1My0uMDAxLTMuOTY4LTQuMDA3QzcuMzUyIDIzLjY2OCA2IDI2LjY3NiA2IDMwYzAgLjM2OC4wMjMuNzMuMDU1IDEuMDlDOS4xMjUgMzQuMTI0IDEzLjM0MiAzNiAxOCAzNnM4Ljg3NS0xLjg3NiAxMS45NDUtNC45MWMuMDMyLS4zNi4wNTUtLjcyMi4wNTUtMS4wOSAwLTIuMTg3LS41ODQtNC4yMzYtMS42MDYtNi4wMDF6Ii8+PC9zdmc+","🥰":"data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAzNiAzNiI+PGNpcmNsZSBmaWxsPSIjRkZDQzREIiBjeD0iMTgiIGN5PSIxOCIgcj0iMTgiLz48cGF0aCBmaWxsPSIjNjY0NTAwIiBkPSJNMTYgMTYuOTU4Yy0uNDE5IDAtLjgwOS0uMjY1LS45NDktLjY4NC0uMjAzLS41OTktMS4wMTgtMi4zMTYtMi4wNTEtMi4zMTYtMS4wNjIgMC0xLjg4OCAxLjgyNy0yLjA1MSAyLjMxNi0uMTc1LjUyMy0uNzM4LjgwOC0xLjI2NS42MzItLjUyNC0uMTc0LS44MDctLjc0MS0uNjMyLTEuMjY1LjEyNS0uMzc3IDEuMzA0LTMuNjg0IDMuOTQ5LTMuNjg0czMuODIzIDMuMzA3IDMuOTQ5IDMuNjg0Yy4xNzUuNTI0LS4xMDggMS4wOTEtLjYzMiAxLjI2NS0uMTA2LjAzNi0uMjEzLjA1Mi0uMzE4LjA1MnptMTAgMGMtLjQxOSAwLS44MDktLjI2NS0uOTQ4LS42ODQtLjIwMy0uNTk5LTEuMDE5LTIuMzE2LTIuMDUyLTIuMzE2LTEuMDYyIDAtMS44ODkgMS44MjctMi4wNTIgMi4zMTYtLjE3NS41MjMtLjczNi44MDgtMS4yNjUuNjMyLS41MjMtLjE3NC0uODA3LS43NDEtLjYzMi0xLjI2NS4xMjUtLjM3NyAxLjMwNC0zLjY4NCAzLjk0OC0zLjY4NHMzLjgyMyAzLjMwNyAzLjk0OCAzLjY4NGMuMTc1LjUyNC0uMTA4IDEuMDkxLS42MzIgMS4yNjUtLjEwNC4wMzYtLjIxLjA1Mi0uMzE1LjA1MnptMS4zMzUgMy43MzNjLS4xNzgtLjE2MS0uNDQ0LS4xNzEtLjYzNS0uMDI5LS4wMzkuMDI5LTMuOTIyIDIuOS04LjcgMi45LTQuNzY2IDAtOC42NjItMi44NzEtOC43LTIuOS0uMTkxLS4xNDItLjQ1Ny0uMTMtLjYzNS4wMjktLjE3Ny4xNi0uMjE3LjQyNC0uMDk0LjYyOC4xMjkuMjE1IDMuMjE3IDUuMjQzIDkuNDI5IDUuMjQzczkuMzAxLTUuMDI4IDkuNDI5LTUuMjQzYy4xMjMtLjIwNS4wODQtLjQ2Ny0uMDk0LS42Mjh6Ii8+PHBhdGggZmlsbD0iI0ZGQUMzMyIgZD0iTTIxLjIyOSAzLjk0N2MwIC4yNC4wMy40NzIuMDgyLjY5Ni40MjUgMi42NDMgMy4zNjQgNS40MzEgNS40NyA2LjE5NyAxLjY2NS0uNjA1IDMuODQ2LTIuNDc2IDQuODk4LTQuNTM5QzI5LjU5IDMuODYxIDI2Ljg2IDEuOTg3IDIzLjc1LjkzOWMtMS40MzIuMjU3LTIuNTIxIDEuNTAyLTIuNTIxIDMuMDA4em0tNy40ODYgMjUuMTMxYy4wNTctLjI0Mi4wOS0uNDk0LjA5LS43NTQgMC0xLjgzMy0xLjQ4Ni0zLjMxOS0zLjMxOS0zLjMxOS0xLjExMyAwLTIuMDk0LjU0OS0yLjY5NyAxLjM4OS0uNjAyLS44MzktMS41ODQtMS4zODktMi42OTctMS4zODktMS4yNDEgMC0yLjMxMS42ODktMi44OCAxLjY5OCAxLjgyNCAzLjI5NSA0LjY1IDUuOTU3IDguMDY4IDcuNTc0IDEuNjM3LTEuMzUxIDMuMTMxLTMuMzA3IDMuNDM1LTUuMTk5em0yMC41NTgtMy40MzZjLS4yODItLjk1LTEuMTUyLTEuNjQ3LTIuMTk0LTEuNjQ3LS43NzEgMC0xLjQ1MS4zOC0xLjg2OC45NjItLjQxNy0uNTgyLTEuMDk3LS45NjItMS44NjgtLjk2Mi0xLjI3IDAtMi4yOTkgMS4wMjktMi4yOTkgMi4yOTkgMCAuMTguMDIzLjM1NC4wNjIuNTIyLjMwNyAxLjkwNSAyLjM0OCAzLjg5NiAzLjkwOSA0LjU2MSAxLjc3Ni0xLjYgMy4yMzEtMy41NDcgNC4yNTgtNS43MzV6Ii8+PHBhdGggZmlsbD0iI0REMkU0NCIgZD0iTTMzLjYyNSAzLjI2OWMwLTEuNjkyLTEuMzcyLTMuMDYzLTMuMDYzLTMuMDYzLTEuMDI3IDAtMS45MzMuNTA3LTIuNDg5IDEuMjgyQzI3LjUxNy43MTMgMjYuNjExLjIwNiAyNS41ODQuMjA2Yy0xLjY5MiAwLTMuMDYzIDEuMzcxLTMuMDYzIDMuMDYzIDAgLjI0LjAzLjQ3Mi4wODIuNjk2LjQyNiAyLjY0MyAzLjM2NCA1LjQzMSA1LjQ3IDYuMTk3IDIuMTA2LS43NjYgNS4wNDQtMy41NTQgNS40NjktNi4xOTYuMDUzLS4yMjUuMDgzLS40NTcuMDgzLS42OTd6TTEyLjIwOCAyOC40MDhjMC0xLjgzMy0xLjQ4Ni0zLjMxOS0zLjMxOS0zLjMxOS0xLjExMyAwLTIuMDk0LjU0OS0yLjY5NyAxLjM4OS0uNjAyLS44NC0xLjU4NC0xLjM4OS0yLjY5Ny0xLjM4OS0xLjgzMyAwLTMuMzE5IDEuNDg2LTMuMzE5IDMuMzE5IDAgLjI2LjAzMy41MTEuMDg5Ljc1NC40NjEgMi44NjMgMy42NDQgNS44ODQgNS45MjYgNi43MTQgMi4yODItLjgyOSA1LjQ2NS0zLjg1IDUuOTI2LTYuNzEzLjA1OC0uMjQ0LjA5MS0uNDk2LjA5MS0uNzU1em0yMy43NC0yLjI4MWMwLTEuMjctMS4wMjktMi4yOTktMi4yOTktMi4yOTktLjc3MSAwLTEuNDUxLjM4LTEuODY4Ljk2Mi0uNDE3LS41ODItMS4wOTctLjk2Mi0xLjg2OC0uOTYyLTEuMjcgMC0yLjI5OSAxLjAyOS0yLjI5OSAyLjI5OSAwIC4xOC4wMjMuMzU0LjA2Mi41MjIuMzE5IDEuOTgzIDIuNTI0IDQuMDc2IDQuMTA1IDQuNjUgMS41OC0uNTc0IDMuNzg2LTIuNjY3IDQuMTA0LTQuNjUuMDQtLjE2OC4wNjMtLjM0Mi4wNjMtLjUyMnoiLz48L3N2Zz4=","👏":"data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAzNiAzNiI+PHBhdGggZmlsbD0iI0VGOTY0NSIgZD0iTTMyLjMwMiAyNC4zNDdjLS42OTUtMS4wMS0uMzA3LTIuNDctLjQ4LTQuMDgyLS4xNzgtMi42My0xLjMwOC01LjE3OC0zLjUtNy4yMTZsLTcuNDY2LTYuOTQycy0xLjQ3MS0xLjM2OS0yLjg0MS4xMDNjLTEuMzY4IDEuNDcxLjEwNCAyLjg0LjEwNCAyLjg0bDMuMTU0IDIuOTM0IDIuNzM0IDIuNTQycy0uNjg1LjczNi0zLjcxMS0yLjA3OGwtMTAuMjItOS41MDZzLTEuNDczLTEuMzY4LTIuODQyLjEwNGMtMS4zNjggMS40NzEuMTAzIDIuODQuMTAzIDIuODRsOS42NjQgOC45ODljLS4wMjEtLjAyLS43MzEuNjkyLS43NDQuNjhMNS45MTcgNS45MzhzLTEuNDcyLTEuMzY5LTIuODQxLjEwM2MtMS4zNjkgMS40NzIuMTAzIDIuODQuMTAzIDIuODRMMTMuNTIgMTguNWMuMDEyLjAxMi0uNjU0Ljc2NC0uNjM0Ljc4M2wtOC45Mi04LjI5OHMtMS40NzItMS4zNjktMi44NDEuMTAzYy0xLjM2OSAxLjQ3Mi4xMDMgMi44NDEuMTAzIDIuODQxbDkuNDg0IDguODJjLjA4Ny4wODEtLjUuOTA4LS4zOTEgMS4wMDlsLTYuODM0LTYuMzU2cy0xLjQ3Mi0xLjM2OS0yLjg0MS4xMDRjLTEuMzY5IDEuNDcyLjEwMyAyLjg0MS4xMDMgMi44NDFMMTEuODk2IDMwLjcxYzEuODYxIDEuNzMxIDMuNzcyIDIuNjA3IDYuMDc2IDIuOTI4LjQ2OS4wNjUgMS4wNjkuMDY1IDEuMzE1LjA5Ni43NzcuMDk4IDEuNDU5LjM3NCAyLjM3Mi45MzQgMS4xNzUuNzIgMi45MzggMS4wMiAzLjk1MS0uMDYzbDMuNDU0LTMuNjk1IDMuMTg5LTMuNDEyYzEuMDEyLTEuMDgyLjgzMS0yLjAxNi4wNDktMy4xNTF6Ii8+PHBhdGggZD0iTTEuOTU2IDM1LjAyNmMtLjI1NiAwLS41MTItLjA5OC0uNzA3LS4yOTMtLjM5MS0uMzkxLS4zOTEtMS4wMjMgMC0xLjQxNEw0LjggMjkuNzdjLjM5MS0uMzkxIDEuMDIzLS4zOTEgMS40MTQgMHMuMzkxIDEuMDIzIDAgMS40MTRsLTMuNTUxIDMuNTVjLS4xOTUuMTk1LS40NTEuMjkyLS43MDcuMjkyem02Ljc0Ni45MjJjLS4xMDkgMC0uMjIxLS4wMTgtLjMzMS0uMDU2LS41MjEtLjE4Mi0uNzk2LS43NTItLjYxMy0xLjI3NGwuOTcxLTIuNzczYy4xODItLjUyMS43NTMtLjc5NSAxLjI3NC0uNjE0LjUyMS4xODMuNzk2Ljc1My42MTMgMS4yNzRsLS45NzEgMi43NzNjLS4xNDQuNDEyLS41My42Ny0uOTQzLjY3em0tNy42NjctNy42NjdjLS40MTIgMC0uNzk4LS4yNTctLjk0My0uNjY3LS4xODQtLjUyMS4wODktMS4wOTIuNjEtMS4yNzZsMi40OTUtLjg4MWMuNTIzLS4xOCAxLjA5Mi4wOTEgMS4yNzYuNjEuMTg0LjUyMS0uMDg5IDEuMDkyLS42MSAxLjI3NmwtMi40OTUuODgxYy0uMTExLjAzOS0uMjIzLjA1Ny0uMzMzLjA1N3ptMjkuNDYtMjEuNzY3Yy0uMjU2IDAtLjUxMi0uMDk4LS43MDctLjI5My0uMzkxLS4zOTEtLjM5MS0xLjAyNCAwLTEuNDE1bDMuNTUyLTMuNTVjLjM5MS0uMzkgMS4wMjMtLjM5IDEuNDE0IDBzLjM5MSAxLjAyNCAwIDEuNDE1bC0zLjU1MiAzLjU1Yy0uMTk1LjE5Ni0uNDUxLjI5My0uNzA3LjI5M3ptLTQuMTY0LTEuNjk3Yy0uMTA5IDAtLjIyMS0uMDE5LS4zMy0uMDU3LS41MjEtLjE4Mi0uNzk2LS43NTItLjYxNC0xLjI3NGwuOTctMi43NzNjLjE4My0uNTIxLjc1Mi0uNzk2IDEuMjc0LS42MTQuNTIxLjE4Mi43OTYuNzUyLjYxNCAxLjI3NGwtLjk3IDIuNzczYy0uMTQ0LjQxMy0uNTMxLjY3MS0uOTQ0LjY3MXptNi4xNDMgNS43NzRjLS40MTIgMC0uNzk4LS4yNTctLjk0My0uNjY3LS4xODQtLjUyMS4wOS0xLjA5Mi42MS0xLjI3NmwyLjQ5NC0uODgxYy41MjItLjE4NSAxLjA5Mi4wOSAxLjI3Ni42MS4xODQuNTIxLS4wOSAxLjA5Mi0uNjEgMS4yNzZsLTIuNDk0Ljg4MWMtLjExMS4wMzktLjIyMy4wNTctLjMzMy4wNTd6IiBmaWxsPSIjRkE3NDNFIi8+PHBhdGggZmlsbD0iI0ZGREI1RSIgZD0iTTM1LjM5IDIzLjgyMmMtLjY2MS0xLjAzMi0uMjI0LTIuNDc5LS4zNDItNC4wOTYtLjA5LTIuNjM0LTEuMTMzLTUuMjE5LTMuMjU1LTcuMzNsLTcuMjI4LTcuMTg5cy0xLjQyNC0xLjQxNy0yLjg0My4wMDhjLTEuNDE3IDEuNDI0LjAwOCAyLjg0Mi4wMDggMi44NDJsMy4wNTQgMy4wMzkgMi42NDYgMi42MzJzLS43MS43MTItMy42MzktMi4yMDJjLTIuOTMxLTIuOTE1LTkuODk0LTkuODQ1LTkuODk0LTkuODQ1cy0xLjQyNS0xLjQxNy0yLjg0My4wMDhjLTEuNDE4IDEuNDI0LjAwNyAyLjg0MS4wMDcgMi44NDFsOS4zNTYgOS4zMWMtLjAyLS4wMi0uNzU0LjY2Ny0uNzY3LjY1NEw5LjY0IDQuNTM0cy0xLjQyNS0xLjQxOC0yLjg0My4wMDdjLTEuNDE3IDEuNDI1LjAwNyAyLjg0Mi4wMDcgMi44NDJsMTAuMDExIDkuOTYyYy4wMTIuMDEyLS42OC43NDEtLjY2Ljc2MUw3LjUyIDkuNTEzcy0xLjQyNS0xLjQxNy0yLjg0My4wMDguMDA3IDIuODQzLjAwNyAyLjg0M2w5LjE4MSA5LjEzNWMuMDg0LjA4My0uNTMuODkxLS40MjUuOTk2bC02LjYxNi02LjU4M3MtMS40MjUtMS40MTctMi44NDMuMDA4LjAwNyAyLjg0My4wMDcgMi44NDNsMTAuNzkgMTAuNzMyYzEuODAyIDEuNzkzIDMuNjgyIDIuNzMyIDUuOTc0IDMuMTMxLjQ2Ny4wODEgMS4wNjcuMTAxIDEuMzExLjE0Ljc3My4xMjQgMS40NDUuNDIzIDIuMzQgMS4wMTQgMS4xNS43NTkgMi45MDIgMS4xMTggMy45NTEuMDdsMy41NzctMy41NzYgMy4zMDItMy4zMDJjMS4wNDktMS4wNS45LTEuOTkuMTU3LTMuMTV6Ii8+PC9zdmc+","😁":"data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAzNiAzNiI+PHBhdGggZmlsbD0iI0ZGQ0M0RCIgZD0iTTM2IDE4YzAgOS45NDEtOC4wNTkgMTgtMTggMTgtOS45NCAwLTE4LTguMDU5LTE4LTE4QzAgOC4wNiA4LjA2IDAgMTggMGM5Ljk0MSAwIDE4IDguMDYgMTggMTgiLz48cGF0aCBmaWxsPSIjNjY0NTAwIiBkPSJNMTYgMThjLS40MTkgMC0uODA5LS4yNjUtLjk0OS0uNjg0QzE0Ljg0OCAxNi43MTcgMTQuMDM0IDE1IDEzIDE1Yy0xLjA2MiAwLTEuODg4IDEuODI3LTIuMDUxIDIuMzE2LS4xNzUuNTIzLS43MzguODA4LTEuMjY1LjYzMi0uNTI0LS4xNzQtLjgwNy0uNzQxLS42MzItMS4yNjVDOS4xNzcgMTYuMzA3IDEwLjM1NiAxMyAxMyAxM3MzLjgyMyAzLjMwNyAzLjk0OSAzLjY4NGMuMTc1LjUyNC0uMTA4IDEuMDkxLS42MzIgMS4yNjUtLjEwNi4wMzQtLjIxMy4wNTEtLjMxNy4wNTF6bTEwIDBjLS40MTkgMC0uODA5LS4yNjUtLjk0OC0uNjg0QzI0Ljg0OSAxNi43MTcgMjQuMDMzIDE1IDIzIDE1Yy0xLjA2MiAwLTEuODg5IDEuODI3LTIuMDUyIDIuMzE2LS4xNzUuNTIzLS43MzYuODA4LTEuMjY1LjYzMi0uNTIzLS4xNzQtLjgwNy0uNzQxLS42MzItMS4yNjVDMTkuMTc3IDE2LjMwNyAyMC4zNTUgMTMgMjMgMTNzMy44MjMgMy4zMDcgMy45NDggMy42ODRjLjE3NS41MjQtLjEwOCAxLjA5MS0uNjMyIDEuMjY1LS4xMDUuMDM0LS4yMTIuMDUxLS4zMTYuMDUxem0tOCA0Yy0zLjYyMyAwLTYuMDI3LS40MjItOS0xLS42NzktLjEzMS0yIDAtMiAyIDAgNCA0LjU5NSA5IDExIDkgNi40MDQgMCAxMS01IDExLTkgMC0yLTEuMzIxLTIuMTMyLTItMi0yLjk3My41NzgtNS4zNzcgMS05IDF6Ii8+PHBhdGggZmlsbD0iI0ZGRiIgZD0iTTkgMjNzMyAxIDkgMSA5LTEgOS0xLTEuMzQ0IDYuNzUtOSA2Ljc1UzkgMjMgOSAyM3oiLz48cGF0aCBmaWxsPSIjNjY0NTAwIiBkPSJNMTggMjcuNTk0Yy0zLjU5NiAwLTYuMjcyLS4zNzItNy45MzctLjc0NWwtLjgyNS0xLjg3MWMuODIzLjMxMiAzLjg4OS44OTcgOC43NjMuODk3IDQuOTU0IDAgOC4wMzctLjYxNiA4Ljg2NC0uOTM4bC0uNzAxIDEuODQyYy0xLjYzNC4zOC00LjQxOS44MTUtOC4xNjQuODE1eiIvPjwvc3ZnPg=="};
function reactImg(e,s){var src=REACT_IMG[e];if(src)return '<img src="'+src+'" alt="'+e+'" style="width:'+s+'px;height:'+s+'px;display:block;pointer-events:none;filter:drop-shadow(0 2px 5px rgba(0,0,0,.3))">';return e;}
// Emoji reactions
function toggleReactions() {
  const bar = document.getElementById("reactionBar");
  if (bar.style.display === "flex") bar.style.display = "none";
  else { bar.style.display = "flex"; bar.style.gap = "4px"; }
}

function sendReaction(emoji) {
  document.getElementById("reactionBar").style.display = "none";
  if (meetingState.ws && meetingState.ws.readyState === 1) {
    meetingState.ws.send(JSON.stringify({ type: "reaction", emoji, name: currentUser?.name || "مهمان" }));
  }
  try { showReaction(emoji, currentUser?.name || "شما"); } catch(e) {}
}

const HAND_ICON = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7 11V5a1.5 1.5 0 013 0v6M10 11V3.5a1.5 1.5 0 013 0V11M13 11V5a1.5 1.5 0 013 0v8a6 6 0 01-6 6h-1a6 6 0 01-5-2.7L3 13a1.5 1.5 0 012.2-2L7 13"/></svg>';

function injectReactCss() {
  if (document.getElementById("reactCss")) return;
  const st = document.createElement("style");
  st.id = "reactCss";
  // base keyframes are kept for desktop browsers, but the actual animation is
  // driven by JS below — CSS animations freeze on some Android WebViews
  // (Samsung "remove animations", battery saver, old renderers) and the
  // sticker just sits there stuck. requestAnimationFrame always plays.
  st.textContent = "@keyframes reactFloat{0%{transform:translateY(0) scale(.6);opacity:0}15%{opacity:1}100%{transform:translateY(-280px) scale(1.2) rotate(14deg);opacity:0}}";
  document.head.appendChild(st);
}

// JS-driven float animation: from 0 to 1 over dur seconds.
// 0-15%  : fade in + scale up, 15-70% : float up, 70-100% : fade out.
function reactAnimate(el, dur, delay) {
  const t0 = performance.now() + delay * 1000;
  el.style.opacity = "0";
  function step(now) {
    let t = (now - t0) / (dur * 1000);
    if (t < 0) { requestAnimationFrame(step); return; }
    if (t >= 1) { try { el.remove(); } catch (e) {} return; }
    let op, y, sc, rot;
    if (t < 0.15) { op = t / 0.15; sc = 0.6 + 0.6 * op; }
    else {
      op = 1;
      if (t < 0.7) sc = 1.2;
      else { op = 1 - (t - 0.7) / 0.3; sc = 1.2; }
    }
    y = -280 * Math.min(1, Math.max(0, (t - 0.05) / 0.95));
    rot = 14 * Math.min(1, t);
    el.style.opacity = op.toFixed(3);
    el.style.transform = "translateY(" + y.toFixed(1) + "px) scale(" + sc.toFixed(3) + ") rotate(" + rot.toFixed(1) + "deg)";
    requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

function reactHost() {
  return document.getElementById("videoGrid")
      || document.querySelector(".meeting-page")
      || document.body;
}

function showReaction(emoji, name) {
  const grid = reactHost();
  if (!grid) return;
  injectReactCss();
  try { grid.style.position = "relative"; } catch (e) {}
  for (let i = 0; i < 7; i++) {
    const p = document.createElement("div");
    const size = 34 + Math.round(Math.random() * 22);
    const left = 15 + Math.random() * 70;
    const dur = 2.2 + Math.random() * 1.2;
    p.innerHTML = reactImg(emoji, size);
    p.style.cssText = "position:absolute;bottom:12px;left:" + left + "%;pointer-events:none;z-index:60;opacity:0;will-change:transform,opacity";
    grid.appendChild(p);
    reactAnimate(p, dur, i * 0.14);
    setTimeout(function() { try { p.remove(); } catch (e) {} }, 5200);
  }
  const lab = document.createElement("div");
  lab.textContent = name || "";
  lab.style.cssText = "position:absolute;bottom:4px;left:50%;transform:translateX(-50%);color:#fff;background:rgba(0,0,0,.6);padding:2px 10px;border-radius:10px;font-size:12px;pointer-events:none;z-index:61";
  grid.appendChild(lab);
  setTimeout(function() { try { lab.remove(); } catch (e) {} }, 2500);
}

// ---- 2) Network quality dot on each person's tile (green / yellow / red), from real connection stats
const netPrev = new Map();
function startQualityMonitor() {
  if (window.qualityTimer) return;
  window.qualityTimer = setInterval(checkNetwork, 3000);
}

async function checkNetwork() {
  if (currentPage !== "meeting" || !meetingState.peers) return;
  for (const [guestId, peer] of meetingState.peers) {
    try {
      const st = await peer.pc.getStats();
      let rtt = null, lost = 0, recv = 0;
      st.forEach(function(r) {
        if (r.type === "candidate-pair" && r.nominated && r.state === "succeeded") rtt = (r.currentRoundTripTime || 0) * 1000;
        if (r.type === "inbound-rtp" && r.kind === "video") { lost = r.packetsLost || 0; recv = r.packetsReceived || 0; }
      });
      const prev = netPrev.get(guestId) || { lost: 0, recv: 0 };
      const dl = Math.max(0, lost - prev.lost), dr = Math.max(0, recv - prev.recv);
      netPrev.set(guestId, { lost: lost, recv: recv });
      const loss = (dl + dr) > 0 ? dl * 100 / (dl + dr) : 0;
      const level = rtt === null ? "gray" : (rtt < 150 && loss < 2) ? "green" : (rtt < 300 && loss < 5) ? "yellow" : "red";
      paintNetDot(guestId, level, rtt);
    } catch(e) {}
  }
}

function paintNetDot(guestId, level, rtt) {
  const tile = document.getElementById("tile-" + guestId);
  if (!tile) return;
  let dot = tile.querySelector(".net-dot");
  if (!dot) {
    dot = document.createElement("span");
    dot.className = "net-dot";
    dot.style.cssText = "position:absolute;top:10px;right:10px;width:12px;height:12px;border-radius:50%;z-index:5;box-shadow:0 0 0 2px rgba(0,0,0,.4)";
    tile.appendChild(dot);
  }
  const colors = { green: "#34a853", yellow: "#fbbc04", red: "#ea4335", gray: "#9aa0a6" };
  dot.style.background = colors[level];
  dot.title = rtt === null ? "" : Math.round(rtt) + " ms";
}


function endMeetingForAll() {
  if (!confirm(i18n.lang === "fa" ? "جلسه برای همه بسته شود؟" : "End the meeting for everyone?")) return;
  sendWs({ type: "end-meeting" });
}


// ==================== Background Call Keep-Alive & Call Notifications ====================
var callKeepAlive = {
  _ac: null, _lock: null, _notif: null, _room: "", _title: "", active: false,
  _silent: "data:audio/wav;base64," + "UklGRkQDAABXQVZFZm10IBAAAAABAAEAoA8AAKAPAAABAAgAZGF0YSADAACAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgA==",
  start: function(roomTitle) {
    this.stop();
    this.active = true;
    this._title = roomTitle || "";
    // Android app (iromeet APK): keep the meeting alive in the background via a foreground service
    try { if (window.AndroidIromeet) { if (window.AndroidIromeet.cancelRinging) window.AndroidIromeet.cancelRinging(); if (window.AndroidIromeet.meetingStart) window.AndroidIromeet.meetingStart(roomTitle || "جلسه"); } } catch(e) {}
    try { if ("Notification" in window && Notification.permission === "default") Notification.requestPermission(); } catch(e) {}
    // 1) Silent looping audio keeps the audio session (and the PWA process) alive in background
    try {
      var AC = window.AudioContext || window.webkitAudioContext;
      if (AC) {
        this._ac = new AC();
        var ac = this._ac;
        var buf = ac.createBuffer(1, 4000, 4000); // 0.2s of silence
        var d = buf.getChannelData(0);
        for (var i = 0; i < d.length; i++) d[i] = Math.sin(i / 20) * 0.000001;
        var src = ac.createBufferSource();
        src.buffer = buf; src.loop = true;
        var g = ac.createGain(); g.gain.value = 0.0001;
        src.connect(g); g.connect(ac.destination);
        src.start(0);
        this._src = src;
        if (ac.state === "suspended") ac.resume().catch(function(){});
      }
    } catch(e) {}
    // 2) MediaSession "playing" shows the ongoing call chip in the notification shade
    try {
      if (navigator.mediaSession) {
        navigator.mediaSession.metadata = new MediaMetadata({ title: roomTitle || "Irovan Meet", artist: "Irovan Meet" });
        navigator.mediaSession.playbackState = "playing";
      }
    } catch(e) {}
    // 3) Screen Wake Lock so the call screen does not sleep mid-call
    try {
      if ("wakeLock" in navigator) navigator.wakeLock.request("screen").then(function(l){ callKeepAlive._lock = l; }).catch(function(){});
    } catch(e) {}
    // 4) Show / hide the ongoing-call notification when the app goes to background
    if (!this._visHook) {
      this._visHook = true;
      var self = this;
      document.addEventListener("visibilitychange", function() {
        if (!self.active) return;
        if (document.hidden) self.showOngoing(); else self.hideOngoing();
      });
    }
    if (document.hidden) this.showOngoing();
  },
  showOngoing: function() {
    if (!this.active || !("Notification" in window) || Notification.permission !== "granted") return;
    var self = this;
    try {
      navigator.serviceWorker.ready.then(function(reg) {
        reg.showNotification((self._title || "جلسه") + " — در حال تماس", {
          tag: "irovan-call", ongoing: true, silent: true,
          body: "تماس فعال است. برای بازگشت ضربه بزنید.",
          icon: "/icon-192.png", badge: "/icon-192.png",
          data: { roomId: self._room }
        });
      }).catch(function(){ 
        try { self._notif = new Notification((self._title || "جلسه") + " — در حال تماس", { tag: "irovan-call", ongoing: true, silent: true, icon: "/icon-192.png" }); } catch(e2) {}
      });
    } catch(e) {}
  },
  hideOngoing: function() {
    try {
      if (navigator.serviceWorker) navigator.serviceWorker.getNotifications({ tag: "irovan-call" }).then(function(ns){ ns.forEach(function(n){ n.close(); }); });
      if (this._notif) { this._notif.close(); this._notif = null; }
    } catch(e) {}
  },
  incoming: function(fromName, text) {
    // Android app: a message containing a room link rings like a native call, other messages become notifications
    var _t = String(text || "");
    var _am = window.AndroidIromeet;
    if (_am && _am.incomingCall) {
      if ((_t.indexOf("/?room=") >= 0 || _t.indexOf("/j/") >= 0)) { try { _am.incomingCall(fromName || "تماس ورودی", _t.trim()); } catch(e) {} return; }
      if (document.hidden && _am.messageNotify) { try { _am.messageNotify(fromName || "پیام جدید", _t.slice(0, 120)); } catch(e) {} return; }
      return;
    }
    if (!document.hidden || !("Notification" in window) || Notification.permission !== "granted") return;
    try {
      navigator.serviceWorker.ready.then(function(reg) {
        reg.showNotification(fromName, {
          tag: "irovan-incoming", silent: false,
          body: text || "درخواست ورود به جلسه",
          icon: "/icon-192.png", badge: "/icon-192.png",
          vibrate: [400, 200, 400, 200, 400]
        });
      }).catch(function() {
        try { new Notification(fromName, { body: text || "", tag: "irovan-incoming", vibrate: [400,200,400] }); } catch(e) {}
      });
    } catch(e) {}
  },
  stop: function() {
    this.active = false;
    try { if (window.AndroidIromeet && window.AndroidIromeet.meetingStop) window.AndroidIromeet.meetingStop(); } catch(e) {}
    this.hideOngoing();
    try { if (this._src) { this._src.stop(); this._src = null; } } catch(e) {}
    try { if (this._ac) { this._ac.close(); this._ac = null; } } catch(e) {}
    try { if (this._lock) { this._lock.release(); this._lock = null; } } catch(e) {}
    try { if (navigator.mediaSession) { navigator.mediaSession.playbackState = "none"; navigator.mediaSession.metadata = null; } } catch(e) {}
  }
};
window.callKeepAlive = callKeepAlive;

if (navigator.serviceWorker && !window.__swMsgHook) {
  window.__swMsgHook = true;
  navigator.serviceWorker.addEventListener("message", function(ev) {
    if (ev.data && ev.data.type === "irovan-end-call" && currentPage === "meeting") { try { leaveMeeting(); } catch(e) {} }
  });
}
function leaveMeeting() {
  try { sessionStorage.removeItem("meetRejoin"); } catch(e) {}
  try { if (window.__rejoinBump) { clearInterval(window.__rejoinBump); window.__rejoinBump = null; } } catch(e) {}
  try { callKeepAlive.stop(); } catch(e) {}
  try { if (navigator.serviceWorker) navigator.serviceWorker.controller && navigator.serviceWorker.controller.postMessage({ type: "irovan-close-notifs" }); } catch(e) {}

  featCleanup();
  stopPing();
  // Tell the server we are leaving INTENTIONALLY so the seat is dropped
  // immediately and the host sees "left the meeting", not "connecting..."
  try { if (meetingState.ws && meetingState.ws.readyState === 1) meetingState.ws.send(JSON.stringify({ type: "leave" })); } catch(e) {}
  if (meetingState._echoGuard) { try { clearInterval(meetingState._echoGuard.timer); meetingState._echoGuard.ctx.close(); } catch(e) {} meetingState._echoGuard = null; }
  if (meetingState._howlWatch) { try { clearInterval(meetingState._howlWatch.timer); meetingState._howlWatch.ctx.close(); } catch(e) {} meetingState._howlWatch = null; }
  if (meetingState._micGate) { try { clearInterval(meetingState._micGate.timer); meetingState._micGate.ctx.close(); } catch(e) {} meetingState._micGate = null; meetingState._rawMic = null; }
  if (meetingState.ws) { meetingState.ws.close(); meetingState.ws = null; }
  if (meetingState.localStream) { meetingState.localStream.getTracks().forEach(t => t.stop()); meetingState.localStream = null; }
  if (meetingState.screenStream) { meetingState.screenStream.getTracks().forEach(t => t.stop()); meetingState.screenStream = null; }
  if (meetingState.timerInterval) { clearInterval(meetingState.timerInterval); }
  meetingState.peers.forEach(p => { if (p.pc) p.pc.close(); });
  meetingState.peers.clear();
  // Reset cached RTC config so next meeting fetches fresh TURN credentials
  meetingState.rtcConfig = null;
  meetingState.rtcConfigPromise = null;
  meetingState._rtcWarned = false;
  // Remove any lingering reconnect button
  const rc = document.getElementById("reconnectBtn");
  if (rc) rc.remove();
  navigate("home");
}

// ==================== Freemium time limit — REMOVED (meetings are unlimited) ====================

// ==================== Dashboard ====================
function renderDashboard() {
  if (!currentUser) { navigate("login"); return ""; }
  return \`\${renderHeader()}
  <div class="page active">
    <div class="dash-layout">
      <div class="dash-sidebar">
        <div class="item active" onclick="navigate(&#39;dashboard&#39;)">\${SVG.home} \${i18n.t("home")}</div>
        <div class="item" onclick="navigate(&#39;create&#39;)">\${SVG.plus} \${i18n.t("createMeeting")}</div>
        <div class="item" onclick="navigate(&#39;history&#39;)">\${SVG.clipboard} \${i18n.t("history")}</div>
        <div class="item" onclick="navigate(&#39;profile&#39;)">\${SVG.userIcon} \${i18n.t("profile")}</div>
        <div class="item" onclick="navigate(&#39;settings&#39;)">\${SVG.settings} \${i18n.t("settings")}</div>
        \${currentUser?.role === "admin" ? '<div class="item" onclick="navigate(&#39;admin&#39;)">\${SVG.shield} Admin Panel</div>' : ''}
        <div class="item" onclick="doLogout()">\${SVG.logout} \${i18n.t("logout")}</div>
      </div>
      <div class="dash-content">
        <h2>\${i18n.lang==="fa"?"خوش آمدید":"Welcome"}, \${esc(currentUser.name)}</h2>
        <div class="stat-grid" id="dashStats">
          <div class="stat-card"><div class="label">\${i18n.lang==="fa"?"جلسات اخیر":"Recent Meetings"}</div><div class="value" id="statRecent">—</div></div>
          <div class="stat-card"><div class="label">\${i18n.lang==="fa"?"کل جلسات":"Total Meetings"}</div><div class="value" id="statTotal">—</div></div>
        </div>
        <div style="text-align:center;padding:40px">
          <button class="btn-big primary" onclick="navigate(&#39;create&#39;)" style="margin:0 auto">\${SVG.plus} \${i18n.t("createMeeting")}</button>
        </div>
      </div>
    </div>
  </div>\`;
}

async function initDashboard() {
  if (!currentUser) { navigate("login"); return; }
  try {
    const r = await API.req("/api/history");
    if (r.ok) {
      document.getElementById("statRecent").textContent = (r.history || []).length;
      document.getElementById("statTotal").textContent = (r.history || []).length;
    }
  } catch(e) {}
}

// ==================== Profile ====================
function renderProfile() {
  var fa = i18n.lang === "fa";
  var dir = fa ? "rtl" : "ltr";
  // Language and theme now live in the Settings page only
  var prefs =
    (window.__installEv ? settingRow(fa ? "نصب برنامه" : "Install app", '<button class="btn-h primary" onclick="installApp()">' + (fa ? "نصب" : "Install") + '</button>') : "");
  if (!currentUser) {
    // Friendly signed-out profile: warm welcome + what an account unlocks
    const perks = fa ? [
      "جلسه‌های شما ذخیره می‌شوند و همیشه در دسترس‌اند",
      "تاریخچه و مدت هر جلسه را می‌بینید",
      "برای هر جلسه لینک اختصاصی می‌گیرید",
      "دوربین و میکروفون دلخواه‌تان به خاطر سپرده می‌شود"
    ] : [
      "Your meetings are saved and always at hand",
      "See the history and duration of every meeting",
      "Get a personal link for every meeting",
      "Your preferred camera and microphone are remembered"
    ];
    const perkHtml = perks.map(function (t) {
      return '<div style="display:flex;align-items:flex-start;gap:9px;padding:7px 0;font-size:13.5px;line-height:1.7;color:var(--text)"><span style="color:var(--blue);font-weight:700;flex:none">✓</span><span>' + t + '</span></div>';
    }).join("");
    const avSvg = '<svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round"><path d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>';
    return renderHeader() +
      '<div class="page active" dir="' + dir + '"><div class="auth-page"><div class="auth-card">' +
      '<div style="width:72px;height:72px;border-radius:50%;margin:0 auto 12px;background:linear-gradient(135deg,#1a73e8,#4285f4);display:flex;align-items:center;justify-content:center;box-shadow:0 8px 24px rgba(26,115,232,.25)">' + avSvg + '</div>' +
      '<h2 style="text-align:center">' + (fa ? "به Irovan Meet خوش آمدید 👋" : "Welcome to Irovan Meet 👋") + '</h2>' +
      '<p class="sub">' + (fa ? "با ساختن حساب رایگان، این امکانات برای شما فعال می‌شود" : "Create a free account to unlock all features") + '</p>' +
      '<a class="btn-submit" href="/login" style="display:block;text-align:center;text-decoration:none" onclick="event.preventDefault();navigate(&#39;login&#39;)">' + i18n.t("login") + '</a>' +
      '<a class="btn-submit" href="/register" style="display:block;text-align:center;text-decoration:none;margin-top:8px;background:var(--bg-input);color:var(--text)" onclick="event.preventDefault();navigate(&#39;register&#39;)">' + i18n.t("register") + '</a>' +
      '<div style="margin-top:16px;border-top:1px solid var(--border-soft);padding-top:8px">' + perkHtml + '</div>' +
      (prefs ? '<div style="margin-top:8px">' + prefs + '</div>' : "") +
      '<p class="auth-link">' + (fa ? "زبان و حالت نمایش را در" : "Change language and theme in") + ' <a href="/settings" onclick="event.preventDefault();navigate(&#39;settings&#39;)">' + i18n.t("settings") + '</a> ' + (fa ? "می‌توانید عوض کنید" : "") + '</p>' +
      '</div></div></div>' + floatNav("profile");
  }
  const av = currentUser.avatar
    ? '<img src="' + esc(currentUser.avatar) + '" class="av-ring" style="width:104px;height:104px;border-radius:50%;object-fit:cover" alt="">'
    : '<div class="av-ring" style="width:104px;height:104px;border-radius:50%;background:linear-gradient(135deg,#1a73e8,#4285f4);color:#fff;display:flex;align-items:center;justify-content:center;font-size:40px;font-weight:700">' + esc((currentUser.name || "?").charAt(0)) + '</div>';
  return renderHeader() +
    '<div class="page active" dir="' + dir + '"><div class="auth-page"><div class="auth-card wide">' +
    '<h2>' + (fa ? "حساب من" : "My account") + '</h2>' +
    '<div style="display:flex;flex-direction:column;align-items:center;gap:12px;margin:14px 0 18px">' + av +
    '<div class="av-actions"><label class="btn-h">' + SVG.image + (fa ? " گالری" : " Gallery") +
    '<input type="file" accept="image/*" hidden onchange="uploadAvatar(this)"></label>' +
    '<label class="btn-h">' + SVG.cameraIcon + (fa ? " دوربین" : " Camera") +
    '<input type="file" accept="image/*" capture="user" hidden onchange="uploadAvatar(this)"></label></div></div>' +
    '<div class="field"><label>' + i18n.t("name") + '</label><input type="text" id="profName" value="' + esc(currentUser.name) + '"></div>' +
    '<div class="field"><label>' + i18n.t("email") + '</label><input type="email" value="' + esc(currentUser.email) + '" disabled dir="ltr"></div>' +
    '<button class="btn-submit" onclick="saveProfile()">' + (fa ? "ذخیره تغییرات" : "Save Changes") + '</button>' +
    '<div style="margin-top:14px">' + prefs + '</div>' +
    '<button class="btn-submit" style="margin-top:14px;background:#e53935" onclick="doLogout()">' + i18n.t("logout") + '</button>' +
    '</div></div></div>' + floatNav("profile");
}

async function saveProfile() {
  const name = document.getElementById("profName").value.trim();
  if (!name) return toast(i18n.t("name"));
  const r = await API.req("/api/user/profile", "PUT", { name });
  if (r.ok) { currentUser = r.user; toast(i18n.lang === "fa" ? "ذخیره شد" : "Saved"); render(); }
}

// Resize the chosen/captured photo in the browser and store it directly in the profile
function resizeImageToDataUrl(file, size) {
  return new Promise(function(resolve, reject) {
    var url = URL.createObjectURL(file);
    var img = new Image();
    img.onload = function() {
      try {
        var side = Math.min(img.width, img.height);
        var sx = (img.width - side) / 2, sy = (img.height - side) / 2;
        var c = document.createElement("canvas"); c.width = size; c.height = size;
        c.getContext("2d").drawImage(img, sx, sy, side, side, 0, 0, size, size);
        URL.revokeObjectURL(url);
        resolve(c.toDataURL("image/jpeg", 0.86));
      } catch(e) { reject(e); }
    };
    img.onerror = function() { URL.revokeObjectURL(url); reject(new Error("bad image")); };
    img.src = url;
  });
}

async function uploadAvatar(input) {
  var fa = i18n.lang === "fa";
  var file = input.files && input.files[0];
  input.value = "";
  if (!file) return;
  if (file.type && file.type.indexOf("image/") !== 0) return toast(fa ? "فقط فایل تصویری" : "Images only");
  toast(fa ? "در حال ذخیره عکس..." : "Saving photo...");
  try {
    var dataUrl = await resizeImageToDataUrl(file, 320);
    var pr = await API.req("/api/user/profile", "PUT", { avatar: dataUrl });
    if (pr && pr.ok) { currentUser = pr.user; toast(fa ? "عکس پروفایل عوض شد" : "Photo updated"); render(); }
    else toast((pr && pr.error) || (fa ? "ذخیره عکس انجام نشد" : "Could not save photo"));
  } catch(e) {
    toast(fa ? "این تصویر قابل خواندن نیست؛ عکس دیگری را امتحان کنید" : "Could not read this image");
  }
}

// ==================== Live content sharing (images, video, music, PDF, YouTube, Aparat, Instagram) ====================
var presentState = { cur: null, doc: null, page: 1, seq: 0, syncTimer: null, applying: false, media: null };
var PDFJS_SRC = "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js";
var PDFJS_WORKER = "https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js";

function parsePresentUrl(raw) {
  var u;
  try { u = new URL(String(raw || "").trim()); } catch(e) { return null; }
  if (u.protocol !== "https:") return null;
  var host = u.hostname.toLowerCase();
  if (host.indexOf("www.") === 0) host = host.slice(4);
  var segs = u.pathname.split("/").filter(function(x) { return x; });
  var yt = "";
  if (host === "youtu.be") yt = segs[0] || "";
  else if (host === "youtube.com" || host === "m.youtube.com" || host === "music.youtube.com") {
    if (u.pathname === "/watch") yt = u.searchParams.get("v") || "";
    else if (["shorts", "embed", "live", "v"].indexOf(segs[0]) >= 0) yt = segs[1] || "";
  }
  if (yt) return { kind: "embed", provider: "youtube", title: "YouTube", url: "https://www.youtube-nocookie.com/embed/" + encodeURIComponent(yt) + "?autoplay=1&rel=0&playsinline=1" };
  if (host === "aparat.com") {
    var vi = segs.indexOf("v");
    if (vi >= 0 && segs[vi + 1]) return { kind: "embed", provider: "aparat", title: "آپارات", url: "https://www.aparat.com/video/video/embed/videohash/" + encodeURIComponent(segs[vi + 1]) + "/vt/frame" };
  }
  if (host === "instagram.com") {
    var ii = -1;
    ["p", "reel", "reels", "tv"].forEach(function(k) { var x = segs.indexOf(k); if (x >= 0 && ii < 0) ii = x; });
    if (ii >= 0 && segs[ii + 1]) {
      var t = segs[ii] === "p" ? "p" : "reel";
      return { kind: "embed", provider: "instagram", title: "Instagram", url: "https://www.instagram.com/" + t + "/" + encodeURIComponent(segs[ii + 1]) + "/embed" };
    }
  }
  var last = segs.length ? segs[segs.length - 1] : "";
  var dot = last.lastIndexOf(".");
  var ext = dot >= 0 ? last.slice(dot + 1).toLowerCase() : "";
  var kind = "";
  if (["jpg", "jpeg", "png", "gif", "webp", "avif", "svg"].indexOf(ext) >= 0) kind = "image";
  else if (["mp4", "webm", "mov", "m4v", "ogv"].indexOf(ext) >= 0) kind = "video";
  else if (["mp3", "m4a", "wav", "ogg", "aac", "flac", "opus"].indexOf(ext) >= 0) kind = "audio";
  else if (ext === "pdf") kind = "pdf";
  if (!kind) return null;
  var nm = last; try { nm = decodeURIComponent(last); } catch(e) {}
  return { kind: kind, url: u.href, title: nm };
}

function presentCanControl() {
  return !!(presentState.cur && (presentState.cur.by === meetingState.sessionId || meetingState.isHost));
}

function closePresentDialog() { var d = document.getElementById("presentDlg"); if (d) d.remove(); }

function openPresentDialog() {
  var fa = i18n.lang === "fa";
  closePresentDialog();
  var d = document.createElement("div");
  d.id = "presentDlg";
  d.className = "ps-dlg";
  d.setAttribute("dir", fa ? "rtl" : "ltr");
  d.innerHTML = '<div class="ps-card">' +
    '<div class="ps-card-title">' + SVG.film + ' ' + (fa ? "نمایش محتوا برای همه" : "Share content with everyone") + '</div>' +
    '<label class="ps-pick">' + SVG.clip + ' ' + (fa ? "انتخاب فایل (عکس، ویدیو، موزیک، PDF)" : "Choose a file (image, video, music, PDF)") +
    '<input type="file" accept="image/*,video/*,audio/*,application/pdf" hidden onchange="startPresentFile(this)"></label>' +
    '<div class="ps-or">' + (fa ? "یا لینک بگذار" : "or paste a link") + '</div>' +
    '<input class="ps-url" id="psUrl" dir="ltr" placeholder="https://youtu.be/... | aparat.com/v/... | instagram.com/reel/...">' +
    '<div class="ps-hint">' + (fa ? "یوتیوب، آپارات، اینستاگرام (پست و ریلز عمومی) و لینک مستقیم عکس، ویدیو، موزیک و PDF" : "YouTube, Aparat, Instagram (public posts/reels) and direct image, video, audio or PDF links") + '</div>' +
    '<div class="ps-row"><button class="ps-b primary" onclick="startPresentUrl()">' + (fa ? "نمایش" : "Show") + '</button>' +
    (presentState.cur && presentCanControl() ? '<button class="ps-b danger" onclick="closePresentDialog();presentStop()">' + (fa ? "پایان نمایش فعلی" : "Stop current") + '</button>' : '') +
    '<button class="ps-b" onclick="closePresentDialog()">' + (fa ? "بستن" : "Close") + '</button></div></div>';
  d.addEventListener("click", function(e) { if (e.target === d) closePresentDialog(); });
  document.body.appendChild(d);
}

function startPresentUrl() {
  var fa = i18n.lang === "fa";
  var el = document.getElementById("psUrl");
  var p = parsePresentUrl(el ? el.value : "");
  if (!p) return toast(fa ? "این لینک پشتیبانی نمی‌شود. لینک یوتیوب، آپارات، اینستاگرام یا فایل مستقیم بگذارید" : "Unsupported link");
  closePresentDialog();
  sendWs({ type: "present-start", kind: p.kind, url: p.url, title: p.title, provider: p.provider || "" });
}

async function startPresentFile(input) {
  var fa = i18n.lang === "fa";
  var file = input.files && input.files[0];
  input.value = "";
  if (!file) return;
  if (!API.token) return toast(fa ? "برای آپلود فایل باید وارد حساب شوید؛ یا لینک بگذارید" : "Log in to upload files, or paste a link");
  if (file.size > 24 * 1024 * 1024) return toast(fa ? "حداکثر حجم ۲۰۰ مگابایت" : "Max 24 MB");
  var name = (file.name || "").toLowerCase();
  var kind = file.type.indexOf("image/") === 0 ? "image" : file.type.indexOf("video/") === 0 ? "video" : file.type.indexOf("audio/") === 0 ? "audio" : (file.type === "application/pdf" || name.slice(-4) === ".pdf") ? "pdf" : "";
  if (!kind) return toast(fa ? "فقط عکس، ویدیو، موزیک یا PDF" : "Images, video, audio or PDF only");
  toast(fa ? "در حال آپلود فایل..." : "Uploading...");
  closePresentDialog();
  try {
    var r = await fetch("/api/files/upload?kind=present&name=" + encodeURIComponent(file.name), {
      method: "PUT",
      headers: { "Authorization": "Bearer " + API.token, "Content-Type": file.type || "application/octet-stream" },
      body: file
    });
    var data = await r.json();
    if (!data.ok) return toast(data.error || (fa ? "آپلود انجام نشد" : "Upload failed"));
    sendWs({ type: "present-start", kind: kind, url: data.url, title: file.name });
  } catch(e) { toast(fa ? "آپلود انجام نشد" : "Upload failed"); }
}

function presentStop() { sendWs({ type: "present-stop" }); }

function closePresentStage() {
  if (presentState.syncTimer) { clearInterval(presentState.syncTimer); presentState.syncTimer = null; }
  ["presentStage", "psPill", "presentDlg"].forEach(function(id) { var e = document.getElementById(id); if (e) e.remove(); });
  presentState.cur = null; presentState.doc = null; presentState.media = null;
}

function presentHide() {
  var st = document.getElementById("presentStage");
  if (st) st.style.display = "none";
  var pill = document.getElementById("psPill");
  if (!pill) {
    pill = document.createElement("button");
    pill.id = "psPill"; pill.className = "ps-pill";
    pill.onclick = presentShow;
    document.body.appendChild(pill);
  }
  pill.innerHTML = SVG.film + " <span>" + (i18n.lang === "fa" ? "بازگشت به نمایش" : "Back to content") + "</span>";
  pill.style.display = "flex";
}
function presentShow() {
  var st = document.getElementById("presentStage"); if (st) st.style.display = "flex";
  var pill = document.getElementById("psPill"); if (pill) pill.style.display = "none";
}

function applyPresent(p) {
  var fa = i18n.lang === "fa";
  closePresentStage();
  if (!p) { toast(fa ? "نمایش محتوا پایان یافت" : "Content sharing ended"); return; }
  presentState.cur = p;
  presentState.page = (p.state && p.state.page) || 1;
  var can = presentCanControl();
  var st = document.createElement("div");
  st.id = "presentStage";
  st.setAttribute("dir", fa ? "rtl" : "ltr");
  st.innerHTML = '<div class="ps-head"><div class="ps-title">' + SVG.film + ' ' + esc(p.title || "") + ' <small>' + esc(p.byName || "") + '</small></div><div class="ps-btns">' +
    '<button class="ps-b" onclick="presentHide()">' + (fa ? "پنهان" : "Hide") + '</button>' +
    (can ? '<button class="ps-b danger" onclick="presentStop()">' + (fa ? "پایان" : "Stop") + '</button>' : '') +
    '</div></div><div class="ps-body" id="psBody"></div>';
  document.body.appendChild(st);
  toast((p.byName || "") + (fa ? " محتوایی را نمایش می‌دهد" : " is sharing content"));
  var body = document.getElementById("psBody");
  var state = p.state || {};
  if (p.kind === "image") {
    var im = document.createElement("img"); im.src = p.url; im.alt = ""; body.appendChild(im);
  } else if (p.kind === "video" || p.kind === "audio") {
    var wrap = document.createElement("div"); wrap.className = "ps-media";
    if (p.kind === "audio") { var art = document.createElement("div"); art.className = "ps-art"; art.innerHTML = '<span style="display:inline-flex;width:84px;height:84px">' + SVG.music + '</span>'; wrap.appendChild(art); }
    var el = document.createElement(p.kind === "video" ? "video" : "audio");
    el.controls = true; el.setAttribute("playsinline", ""); el.preload = "auto"; el.src = p.url;
    wrap.appendChild(el); body.appendChild(wrap);
    presentState.media = el;
    var target = (state.time || 0) + (state.playing ? (state.age || 0) / 1000 : 0);
    el.addEventListener("loadedmetadata", function() {
      presentState.applying = true;
      try { if (target > 0.5) el.currentTime = target; } catch(e) {}
      if (state.playing) el.play().catch(function() { toast(fa ? "برای شنیدن صدا روی پخش بزنید" : "Tap play to start"); });
      setTimeout(function() { presentState.applying = false; }, 400);
    });
    if (can) {
      var send = function(a) { if (!presentState.applying) sendWs({ type: "present-ctl", action: a, time: el.currentTime, playing: !el.paused }); };
      el.addEventListener("play", function() { send("play"); });
      el.addEventListener("pause", function() { send("pause"); });
      el.addEventListener("seeked", function() { send("seek"); });
      presentState.syncTimer = setInterval(function() { if (!el.paused) send("sync"); }, 3000);
    }
  } else if (p.kind === "pdf") {
    buildPdf(body, p.url, state.page || 1);
  } else if (p.kind === "embed") {
    var fr = document.createElement("iframe");
    fr.src = p.url;
    fr.setAttribute("allow", "autoplay; encrypted-media; fullscreen; picture-in-picture; clipboard-write");
    fr.setAttribute("allowfullscreen", "");
    fr.setAttribute("referrerpolicy", "strict-origin-when-cross-origin");
    body.appendChild(fr);
  }
}

function applyPresentCtl(msg) {
  if (!presentState.cur) return;
  if (msg.action === "page") { showPdfPage(msg.page, true); return; }
  var el = presentState.media;
  if (!el) return;
  presentState.applying = true;
  try { if (Math.abs(el.currentTime - msg.time) > 1.2) el.currentTime = msg.time; } catch(e) {}
  if (msg.playing && el.paused) el.play().catch(function() {});
  if (!msg.playing && !el.paused) el.pause();
  setTimeout(function() { presentState.applying = false; }, 500);
}

function ensurePdfJs() {
  return new Promise(function(resolve, reject) {
    if (window.pdfjsLib) return resolve(window.pdfjsLib);
    var sc = document.createElement("script");
    sc.src = PDFJS_SRC;
    sc.onload = function() { window.pdfjsLib.GlobalWorkerOptions.workerSrc = PDFJS_WORKER; resolve(window.pdfjsLib); };
    sc.onerror = function() { reject(new Error("pdfjs")); };
    document.head.appendChild(sc);
  });
}

async function buildPdf(body, url, startPage) {
  var fa = i18n.lang === "fa";
  body.innerHTML = '<div class="ps-pdf"><div class="ps-pdfbar"><button class="ps-b" onclick="pdfStep(-1)">‹</button><span id="psPageLbl">...</span><button class="ps-b" onclick="pdfStep(1)">›</button></div><div class="ps-pdfwrap" id="psPdfWrap"><canvas id="psCanvas"></canvas></div></div>';
  try {
    var lib = await ensurePdfJs();
    presentState.doc = await lib.getDocument({ url: url }).promise;
    await showPdfPage(startPage, true);
  } catch(e) {
    body.innerHTML = '<iframe src="' + esc(url) + '"></iframe>';
  }
}

function pdfStep(d) {
  if (!presentState.doc) return;
  showPdfPage(presentState.page + d, false);
}

async function showPdfPage(n, remote) {
  var doc = presentState.doc;
  if (!doc) return;
  n = Math.max(1, Math.min(parseInt(n) || 1, doc.numPages));
  presentState.page = n;
  var seq = ++presentState.seq;
  var page = await doc.getPage(n);
  var wrap = document.getElementById("psPdfWrap"), canvas = document.getElementById("psCanvas");
  if (!wrap || !canvas || seq !== presentState.seq) return;
  var base = page.getViewport({ scale: 1 });
  var scale = Math.min((wrap.clientWidth - 8) / base.width, (wrap.clientHeight - 8) / base.height);
  if (!(scale > 0)) scale = 1;
  var ratio = window.devicePixelRatio || 1;
  var vp = page.getViewport({ scale: scale * ratio });
  canvas.width = vp.width; canvas.height = vp.height;
  canvas.style.width = Math.floor(vp.width / ratio) + "px";
  canvas.style.height = Math.floor(vp.height / ratio) + "px";
  await page.render({ canvasContext: canvas.getContext("2d"), viewport: vp }).promise;
  var lbl = document.getElementById("psPageLbl");
  if (lbl) lbl.textContent = n + " / " + doc.numPages;
  if (!remote && presentCanControl()) sendWs({ type: "present-ctl", action: "page", page: n });
}

window.openPresentDialog = openPresentDialog;
window.closePresentDialog = closePresentDialog;
window.startPresentUrl = startPresentUrl;
window.startPresentFile = startPresentFile;
window.presentStop = presentStop;
window.presentHide = presentHide;
window.presentShow = presentShow;
window.pdfStep = pdfStep;

// ==================== My meetings ====================
var mmTab = "all";
var mmItems = [];
function renderMeetings() {
  var fa = i18n.lang === "fa";
  var tab = function(key, label) { return '<button class="mm-tab' + (mmTab === key ? ' on' : '') + '" onclick="setMmTab(&#39;' + key + '&#39;)">' + label + '</button>'; };
  return renderHeader() +
    '<div class="page active" dir="' + (fa ? "rtl" : "ltr") + '"><div class="mm-wrap">' +
    '<h2 class="mm-title">' + (fa ? "جلسه‌های من" : "My meetings") + '</h2>' +
    '<div class="mm-tabs">' + tab("all", fa ? "همه" : "All") + tab("live", fa ? "در حال اجرا" : "Live") + tab("upcoming", fa ? "آینده" : "Upcoming") + tab("ended", fa ? "پایان‌یافته" : "Ended") + '</div>' +
    '<div id="mmList"><div class="mm-empty" style="display:flex;flex-direction:column;align-items:center;gap:12px"><div class="irv-ring"></div><div class="irv-loadtxt">' + (fa ? "در حال بارگذاری..." : "Loading...") + '</div></div></div>' +
    '</div></div>' + floatNav("meetings");
}
function setMmTab(k) { mmTab = k; paintMeetings(); var t = document.querySelectorAll(".mm-tab"); var keys = ["all", "live", "upcoming", "ended"]; t.forEach(function(b, i) { b.classList.toggle("on", keys[i] === k); }); }
function mmWhen(it) {
  var fa = i18n.lang === "fa";
  var ms = it.scheduled_at || it.created_at;
  if (!ms) return "";
  return new Date(ms).toLocaleString(fa ? "fa-IR-u-ca-persian" : "en-US", { weekday: "long", day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" });
}
function paintMeetings() {
  var box = document.getElementById("mmList");
  if (!box) return;
  var fa = i18n.lang === "fa";
  var list = mmItems.filter(function(it) {
    if (mmTab === "all") return true;
    if (mmTab === "live") return it.status === "live" || it.status === "waiting";
    return it.status === mmTab;
  });
  if (!list.length) {
    box.innerHTML = '<div class="mm-empty"><div style="margin-bottom:8px;display:flex;justify-content:center"><span style="display:inline-flex;color:#9aa0a6">' + SVG.video + '</span></div>' + (fa ? "جلسه‌ای در این بخش نیست" : "No meetings here") +
      '<div style="margin-top:14px"><button class="btn-submit" style="max-width:220px" onclick="navigate(&#39;create&#39;)">' + (fa ? "ایجاد جلسه جدید" : "New meeting") + '</button></div></div>';
    return;
  }
  var chip = function(st) {
    if (st === "live") return '<span class="mm-chip live"><i class="mm-dot"></i>' + (fa ? "در حال اجرا" : "Live") + '</span>';
    if (st === "waiting") return '<span class="mm-chip live"><i class="mm-dot"></i>' + (fa ? "باز و آماده" : "Open") + '</span>';
    if (st === "upcoming") return '<span class="mm-chip soon">⏰ ' + (fa ? "در آینده" : "Upcoming") + '</span>';
    return '<span class="mm-chip end">⏹ ' + (fa ? "پایان‌یافته" : "Ended") + '</span>';
  };
  box.innerHTML = list.map(function(it) {
    var canJoin = it.status !== "ended";
    return '<div class="mm-card"><div class="mm-top"><div class="mm-name">' + esc(it.title || (fa ? "جلسه" : "Meeting")) + '</div>' + chip(it.status) + '</div>' +
      '<div class="mm-meta">' + SVG.calendar + ' ' + esc(mmWhen(it)) + (it.status === "live" ? ' · ' + SVG.users + ' ' + it.count : '') + ' · <span dir="ltr">' + esc(prettyCode(it.id)) + '</span>' + (it.is_host ? ' · ' + (fa ? "میزبان" : "Host") : '') + '</div>' +
      (canJoin ? '<div class="mm-actions"><button class="mm-btn primary" onclick="openMeeting(&#39;' + it.id + '&#39;,' + (it.is_host ? 'true' : 'false') + ')">' + (fa ? "ورود به جلسه" : "Open") + '</button>' +
      '<button class="mm-btn" onclick="copyMmLink(&#39;' + it.id + '&#39;)">' + (fa ? "کپی لینک" : "Copy link") + '</button>' +
      (it.is_host ? '<button class="mm-btn danger" onclick="closeMeeting(&#39;' + it.id + '&#39;,&#39;' + it.status + '&#39;)">' + (it.status === "upcoming" ? (fa ? "لغو جلسه" : "Cancel") : (fa ? "پایان جلسه" : "End")) + '</button>' : '') + '</div>' : '<div class="mm-actions"><button class="mm-btn primary" onclick="reopenMeeting(&#39;' + it.id + '&#39;,' + (it.is_host ? 'true' : 'false') + ')">' + (fa ? "فعال‌سازی دوباره" : "Reopen") + '</button></div>') + '</div>';
  }).join("");
}
async function reopenMeeting(id, isHost) {
  const r = await API.req("/api/rooms/" + id + "/reopen", "POST");
  if (!r || !r.ok) return toast((r && r.error) || (i18n.lang === "fa" ? "انجام نشد" : "Failed"));
  openMeeting(id, isHost);
}

function openMeeting(id, isHost) {
  var it = mmItems.find(function(x) { return x.id === id; });
  meetingState.isHost = !!isHost;
  navigate("lobby", { roomId: id, title: it ? it.title : "" });
}
async function closeMeeting(id, status) {
  var fa = i18n.lang === "fa";
  var msg = status === "upcoming" ? (fa ? "این جلسه لغو شود؟" : "Cancel this meeting?") : (fa ? "جلسه برای همه پایان یابد؟ شرکت‌کنندگان از جلسه خارج می‌شوند." : "End the meeting for everyone?");
  if (!confirm(msg)) return;
  var r = await API.req("/api/rooms/" + id + "/close", "POST");
  if (r && r.ok) {
    var it = mmItems.find(function(x) { return x.id === id; });
    if (it) { it.status = "ended"; it.count = 0; }
    paintMeetings();
    toast(status === "upcoming" ? (fa ? "جلسه لغو شد" : "Meeting cancelled") : (fa ? "جلسه پایان یافت" : "Meeting ended"));
  } else toast((r && r.error) || (fa ? "انجام نشد" : "Failed"));
}
function copyMmLink(id) {
  var link = location.origin + "/j/" + prettyCode(id);
  try { navigator.clipboard.writeText(link); } catch(e) {}
  toast(i18n.lang === "fa" ? "لینک کپی شد" : "Link copied");
}
async function initMeetings() {
  var load = async function() {
    var r = await API.req("/api/my-meetings");
    if (r && r.ok) { mmItems = r.items || []; if (currentPage === "meetings") paintMeetings(); }
    else if (document.getElementById("mmList")) document.getElementById("mmList").innerHTML = '<div class="mm-empty">' + esc((r && r.error) || "") + '</div>';
  };
  await load();
  if (window.__mmTimer) clearInterval(window.__mmTimer);
  window.__mmTimer = setInterval(function() { if (currentPage === "meetings") load(); }, 15000);
}

// ==================== History ====================
function renderHistory() {
  if (!currentUser) { navigate("login"); return ""; }
  return \`\${renderHeader()}
  <div class="page active">
    <div class="dash-content" style="max-width:800px;margin:0 auto">
      <h2>\${i18n.t("history")}</h2>
      <div id="histList"><div class="irv-loadwrap" style="padding:40px 0"><div class="irv-fill"></div><div class="irv-loadtxt">Loading...</div></div></div>
    </div>
  </div>\`;
}

async function initHistory() {
  if (!currentUser) { navigate("login"); return; }
  const r = await API.req("/api/history");
  const list = document.getElementById("histList");
  if (r.ok && r.history && r.history.length > 0) {
    list.innerHTML = r.history.map(h => '<div style="background:var(--bg-card);border:1px solid var(--border-soft);border-radius:12px;padding:16px;margin-bottom:12px;display:flex;justify-content:space-between;align-items:center"><div><div style="font-weight:600">' + esc(h.title) + '</div><div style="font-size:12px;color:var(--text-muted)">' + new Date(h.joined_at).toLocaleString() + '</div></div><button class="btn-h primary" onclick="navigate(&#39;lobby&#39;,{roomId:&#39;' + h.id + '&#39;})">' + i18n.t("join") + '</button></div>').join("");
  } else {
    list.innerHTML = '<div style="text-align:center;padding:40px;color:var(--text-muted)">' + (i18n.lang==="fa"?"تاریخچه‌ای موجود نیست":"No history yet") + '</div>';
  }
}

// ==================== Notifications ====================
let notifSince = Date.now();
// Checks for new direct messages every 15 seconds on any page and shows a toast
async function pollNotifications() {
  return; // chats section removed
  if (!currentUser || !API.token) return;
  const r = await API.req("/api/dm/recent?since=" + notifSince);
  if (!r || !r.ok) return;
  r.messages.forEach(m => {
    notifSince = Math.max(notifSince, m.created_at);
    if (getPref("notif", "1") !== "1") return;
    if (dmWith === m.from_id && document.getElementById("dmMsgs")) return; // already visible in the open chat
    toast((m.name || "") + ": " + String(m.text).slice(0, 60));
  });
}

// ==================== Settings ====================
async function setDmPolicy(policy) {
  const r = await API.req("/api/dm-policy", "POST", { policy });
  toast(r.ok ? (i18n.lang === "fa" ? "ذخیره شد" : "Saved") : (i18n.lang === "fa" ? "خطا" : "Error"));
}

function getPref(key, fallback) {
  const v = localStorage.getItem("irovan_" + key);
  return v === null ? fallback : v;
}
function setPref(key, value) {
  localStorage.setItem("irovan_" + key, value);
}

// Used by the meeting when acquiring camera and microphone
function mediaConstraints() {
  const cam = getPref("cam", "");
  const mic = getPref("mic", "");
  return {
    video: Object.assign({ width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30, max: 30 }, resizeMode: "none" }, cam ? { deviceId: { exact: cam } } : {}),
    audio: audioConstraints(mic)
  };
}

// Audio processing constraints for lowest-latency, noise-free voice.
// Used everywhere a mic track is requested so switching devices never drops
// echo cancellation / noise suppression.
function audioConstraints(deviceId) {
  // NOTE: no aggressive latency constraint here — ultra-low-latency mic requests
  // disable the platform echo canceller on many Android devices, which is exactly
  // what makes remote voices arrive with a howling/whistling feedback tail.
  // echoCancellationType "system" uses the OS echo canceller when available
  // (much stronger on Android); unknown constraints are safely ignored elsewhere.
  return Object.assign({
    echoCancellation: true,
    noiseSuppression: true,
    // AGC ON: without it a hot mic clips and the far end hears harsh crackling
    // ("khosh-khosh"). AEC3 works fine together with AGC (Google Meet uses both).
    autoGainControl: true,
    // "browser" = Chrome's software AEC3, far stronger than the OS canceller.
    // "system" left the loop gain high on several devices and the mic howled
    // whenever the speaker was loud. Ignored where unsupported.
    echoCancellationType: { ideal: "browser" },
    voiceIsolation: { ideal: true },
    channelCount: { ideal: 1 },
    sampleRate: { ideal: 48000 },
    sampleSize: { ideal: 16 }
  }, deviceId ? { deviceId: { exact: deviceId } } : {});
}

// ---- Mic audio path (CLEAN) ----
// The old gate/duck machinery (noise gate + howl hard-duck + remote-voice duck)
// CAUSED the horrible bursty noise users heard: the gate chopped the noise floor
// into walkie-talkie squelch bursts, the howl detector false-triggered and
// hard-muted the mic for 1s over and over, and the duck cut real speech into
// fragments. All of it is removed. The mic now goes out RAW - the browser echo
// canceller (AEC3) alone gives clean, echo-free audio, with zero processing
// artifacts. Only a passive WATCHER remains: it listens to the raw mic and, if
// a real feedback whistle (a loud sustained pure tone) builds up anyway, it
// mutes the mic and tells the user. It never alters the audio itself.
async function gateMicTrack(ls) {
  const track = ls && ls.getAudioTracks()[0];
  if (!track || track.readyState !== "live" || track._gated) return;
  track._gated = true;
  meetingState._rawMic = track;
  startHowlWatch(track);
  startEchoGuard(ls, track);
}

// Smooth echo guard. ONE gain node, only two levels (1.0 / 0.65), slow ramps
// (150ms attack, 400ms release). While a remote voice comes out of OUR speaker
// the outgoing mic is gently lowered, so the speaker->mic loop gain stays below
// 1 and a whistle can never build up on the other side. This is NOT the old
// chopping gate: no thresholds, no hard mute, no duck-to-zero - the level never
// leaves the natural speech range and setTargetAtTime is click-free.
function startEchoGuard(ls, track) {
  if (meetingState._echoGuard) return;
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    const ctx = new AC();
    ctx.resume().catch(function() {});
    if (ctx.state !== "running") { try { ctx.close(); } catch(e) {} return; }
    const src = ctx.createMediaStreamSource(new MediaStream([track]));
    const gn = ctx.createGain(); gn.gain.value = 1;
    const dest = ctx.createMediaStreamDestination();
    src.connect(gn); gn.connect(dest);
    const out = dest.stream.getAudioTracks()[0];
    if (!out) { try { ctx.close(); } catch(e) {} return; }
    ls.removeTrack(track);
    ls.addTrack(out);
    meetingState._echoGuard = {
      ctx: ctx,
      timer: setInterval(function() {
        try {
          if (!meetingState.localStream || track.readyState !== "live") return;
          const now = Date.now();
          const remoteVoice = meetingState.speakerOn !== false &&
            meetingState._remoteVoiceAt && (now - meetingState._remoteVoiceAt < 800);
          gn.gain.setTargetAtTime(remoteVoice ? 0.65 : 1, ctx.currentTime, remoteVoice ? 0.15 : 0.4);
        } catch(e) {}
      }, 80)
    };
  } catch(e) {}
}

// Passive feedback-whistle guard. The analyser is connected to NOTHING that
// plays audio, so voice quality is untouched. A whistle is a LOUD single
// frequency that holds steady for seconds - speech is broadband and never
// trips this. On detection: mute (like pressing the mic button), never duck.
function startHowlWatch(track) {
  if (meetingState._howlWatch) return;
  try {
    const AC = window.AudioContext || window.webkitAudioContext;
    if (!AC) return;
    const ctx = new AC();
    ctx.resume().catch(function() {});
    const an = ctx.createAnalyser(); an.fftSize = 1024;
    ctx.createMediaStreamSource(new MediaStream([track])).connect(an);
    const buf = new Uint8Array(an.fftSize);
    const freq = new Uint8Array(an.frequencyBinCount);
    let tone = 0, guarding = false;
    const timer = setInterval(function() {
      try {
        if (!meetingState.localStream || track.readyState !== "live") return;
        an.getByteTimeDomainData(buf);
        let peak = 0;
        for (var i = 0; i < buf.length; i++) { var x = Math.abs(buf[i] - 128) / 128; if (x > peak) peak = x; }
        an.getByteFrequencyData(freq);
        var fsum = 0, fmax = 0, fbin = 0;
        for (var j = 0; j < freq.length; j++) { fsum += freq[j]; if (freq[j] > fmax) { fmax = freq[j]; fbin = j; } }
        var hz = fbin * (ctx.sampleRate / 2) / an.frequencyBinCount;
        // pure sustained tone: one dominant frequency, loud, above speech range
        var isTone = peak > 0.12 && fmax > 200 && fsum > 0 && fmax / fsum > 0.5 && hz > 400;
        tone = isTone ? tone + 1 : 0;
        // ~2.5s of continuous whistle -> break the loop by muting the mic
        if (tone >= 25 && !guarding && meetingState.micOn) {
          guarding = true;
          toggleMic();
          toast(T("سوت بازخورد شنیده شد؛ میکروفن قطع شد. برای حرف زدن با بلندگوی روشن از هندزفری استفاده کنید.", "Feedback whistle detected; your mic was muted. Use headphones when the speaker is on."));
          setTimeout(function() { guarding = false; }, 8000);
        }
      } catch(e) {}
    }, 100);
    meetingState._howlWatch = { ctx: ctx, timer: timer };
  } catch(e) {}
}

function settingRow(label, control) {
  return '<div class="set-row"><span class="set-lbl">' + label + '</span><div class="set-ctl">' + control + '</div></div>';
}

function renderSettingsPage() {
  // Settings (language, theme, devices) works for signed-out users too
  const fa = i18n.lang === "fa";
  return renderHeader() +
    '<div class="page active" dir="' + (fa ? "rtl" : "ltr") + '"><div class="auth-page"><div class="auth-card wide">' +
    '<h2>' + i18n.t("settings") + '</h2><p class="sub">' + (fa ? "ظاهر، زبان و دستگاه‌های جلسه" : "Appearance, language and devices") + '</p>' +
    settingRow(fa ? "زبان" : "Language", '<button class="btn-h" onclick="toggleLang()">' + (fa ? "فارسی" : "English") + '</button>') +
    settingRow(fa ? "حالت نمایش" : "Theme", '<button class="btn-h" onclick="toggleTheme()">' + (localStorage.getItem("irovan_theme") === "dark" ? SVG.moon + (fa ? " تاریک" : " Dark") : SVG.sun + (fa ? " روشن" : " Light")) + '</button>') +
    settingRow(fa ? "دوربین" : "Camera", '<select class="device-select" id="setCam" style="margin:0;width:200px" onchange="setPref(\\'cam\\',this.value)"></select>') +
    settingRow(fa ? "میکروفون" : "Microphone", '<select class="device-select" id="setMic" style="margin:0;width:200px" onchange="setPref(\\'mic\\',this.value)"></select>') +
    '<p style="font-size:12px;color:var(--text-muted);margin-top:12px">' +
    (fa ? "دستگاه‌های انتخابی در جلسه‌های بعدی استفاده می‌شوند." : "Selected devices are used in your next meetings.") + '</p>' +
    '</div></div></div>' + floatNav("settings");
}

async function initSettings() {
  try {
    const devices = await navigator.mediaDevices.enumerateDevices();
    const fill = (id, kind, prefKey, fallbackLabel) => {
      const sel = document.getElementById(id);
      if (!sel) return;
      const saved = getPref(prefKey, "");
      const list = devices.filter(d => d.kind === kind);
      sel.innerHTML = '<option value="">' + fallbackLabel + '</option>' +
        list.map((d, i) => '<option value="' + esc(d.deviceId) + '"' + (d.deviceId === saved ? ' selected' : '') + '>' +
          esc(d.label || (fallbackLabel + " " + (i + 1))) + '</option>').join("");
    };
    fill("setCam", "videoinput", "cam", i18n.lang === "fa" ? "پیش‌فرض" : "Default");
    fill("setMic", "audioinput", "mic", i18n.lang === "fa" ? "پیش‌فرض" : "Default");
  } catch(e) {}
}

// ==================== Admin ====================
function renderAdmin() {
  if (!currentUser || currentUser.role !== "admin") { navigate("home"); return ""; }
  return \`\${renderHeader()}
  <div class="page active">
    <div class="dash-content" style="max-width:900px;margin:0 auto">
      <h2>\${SVG.shield} Admin Panel</h2>
      <div class="stat-grid" id="adminStats">
        <div class="stat-card"><div class="label">Users</div><div class="value" id="aStatUsers">—</div></div>
        <div class="stat-card"><div class="label">Total Rooms</div><div class="value" id="aStatRooms">—</div></div>
        <div class="stat-card"><div class="label">Active Rooms</div><div class="value" id="aStatActive">—</div></div>
      </div>
      <div id="adPanel" style="margin-top:18px;background:#fff;border-radius:16px;padding:18px;box-shadow:0 4px 16px rgba(0,0,0,.08)">
        <h3 style="margin:0 0 12px;font-size:17px">ارسال اعلان تبلیغاتی</h3>
        <div style="display:flex;flex-direction:column;gap:10px">
          <input id="adTitle" placeholder="عنوان اعلان (مثلاً: دورهمی)" maxlength="80" style="padding:10px 12px;border:1px solid #dfe6ee;border-radius:10px;font-size:14px">
          <textarea id="adBody" placeholder="متن پیام (مثلاً: جلسه هفتگی امشب ساعت ۲۱ شروع می‌شود — برای پیوستن ضربه بزنید)" maxlength="300" rows="3" style="padding:10px 12px;border:1px solid #dfe6ee;border-radius:10px;font-size:14px;resize:vertical"></textarea>
          <input id="adImage" placeholder="آدرس عکس (https) — اختیاری، مثل https://irovanai.cv/banner.jpg" dir="ltr" style="padding:10px 12px;border:1px solid #dfe6ee;border-radius:10px;font-size:13px;text-align:left">
          <input id="adLink" placeholder="لینک پس از ضربه — اختیاری، مثل /?room=ABC123" dir="ltr" style="padding:10px 12px;border:1px solid #dfe6ee;border-radius:10px;font-size:13px;text-align:left">
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <select id="adTargets" style="padding:10px 12px;border:1px solid #dfe6ee;border-radius:10px;font-size:14px">
              <option value="all">همه (اندروید + وب)</option>
              <option value="android">فقط اندروید</option>
              <option value="web">فقط وب</option>
            </select>
            <button id="adSendBtn" class="btn-h primary" style="padding:10px 22px;background:#3390ec;color:#fff;border:0;border-radius:10px;font-size:14px;font-weight:600;cursor:pointer">ارسال اعلان</button>
            <span id="adResult" style="font-size:13px;color:#6b7b8c"></span>
          </div>
          <div id="adPrev" style="display:none;border:1px solid #dfe6ee;border-radius:14px;overflow:hidden;max-width:420px">
            <div style="background:#1a73e8;color:#fff;padding:10px 14px;font-weight:600"><span id="adPrevTitle"></span></div>
            <img id="adPrevImg" style="display:none;width:100%;max-height:220px;object-fit:cover">
            <div id="adPrevBody" style="padding:10px 14px;font-size:13px;color:#333"></div>
          </div>
        </div>
        <h3 style="margin:20px 0 10px;font-size:15px">اعلان‌های قبلی</h3>
        <div id="adHistory" style="font-size:13px;color:#6b7b8c">—</div>
      </div>
    </div>
  </div>\`;
}

async function initAdmin() {
  try {
    const r = await API.req("/api/admin/stats");
    if (r.ok) {
      document.getElementById("aStatUsers").textContent = r.stats.users;
      document.getElementById("aStatRooms").textContent = r.stats.total_rooms;
      document.getElementById("aStatActive").textContent = r.stats.active_rooms;
    }
  } catch(e) {}
  adPanelInit();
}

// ==================== Broadcast panel logic ====================
function adPanelInit() {
  var btn = document.getElementById("adSendBtn");
  if (!btn || btn._adBound) return;
  btn._adBound = true;

  var prev = function() {
    var t = document.getElementById("adTitle").value.trim();
    var b = document.getElementById("adBody").value.trim();
    var img = document.getElementById("adImage").value.trim();
    document.getElementById("adPrevTitle").textContent = t || "عنوان اعلان";
    document.getElementById("adPrevBody").textContent = b || "متن پیام";
    var pi = document.getElementById("adPrevImg");
    if (img && /^https:\\/\\//.test(img)) { pi.src = img; pi.style.display = "block"; } else { pi.style.display = "none"; }
    document.getElementById("adPrev").style.display = "block";
  };
  ["adTitle", "adBody", "adImage"].forEach(function(id) {
    var el = document.getElementById(id);
    if (el) el.addEventListener("input", prev);
  });

  btn.addEventListener("click", async function() {
    var title = document.getElementById("adTitle").value.trim();
    if (!title) { document.getElementById("adResult").textContent = "عنوان را بنویسید"; return; }
    btn.disabled = true;
    document.getElementById("adResult").textContent = "در حال ارسال...";
    try {
      var r = await API.req("/api/admin/broadcast", "POST", {
        title: title,
        body: document.getElementById("adBody").value.trim(),
        image: document.getElementById("adImage").value.trim(),
        url: document.getElementById("adLink").value.trim(),
        targets: document.getElementById("adTargets").value
      });
      if (r && r.ok) {
        document.getElementById("adResult").textContent =
          "ارسال شد — آنی: " + (r.delivered || 0) + " دستگاه | بقیه هنگام باز کردن برنامه/سایت می‌بینند";
        document.getElementById("adTitle").value = "";
        document.getElementById("adBody").value = "";
        adLoadHistory();
      } else {
        document.getElementById("adResult").textContent = (r && r.error) || "خطا در ارسال";
      }
    } catch (e) {
      document.getElementById("adResult").textContent = "خطا در ارسال";
    }
    btn.disabled = false;
  });

  adLoadHistory();
}

async function adLoadHistory() {
  var box = document.getElementById("adHistory");
  if (!box) return;
  try {
    var r = await API.req("/api/admin/broadcasts");
    var items = (r && r.items) || [];
    if (!items.length) { box.textContent = "هنوز اعلانی ارسال نشده است"; return; }
    box.innerHTML = items.map(function(m) {
      var d = new Date(m.created_at || 0);
      var dt = d.toLocaleDateString("fa-IR") + " " + d.toLocaleTimeString("fa-IR", { hour: "2-digit", minute: "2-digit" });
      var tg = m.targets === "all" ? "همه" : m.targets === "android" ? "فقط اندروید" : "فقط وب";
      return '<div style="display:flex;gap:10px;align-items:center;padding:8px 0;border-bottom:1px solid #eef2f6">' +
        (m.image ? '<img src="' + esc(m.image) + '" style="width:46px;height:34px;object-fit:cover;border-radius:6px">' : '') +
        '<div style="flex:1;min-width:0"><div style="font-weight:600">' + esc(m.title) + '</div>' +
        '<div style="color:#6b7b8c;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">' + esc(m.body || "") + '</div></div>' +
        '<div style="color:#6b7b8c;font-size:12px;white-space:nowrap">' + tg + ' — ' + dt + '</div></div>';
    }).join("");
  } catch (e) {
    box.textContent = "—";
  }
}

// ==================== Chats ====================
let dmPoll = null, dmWith = null, dmLastId = 0;
let dmSeen = new Set();

function floatNav(active) {
  const cur = sessionStorage.getItem("irovan_nav") || active;
  const item = function(key, label, icon) {
    return '<a class="nav-item' + (cur === key ? ' active' : '') + '" href="' + (PAGE_PATHS[key] || "/") + '" onclick="event.preventDefault();pickNav(this,&#39;' + key + '&#39;);navigate(&#39;' + key + '&#39;)" style="text-decoration:none;color:inherit">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">' + icon + '</svg><span>' + label + '</span></a>';
  };
  return '<div class="float-nav">' +
    item("meetings", "جلسه‌ها", '<rect x="2" y="5" width="14" height="14" rx="3"/><path d="M16 10l6-3v10l-6-3"/>') +
    item("home", "خانه", '<path d="M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2z"/>') +
    item("settings", "تنظیمات", '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z"/>') +
    item("profile", "حساب من", '<path d="M20 21v-2a4 4 0 00-4-4H8a4 4 0 00-4 4v2"/><circle cx="12" cy="7" r="4"/>') +
    '</div>';
}

// Clicking any nav icon makes it the blue one (remembered for this session)
function pickNav(el, key) {
  sessionStorage.setItem("irovan_nav", key);
  document.querySelectorAll(".float-nav .nav-item").forEach(n => n.classList.remove("active"));
  if (el) el.classList.add("active");
}

function avatarLetter(name, avatar) {
  if (avatar) return '<img src="' + esc(avatar) + '" alt="" style="width:44px;height:44px;min-width:44px;border-radius:50%;object-fit:cover">';
  return '<div style="width:44px;height:44px;min-width:44px;border-radius:50%;background:#3390ec;color:#fff;display:flex;align-items:center;justify-content:center;font-weight:600">' + esc((name || "?").charAt(0)) + '</div>';
}

// ---- Chats page: chat-app look (contacts on one side, conversation on the other)
const CHAT_BG = "#d3dde6";
const BUBBLE_OTHER = "#3c9bdc";
const SVG_SEND = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="#ffffff" stroke-width="2" stroke-linejoin="round"><path d="M22 2L11 13"/><path d="M22 2l-7 20-4-9-9-4z"/></svg>';
const SVG_IMAGE = '<svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="#6b7b8c" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="9" cy="9" r="2"/><path d="M21 15l-5-5L5 21"/></svg>';

function renderChats() {
  if (!currentUser) { navigate("login"); return ""; }
  return renderHeader() +
    '<style>.back-btn{display:none}@media (max-width:700px){#chatList{width:100%!important;border:0!important}#chatPane{display:none!important}' +
    '#chatRoot.chat-open #chatList{display:none}#chatRoot.chat-open #chatPane{display:flex!important}.back-btn{display:inline-flex}}</style>' +
    '<div class="page active" id="chatRoot" dir="rtl" style="display:flex;height:calc(100vh - 150px);min-height:420px;background:' + CHAT_BG + ';border-radius:16px;overflow:hidden">' +
    '<div id="chatList" style="width:min(34%,300px);overflow:auto;background:#ffffff;border-left:1px solid #dfe6ee;padding:8px"></div>' +
    '<div id="chatPane" style="flex:1;display:flex;flex-direction:column;min-width:0;background:' + CHAT_BG + '">' +
    '<div style="margin:auto;color:#6b7b8c">یک گفتگو را انتخاب کنید</div></div></div>' +
    floatNav("chats");
}

async function initChats(params) {
  const list = document.getElementById("chatList");
  if (!list) return;
  list.innerHTML = '<div class="irv-loadwrap"><div class="irv-ring"></div><div class="irv-loadtxt">' + (i18n.lang === "fa" ? "در حال دریافت گفتگوها..." : "Loading chats...") + '</div></div>';
  const r = await API.req("/api/dm/threads");
  threadsCache = r.ok ? r.threads : [];
  if (window.extraPartner && !threadsCache.find(t => t.partner_id === window.extraPartner.partner_id)) threadsCache.unshift(window.extraPartner);
  list.innerHTML = '<div style="display:flex;gap:6px;margin-bottom:10px">' +
    '<input id="newChatEmail" placeholder="' + (i18n.lang === "fa" ? "ایمیل کاربر برای گفتگو" : "Email to chat with") + '" dir="ltr" style="flex:1;min-width:0">' +
    '<button class="btn-h primary" id="newChatBtn">' + (i18n.lang === "fa" ? "شروع" : "Start") + '</button></div>';
  document.getElementById("newChatBtn").addEventListener("click", startChatByEmail);
  if (!threadsCache.length) {
    list.insertAdjacentHTML("beforeend", '<div style="padding:20px;color:#6b7b8c">' + (i18n.lang === "fa" ? "هنوز گفتگویی ندارید" : "No conversations yet") + '</div>');
  }
  threadsCache.forEach(t => {
    const row = document.createElement("div");
    row.style.cssText = "padding:10px;border-radius:14px;cursor:pointer;display:flex;gap:10px;align-items:center";
    row.innerHTML = avatarLetter(t.name, t.avatar) +
      '<div style="min-width:0;flex:1"><div style="font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">' + esc(t.name) + '</div>' +
      '<div style="font-size:12px;color:#6b7b8c;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">' + esc(String(t.text || "").slice(0, 40)) + '</div></div>';
    row.addEventListener("click", () => openDm(t.partner_id));
    list.appendChild(row);
  });
  if (params && params.with) openDm(params.with);
}

async function startChatByEmail() {
  const input = document.getElementById("newChatEmail");
  const email = input ? input.value.trim() : "";
  if (!email) return;
  const r = await API.req("/api/dm/start", "POST", { email });
  if (!r.ok) return toast(r.error || "خطا");
  input.value = "";
  window.extraPartner = Object.assign({ text: "" }, r.user);
  await initChats();
  openDm(r.user.partner_id);
}

async function openDm(id) {
  dmWith = id;
  dmLastId = 0;
  const c = threadsCache.find(x => x.partner_id === id) || (window.extraPartner && window.extraPartner.partner_id === id ? window.extraPartner : null);
  const pane = document.getElementById("chatPane");
  if (!pane) return;
  const root = document.getElementById("chatRoot");
  if (root) root.classList.add("chat-open");

  // Top pill: photo and name on the right, call and back on the left
  pane.innerHTML =
    '<div style="margin:10px;padding:8px 12px;background:#ffffff;border-radius:30px;display:flex;align-items:center;gap:10px;box-shadow:0 2px 6px rgba(0,0,0,.08)">' +
    avatarLetter(c ? c.name : "", c ? c.avatar : "") +
    '<div style="flex:1;min-width:0"><div style="font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">' + esc(c ? c.name : "") + '</div>' + (c ? onlineLabel(c) : "") + '</div>' +
    '<div id="dmCallSlot"></div><button class="btn-h back-btn" id="dmBack">بازگشت</button></div>' +
    '<div id="dmMsgs" style="flex:1;overflow:auto;padding:12px 14px;display:flex;flex-direction:column;gap:10px"></div>' +
    '<div style="margin:10px;padding:8px;background:#ffffff;border-radius:30px;display:flex;align-items:center;gap:8px;box-shadow:0 2px 6px rgba(0,0,0,.08)">' +
    '<button id="dmSend" style="width:46px;height:46px;min-width:46px;border-radius:50%;border:0;background:#3390ec;cursor:pointer;display:flex;align-items:center;justify-content:center">' + SVG_SEND + '</button>' +
    '<input id="dmInput" placeholder="پیام خود را بنویسید..." maxlength="2000" style="flex:1;border:0;outline:0;font-size:15px;background:transparent;padding:6px;min-width:0">' +
    '<label style="width:40px;height:40px;min-width:40px;cursor:pointer;display:flex;align-items:center;justify-content:center">' + SVG_IMAGE +
    '<input type="file" id="dmFile" hidden></label></div>';

  const callBtn = document.createElement("button");
  callBtn.className = "btn-h";
  callBtn.innerHTML = SVG.phone;
  callBtn.addEventListener("click", () => startCallWith(id));
  document.getElementById("dmCallSlot").appendChild(callBtn);

  document.getElementById("dmBack").addEventListener("click", closeDm);
  document.getElementById("dmSend").addEventListener("click", sendDm);
  document.getElementById("dmInput").addEventListener("keydown", e => { if (e.key === "Enter") sendDm(); });
  document.getElementById("dmFile").addEventListener("change", e => sendDmFile(e.target));

  const msgs0 = document.getElementById("dmMsgs");
  if (msgs0) msgs0.innerHTML = '<div class="irv-loadwrap" style="margin:auto"><div class="irv-blob"></div><div class="irv-dots"><span></span><span></span><span></span></div><div class="irv-loadtxt">' + (i18n.lang === "fa" ? "در حال دریافت پیام‌ها..." : "Loading messages...") + '</div></div>';

  await pollDm(true);
  stopDmPoll();
  dmPoll = setInterval(() => pollDm(false), 2000);
}

// Files are sent as a message containing a link; links in messages become clickable
function bubbleText(text) {
  const marker = location.origin + "/api/files/";
  const i = String(text).indexOf(marker);
  if (i < 0) return esc(text);
  const before = String(text).slice(0, i);
  const url = String(text).slice(i).trim();
  const isImage = /\.(png|jpe?g|gif|webp)$/i.test(url);
  const pic = isImage ? '<img data-authsrc="' + esc(url) + '" alt="" style="display:block;max-width:240px;width:100%;border-radius:16px;margin-bottom:4px">' : '';
  return esc(before) + pic + '<a href="' + esc(url) + '" target="_blank" style="color:inherit;text-decoration:underline">' +
    (i18n.lang === "fa" ? "باز کردن فایل" : "Open file") + '</a>';
}

// Loads chat pictures with the login token (plain img tags cannot send it)
async function loadChatImages(root) {
  if (!root || !API.token) return;
  root.querySelectorAll("[data-authsrc]:not([data-done])").forEach(async function(img) {
    img.setAttribute("data-done", "1");
    try {
      const r = await fetch(img.getAttribute("data-authsrc"), { headers: { "Authorization": "Bearer " + API.token } });
      if (r.ok) img.src = URL.createObjectURL(await r.blob());
    } catch(e) {}
  });
}

async function pollDm(full) {
  const box = document.getElementById("dmMsgs");
  if (!dmWith || !box) return stopDmPoll();
  const r = await API.req("/api/dm/" + dmWith + "?after=" + (full ? 0 : dmLastId));
  if (!r.ok) return;
  const box2 = document.getElementById("dmMsgs");
  if (!box2) return stopDmPoll();
  const atBottom = box2.scrollTop + box2.clientHeight >= box2.scrollHeight - 40;
  if (full) { box2.innerHTML = ""; dmSeen = new Set(); }
  r.messages.forEach(m => {
    dmLastId = Math.max(dmLastId, m.id);
    if (dmSeen.has(m.id)) return; // two polls can overlap; never draw a message twice
    dmSeen.add(m.id);
    const mine = m.from_id === currentUser.id;
    // Android app: notify / ring for new DM messages
    try {
      if (!mine && window.AndroidIromeet) {
        const _part = threadsCache.find(function(x){ return x.partner_id === dmWith; });
        const _nm = _part ? _part.name : "پیام جدید";
        const _tx = String(m.text || "");
        if ((_tx.indexOf("/?room=") >= 0 || _tx.indexOf("/j/") >= 0) && window.AndroidIromeet.incomingCall) window.AndroidIromeet.incomingCall(_nm, _tx.trim());
        else if (document.hidden && window.AndroidIromeet.messageNotify) window.AndroidIromeet.messageNotify(_nm, _tx.slice(0, 120));
      }
    } catch(e) {}
    const time = new Date(m.created_at).toLocaleTimeString("fa-IR", { hour: "2-digit", minute: "2-digit" });
    const d = document.createElement("div");
    d.style.cssText = "max-width:72%;padding:9px 13px 7px;border-radius:18px;align-self:" + (mine ? "flex-start" : "flex-end") +
      ";background:" + (mine ? "#ffffff" : BUBBLE_OTHER) + ";color:" + (mine ? "#1f2d3d" : "#ffffff") +
      ";box-shadow:0 1px 2px rgba(0,0,0,.08);word-break:break-word;line-height:1.7;font-size:15px";
    d.innerHTML = '<div>' + bubbleText(m.text) + '</div>' +
      '<div style="font-size:11px;opacity:.7;text-align:left;margin-top:4px;direction:ltr">' + time + '</div>';
    box2.appendChild(d);
  });
  loadChatImages(box2);
  if (full || atBottom) box2.scrollTop = box2.scrollHeight;
}

async function sendDm() {
  const input = document.getElementById("dmInput");
  if (!input || !dmWith) return;
  const text = (input.value || "").trim();
  if (!text) return;
  input.value = "";
  const r = await API.req("/api/dm/" + dmWith, "POST", { text });
  if (!r.ok) return toast(r.error || (i18n.lang === "fa" ? "خطا در ارسال" : "Send failed"));
  pollDm(false);
}

async function sendDmFile(input) {
  const file = input.files[0];
  input.value = "";
  if (!file || !dmWith) return;
  if (file.size > 24 * 1024 * 1024) return toast(i18n.lang === "fa" ? "حداکثر حجم فایل ۲۴ مگابایت" : "Max 24 MB");
  toast(i18n.lang === "fa" ? "در حال ارسال..." : "Sending...");
  try {
    const r = await fetch("/api/files/upload?name=" + encodeURIComponent(file.name), {
      method: "PUT",
      headers: { "Authorization": "Bearer " + API.token, "Content-Type": file.type || "application/octet-stream" },
      body: file
    });
    const data = await r.json();
    if (!data.ok) return toast(data.error || "خطا");
    await API.req("/api/dm/" + dmWith, "POST", { text: file.name + " " + location.origin + data.url });
    pollDm(false);
  } catch(e) {
    toast(i18n.lang === "fa" ? "خطا در ارسال فایل" : "Upload failed");
  }
}

function closeDm() {
  stopDmPoll();
  dmWith = null;
  const root = document.getElementById("chatRoot");
  if (root) root.classList.remove("chat-open");
}

// Creates a call room, sends the invite link into the chat, and opens the lobby
async function startCallWith(id) {
  const c = threadsCache.find(x => x.partner_id === id) || (window.extraPartner && window.extraPartner.partner_id === id ? window.extraPartner : null);
  const title = i18n.lang === "fa" ? "تماس با " + (c ? c.name : "") : "Call with " + (c ? c.name : "");
  const r = await API.req("/api/rooms/create", "POST", { title, host_name: currentUser.name, password: "", capacity: 10, allow_guests: false });
  if (!r.ok) return toast(r.error || "خطا در ایجاد تماس");
  await API.req("/api/dm/" + id, "POST", { text: location.origin + "/?room=" + r.room.id });
  navigate("lobby", { roomId: r.room.id, title });
}

function stopDmPoll() {
  if (dmPoll) clearInterval(dmPoll);
  dmPoll = null;
}

// ==================== Events & Init ====================
function attachEvents() {
  if (window.__deepLinked) return;
  const params = new URLSearchParams(location.search);
  let code = (params.get("room") || "").toUpperCase();
  if (!code && location.pathname.indexOf("/j/") === 0) code = decodeURIComponent(location.pathname.slice(3)).toUpperCase();
  code = code.split("-").join("").slice(0, 8);
  if (code && currentPage === "home") {
    window.__deepLinked = true;
    try { history.replaceState(null, "", "/"); } catch(e) {}
    navigate("lobby", { roomId: code });
  }
}

// Returns to the meeting after a page REFRESH. The meeting state was saved in
// sessionStorage when the meeting started (and cleared on intentional leave),
// so a reload restores it; the server reconnect logic gives the user back the
// SAME seat and tile. The timestamp is refreshed every 20s while in the meeting,
// so it stays valid for as long as the meeting runs; only a truly stale entry
// (site left in another tab for over an hour) is ignored.
function autoRejoinMeeting() {
  try {
    const s = JSON.parse(sessionStorage.getItem("meetRejoin") || "null");
    if (!s || !s.roomId) return false;
    if (Date.now() - (s.ts || 0) > 60 * 60 * 1000) { sessionStorage.removeItem("meetRejoin"); return false; }
    const nav = (performance.getEntriesByType && performance.getEntriesByType("navigation")[0]) || null;
    const isReload = nav ? (nav.type === "reload" || nav.type === "back_forward") : false;
    if (!isReload) { sessionStorage.removeItem("meetRejoin"); return false; }
    navigate("meeting", { roomId: s.roomId, title: s.title || "", name: s.name || (currentUser && currentUser.name) || "مهمان", password: s.password || "", micOn: s.micOn !== false, camOn: s.camOn === true });
    toast(i18n.lang === "fa" ? "به جلسه برگشتید" : "Back in the meeting");
    return true;
  } catch(e) { return false; }
}

// Clean up the rejoin bump timer if the user navigates away from the meeting
// through the UI (e.g. back to dashboard) without an explicit leave
function stopRejoinBump() {
  try { if (window.__rejoinBump) { clearInterval(window.__rejoinBump); window.__rejoinBump = null; } } catch(e) {}
}

// Check auth on load
async function init() {
  const gErrMatch = (location.hash || "").match(/gerr=([^&]+)/);
  if (gErrMatch) {
    try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}
    setTimeout(function () { toast(decodeURIComponent(gErrMatch[1])); }, 900);
  }
  const gTokMatch = (location.hash || "").match(/g=([A-Za-z0-9]{16,})/);
  if (gTokMatch) {
    try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}
    API.setToken(gTokMatch[1]);
  }
  // #admin / #panel deep link -> open admin panel after auth check
  if (/^#(admin|panel)/.test(location.hash || "")) {
    try { history.replaceState(null, "", location.pathname + location.search); } catch (e) {}
    pendingPage = "admin";
  }
  if (API.token) {
    const r = await API.req("/api/user/profile");
    if (r.ok) currentUser = r.user;
    else API.setToken("");
  }
  // Direct admin-panel link: https://irovanai.cv/#admin
  if (pendingPage === "admin") {
    if (currentUser && currentUser.role === "admin") { navigate("admin"); startPresence(); return; }
    if (!currentUser) { currentPage = "login"; toast(i18n.lang === "fa" ? "برای ورود به پنل ادمین وارد حساب شوید" : "Sign in to open the admin panel"); }
  }
  // Direct pretty-path links: irovanai.cv/meeting, /settings, /login ... -> open that page
  if (!pendingPage) {
    const pg = pageFromPath(location.pathname);
    if (pg && pg !== "lobby") { // /j/<code> is handled by the deep-link code in attachEvents
      if ((pg === "create" || pg === "meetings") && !currentUser) { pendingPage = pg; currentPage = "login"; }
      else if (pg === "admin") currentPage = (currentUser && currentUser.role === "admin") ? "admin" : "home";
      else currentPage = pg;
    }
  }
  if (autoRejoinMeeting()) return; // refresh inside a meeting -> straight back into it
  render();
  startPresence();
}

// Tells the server this user is active; contacts see them as online for 2.5 minutes after the last beat
function startPresence() {
  if (!window.notifTimer) window.notifTimer = setInterval(pollNotifications, 15000);
  if (window.presenceTimer) return;
  const beat = () => { if (currentUser && API.token) API.req("/api/presence", "POST"); };
  beat();
  window.presenceTimer = setInterval(beat, 60000);
}

function isOnline(c) {
  return !!c.last_seen && Date.now() - c.last_seen < 150000;
}

function onlineLabel(c) {
  const on = isOnline(c);
  const fa = i18n.lang === "fa";
  return '<span style="font-size:12px;color:' + (on ? "#34a853" : "var(--text-muted)") + '">' +
    (on ? (fa ? "آنلاین" : "Online") : (fa ? "آفلاین" : "Offline")) + '</span>';
}

// ==================== Extra meeting features ====================
function T(fa, en) { return i18n.lang === "fa" ? fa : en; }
function prettyCode(c) { c = String(c || ""); return c.length === 8 ? c.slice(0, 4) + "-" + c.slice(4) : c; }

window.addEventListener("beforeinstallprompt", function(e) { e.preventDefault(); window.__installEv = e; });
function installApp() {
  const ev = window.__installEv;
  if (!ev) return toast(T("از منوی مرورگر گزینهٔ «افزودن به صفحهٔ اصلی» را بزنید", "Use the browser menu: Add to Home screen"));
  ev.prompt();
  window.__installEv = null;
}
if ("serviceWorker" in navigator) { window.addEventListener("load", function() { navigator.serviceWorker.register("/sw.js").catch(function() {}); }); }

meetingState.feat = { noise: true, blur: false, layout: "grid", handUp: false, captions: false, recording: false, locked: false };
meetingState.hands = {};
meetingState.q = {};

function resetFeatures() {
  meetingState.feat = { noise: true, blur: false, layout: "grid", handUp: false, captions: false, recording: false, locked: false };
  meetingState.hands = {};
  meetingState.q = {};
  meetingState.lastSpeaker = null;
  wb.segs = []; wb.open = false;
  setMore("mNoise", true);
}

function featCleanup() {
  if (meetingState.decTimer) { clearInterval(meetingState.decTimer); meetingState.decTimer = null; }
  if (meetingState.rec) stopRecording(true);
  if (cap.on) { cap.on = false; try { cap.rec.stop(); } catch(e) {} }
  const p = document.getElementById("wbPanel"); if (p) p.remove();
  wb.open = false;
}

function applyHostUI() {
  document.querySelectorAll(".more-item[data-host]").forEach(function(el) { el.style.display = meetingState.isHost ? "flex" : "none"; });
  const eb = document.getElementById("endAllBtn");
  if (eb && meetingState.isHost) eb.style.display = "flex";
}

// ---- More sheet
function toggleMore() {
  const s = document.getElementById("moreSheet"), c = document.getElementById("moreScrim");
  if (!s) return;
  const open = !s.classList.contains("open");
  s.classList.toggle("open", open); c.classList.toggle("open", open);
}
function closeMore() {
  const s = document.getElementById("moreSheet"), c = document.getElementById("moreScrim");
  if (s) s.classList.remove("open");
  if (c) c.classList.remove("open");
}
function setMore(id, on, label) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.toggle("on", !!on);
  if (label) { const l = el.querySelector(".ml"); if (l) l.textContent = label; }
}

// ---- Raise hand
function toggleHand() {
  const f = meetingState.feat;
  f.handUp = !f.handUp;
  meetingState.hands.local = f.handUp;
  sendWs({ type: "hand", raised: f.handUp });
  setMore("mHand", f.handUp, f.handUp ? T("پایین آوردن دست", "Lower hand") : T("بالا بردن دست", "Raise hand"));
  decorateTiles(); renderParticipantList(); closeMore();
}
function onHand(msg) {
  meetingState.hands[msg.guestId] = !!msg.raised;
  const p = meetingState.participants.find(function(x) { return x.guestId === msg.guestId; });
  if (p) p.handUp = !!msg.raised;
  if (msg.raised) toast(msg.name + T(" دست بالا برد", " raised a hand"));
  decorateTiles(); renderParticipantList();
}

// ---- Layout: grid / speaker
function toggleLayout() {
  const f = meetingState.feat;
  f.layout = f.layout === "grid" ? "speaker" : "grid";
  setMore("mLayout", f.layout === "speaker", f.layout === "speaker" ? T("حالت شبکه", "Grid view") : T("حالت سخنران", "Speaker view"));
  updateMainTile(); closeMore();
}
function updateMainTile() {
  const grid = document.getElementById("videoGrid");
  if (!grid) return;
  const tiles = Array.prototype.slice.call(grid.children);
  const spk = meetingState.feat.layout === "speaker";
  grid.classList.toggle("spk", spk);
  if (!spk) { tiles.forEach(function(t) { t.removeAttribute("data-main"); }); return; }
  const main = tiles.find(function(t) { return t.classList.contains("screen-share"); }) ||
    (meetingState.lastSpeaker && document.getElementById(meetingState.lastSpeaker)) ||
    tiles.find(function(t) { return t.id !== "tile-local"; }) || tiles[0];
  tiles.forEach(function(t) { if (t === main) t.setAttribute("data-main", "1"); else t.removeAttribute("data-main"); });
}

// ---- Noise cancellation & background blur
function toggleNoise() {
  const f = meetingState.feat;
  f.noise = !f.noise;
  const t = (meetingState._rawMic && meetingState._rawMic.readyState === "live") ? meetingState._rawMic : (meetingState.localStream && meetingState.localStream.getAudioTracks()[0]);
  // echoCancellation must stay ON in every state, turning it off makes the voice loop and howl
  if (t) t.applyConstraints({ noiseSuppression: f.noise, echoCancellation: true, autoGainControl: true }).catch(function() {});
  setMore("mNoise", f.noise);
  toast(f.noise ? T("حذف نویز روشن شد", "Noise cancellation on") : T("حذف نویز خاموش شد", "Noise cancellation off"));
  closeMore();
}
async function toggleBlur() {
  const t = meetingState.localStream && meetingState.localStream.getVideoTracks()[0];
  const caps = t && t.getCapabilities ? t.getCapabilities() : null;
  if (!t || !caps || !caps.backgroundBlur) {
    closeMore();
    return toast(T("مرورگر یا دستگاه شما تار کردن پس‌زمینه را پشتیبانی نمی‌کند (کروم یا اج جدید روی کامپیوتر)", "Background blur is not supported on this browser or device"));
  }
  const f = meetingState.feat;
  f.blur = !f.blur;
  try { await t.applyConstraints({ advanced: [{ backgroundBlur: f.blur }] }); }
  catch(e) { f.blur = !f.blur; toast(T("تار کردن پس‌زمینه انجام نشد", "Could not change background blur")); }
  setMore("mBlur", f.blur);
  closeMore();
}

// ---- Live captions (browser speech recognition)
var cap = { rec: null, on: false, timer: null };
function capShow(name, text) {
  const el = document.getElementById("capBar");
  if (!el) return;
  el.style.display = "block";
  el.innerHTML = '<b>' + esc(name) + ':</b> ' + esc(text);
  clearTimeout(cap.timer);
  cap.timer = setTimeout(function() { el.style.display = "none"; }, 4500);
}
let capTranslateOn = false;
function toggleCapTranslate() {
  capTranslateOn = !capTranslateOn;
  setMore("mTr", capTranslateOn);
  toast(T(capTranslateOn ? "ترجمه زیرنویس روشن شد" : "ترجمه زیرنویس خاموش شد", capTranslateOn ? "Caption translation on" : "Caption translation off"));
  closeMore();
}

function toggleCaptions() {
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  closeMore();
  if (!SR) return toast(T("مرورگر شما زیرنویس زنده را پشتیبانی نمی‌کند (کروم را امتحان کنید)", "Live captions are not supported in this browser (try Chrome)"));
  if (cap.on) {
    cap.on = false;
    try { cap.rec.stop(); } catch(e) {}
    setMore("mCap", false);
    const el = document.getElementById("capBar"); if (el) el.style.display = "none";
    return;
  }
  cap.on = true;
  const r = new SR();
  r.lang = i18n.lang === "fa" ? "fa-IR" : "en-US";
  r.continuous = true;
  r.interimResults = true;
  r.onresult = function(e) {
    const res = e.results[e.results.length - 1];
    const text = res[0].transcript;
    if (!meetingState.micOn || !text) return;
    capShow(T("شما", "You"), text);
    sendWs({ type: "caption", text: text, final: res.isFinal });
  };
  r.onend = function() { if (cap.on) { try { r.start(); } catch(e) {} } };
  r.onerror = function(e) {
    if (e.error === "not-allowed" || e.error === "service-not-allowed") {
      cap.on = false; setMore("mCap", false);
      toast(T("اجازهٔ میکروفون برای زیرنویس داده نشد", "Microphone permission denied for captions"));
    }
  };
  cap.rec = r;
  try { r.start(); } catch(e) {}
  setMore("mCap", true);
  toast(T("زیرنویس روشن شد. گفتار هر نفر وقتی دیده می‌شود که او هم زیرنویس را روشن کرده باشد", "Captions on. You see someone's speech when they also have captions on"));
}

// ---- Whiteboard
var wb = { open: false, segs: [], drawing: false, last: null, color: "#111111", width: 4, pending: [], timer: null };
function wbLoad(arr) { wb.segs = Array.isArray(arr) ? arr : []; }
function wbEnsure() {
  if (document.getElementById("wbPanel")) return;
  const colors = ["#111111", "#e53935", "#1a73e8", "#34a853", "#fbbc04", "#8e24aa"];
  const d = document.createElement("div");
  d.id = "wbPanel"; d.className = "wb-panel";
  d.innerHTML = '<div class="wb-bar"><div class="wb-tools">' +
    colors.map(function(c) { return '<button class="wb-c" style="background:' + c + '" onclick="wbColor(&#39;' + c + '&#39;)"></button>'; }).join("") +
    '<button class="wb-t" title="' + T("پاک‌کن", "Eraser") + '" onclick="wbColor(&#39;#ffffff&#39;)">' + SVG.eraser + '</button>' +
    '<input type="range" min="2" max="30" value="4" oninput="wb.width=Number(this.value)">' +
    '<button class="wb-t" title="' + T("پاک کردن همه", "Clear all") + '" onclick="wbClear()">' + SVG.trash + '</button></div>' +
    '<button class="wb-x" onclick="wbClose()">' + SVG.x + '</button></div>' +
    '<div class="wb-stage"><canvas id="wbCanvas" width="1600" height="900"></canvas></div>';
  document.body.appendChild(d);
  const cv = document.getElementById("wbCanvas");
  const pos = function(e) { const r = cv.getBoundingClientRect(); return [(e.clientX - r.left) / r.width, (e.clientY - r.top) / r.height]; };
  const add = function(a, b) {
    const s = { a: a, b: b, c: wb.color, w: wb.width };
    wbDraw(s); wb.segs.push(s); wb.pending.push(s);
    if (!wb.timer) wb.timer = setTimeout(wbFlush, 40);
  };
  cv.addEventListener("pointerdown", function(e) { wb.drawing = true; wb.last = pos(e); try { cv.setPointerCapture(e.pointerId); } catch(x) {} add(wb.last, wb.last); e.preventDefault(); });
  cv.addEventListener("pointermove", function(e) { if (!wb.drawing) return; const p = pos(e); add(wb.last, p); wb.last = p; e.preventDefault(); });
  const end = function() { wb.drawing = false; };
  cv.addEventListener("pointerup", end);
  cv.addEventListener("pointercancel", end);
}
function wbFlush() {
  wb.timer = null;
  if (!wb.pending.length) return;
  sendWs({ type: "wb", segs: wb.pending });
  wb.pending = [];
}
function wbDraw(s) {
  const cv = document.getElementById("wbCanvas");
  if (!cv) return;
  const c = cv.getContext("2d");
  c.lineCap = "round"; c.lineJoin = "round";
  c.strokeStyle = s.c; c.lineWidth = s.w;
  c.beginPath();
  c.moveTo(s.a[0] * cv.width, s.a[1] * cv.height);
  c.lineTo(s.b[0] * cv.width + 0.01, s.b[1] * cv.height);
  c.stroke();
}
function wbRedraw() {
  const cv = document.getElementById("wbCanvas");
  if (!cv) return;
  const c = cv.getContext("2d");
  c.fillStyle = "#ffffff"; c.fillRect(0, 0, cv.width, cv.height);
  wb.segs.forEach(wbDraw);
}
function wbColor(c) { wb.color = c; }
function wbOpen(announce) {
  closeMore();
  wbEnsure();
  document.getElementById("wbPanel").style.display = "flex";
  wb.open = true;
  wbRedraw();
  if (announce) sendWs({ type: "wb-open" });
}
function wbClose() { const p = document.getElementById("wbPanel"); if (p) p.style.display = "none"; wb.open = false; }
function wbClear() { wb.segs = []; wb.pending = []; wbRedraw(); sendWs({ type: "wb-clear" }); }

// ---- Recording (host): picture of the grid + mixed audio -> .webm download
function onRecording(on, quiet) {
  const b = document.getElementById("recBadge");
  if (b) b.style.display = on ? "block" : "none";
  if (!quiet && !meetingState.isHost) toast(on ? T("ضبط جلسه شروع شد", "Recording started") : T("ضبط جلسه تمام شد", "Recording stopped"));
}
function recAddStream(stream) {
  const R = meetingState.rec;
  if (!R || !stream) return;
  stream.getAudioTracks().forEach(function(t) {
    if (R.srcs[t.id]) return;
    try { R.srcs[t.id] = R.actx.createMediaStreamSource(new MediaStream([t])); R.srcs[t.id].connect(R.dest); } catch(e) {}
  });
}
function recDraw() {
  const R = meetingState.rec;
  if (!R) return;
  const c = R.c2d, W = R.canvas.width, H = R.canvas.height;
  c.fillStyle = "#111"; c.fillRect(0, 0, W, H);
  const tiles = Array.prototype.slice.call(document.querySelectorAll("#videoGrid .video-tile"));
  const shared = tiles.filter(function(t) { return t.classList.contains("screen-share"); });
  const list = shared.length ? [shared[0]] : tiles;
  const n = list.length;
  if (!n) return;
  const cols = Math.ceil(Math.sqrt(n)), rows = Math.ceil(n / cols), cw = W / cols, ch = H / rows;
  list.forEach(function(t, i) {
    const x = (i % cols) * cw, y = Math.floor(i / cols) * ch;
    const v = t.querySelector("video");
    c.fillStyle = "#2d2d2d"; c.fillRect(x + 2, y + 2, cw - 4, ch - 4);
    if (v && v.videoWidth && !t.classList.contains("no-cam")) {
      const s = Math.min((cw - 4) / v.videoWidth, (ch - 4) / v.videoHeight);
      const dw = v.videoWidth * s, dh = v.videoHeight * s;
      try { c.drawImage(v, x + (cw - dw) / 2, y + (ch - dh) / 2, dw, dh); } catch(e) {}
    } else {
      const tag = t.querySelector(".name-tag span");
      const nm = tag ? tag.textContent : "?";
      c.fillStyle = "#3390ec"; c.beginPath(); c.arc(x + cw / 2, y + ch / 2, Math.min(cw, ch) / 6, 0, Math.PI * 2); c.fill();
      c.fillStyle = "#fff"; c.font = "bold " + Math.round(Math.min(cw, ch) / 6) + "px sans-serif"; c.textAlign = "center"; c.textBaseline = "middle";
      c.fillText(nm.charAt(0).toUpperCase(), x + cw / 2, y + ch / 2);
    }
    const tg = t.querySelector(".name-tag span");
    if (tg) { c.fillStyle = "rgba(0,0,0,.6)"; c.fillRect(x + 8, y + ch - 34, Math.min(cw - 16, 12 + tg.textContent.length * 11), 26); c.fillStyle = "#fff"; c.font = "16px sans-serif"; c.textAlign = "left"; c.textBaseline = "middle"; c.fillText(tg.textContent, x + 14, y + ch - 21); }
  });
}
function toggleRecording() {
  closeMore();
  if (meetingState.rec) return stopRecording(false);
  if (!window.MediaRecorder) return toast(T("مرورگر شما ضبط را پشتیبانی نمی‌کند", "Recording is not supported in this browser"));
  const canvas = document.createElement("canvas");
  canvas.width = 1280; canvas.height = 720;
  const AC = window.AudioContext || window.webkitAudioContext;
  const actx = new AC();
  const dest = actx.createMediaStreamDestination();
  const R = { canvas: canvas, c2d: canvas.getContext("2d"), actx: actx, dest: dest, srcs: {}, chunks: [], timer: null, recorder: null, mime: "video/webm" };
  meetingState.rec = R;
  recAddStream(meetingState.localStream);
  meetingState.peers.forEach(function(p) { if (p.remoteStream) recAddStream(p.remoteStream); });
  const out = canvas.captureStream(30);
  dest.stream.getAudioTracks().forEach(function(t) { out.addTrack(t); });
  const types = ["video/webm;codecs=vp9,opus", "video/webm;codecs=vp8,opus", "video/webm"];
  R.mime = types.find(function(t) { return MediaRecorder.isTypeSupported(t); }) || "";
  try { R.recorder = new MediaRecorder(out, R.mime ? { mimeType: R.mime, videoBitsPerSecond: 4000000 } : {}); }
  catch(e) { meetingState.rec = null; return toast(T("شروع ضبط ممکن نشد", "Could not start recording")); }
  R.recorder.ondataavailable = function(e) { if (e.data && e.data.size) R.chunks.push(e.data); };
  R.recorder.onstop = function() {
    const blob = new Blob(R.chunks, { type: R.mime || "video/webm" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "irovan-meet-" + (meetingState.roomId || "") + "-" + Date.now() + ".webm";
    document.body.appendChild(a); a.click();
    setTimeout(function() { URL.revokeObjectURL(a.href); a.remove(); }, 3000);
    try { actx.close(); } catch(e) {}
  };
  R.timer = setInterval(recDraw, 33);
  R.recorder.start(1000);
  setMore("mRec", true, T("توقف ضبط", "Stop recording"));
  sendWs({ type: "recording", on: true });
  onRecording(true, true);
  toast(T("ضبط شروع شد. با توقف، فایل دانلود می‌شود", "Recording started. The file downloads when you stop"));
}
function stopRecording(silent) {
  const R = meetingState.rec;
  if (!R) return;
  meetingState.rec = null;
  clearInterval(R.timer);
  try { R.recorder.stop(); } catch(e) {}
  setMore("mRec", false, T("ضبط جلسه", "Record"));
  if (!silent) { sendWs({ type: "recording", on: false }); onRecording(false, true); toast(T("ضبط تمام شد؛ فایل در حال دانلود است", "Recording stopped; downloading the file")); }
  else { try { sendWs({ type: "recording", on: false }); } catch(e) {} }
}

// ---- Lock / mute all / remove
function toggleLock() { sendWs({ type: "lock", locked: !meetingState.feat.locked }); closeMore(); }
function onLockState(l, quiet) {
  meetingState.feat.locked = l;
  setMore("mLock", l, l ? T("باز کردن قفل", "Unlock meeting") : T("قفل جلسه", "Lock meeting"));
  if (!quiet) toast(l ? T("جلسه قفل شد؛ کسی نمی‌تواند وارد شود", "Meeting locked") : T("قفل جلسه باز شد", "Meeting unlocked"));
}
function muteAll() { sendWs({ type: "mute-all" }); toast(T("همه بی‌صدا شدند", "Everyone muted")); closeMore(); }
function muteUser(id) { sendWs({ type: "mute-user", targetId: id }); toast(T("بی‌صدا شد", "Muted")); }
function hostMedia(id, kind, on) {
  const m = { type: "media-control", targetId: id };
  if (kind === "audio") m.audio = !!on; else m.video = !!on;
  sendWs(m);
  const who = (meetingState.participants.find(p => p.guestId === id) || {}).name || "";
  toast(kind === "audio"
    ? (on ? T("میکروفون " + who + " روشن شد", who + " unmuted") : T("میکروفون " + who + " بسته شد", who + " muted"))
    : (on ? T("دوربین " + who + " روشن شد", who + " camera on") : T("دوربین " + who + " بسته شد", who + " camera off")));
}
window.hostMedia = hostMedia;

// ---- "Connecting..." overlays (own client + remote tiles) ----
function ensureConnCss() {
  if (document.getElementById("connCss")) return;
  const st = document.createElement("style");
  st.id = "connCss";
  st.textContent =
    ".tile-conn{position:absolute;inset:0;z-index:6;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:10px;background:rgba(20,26,34,.72);color:#fff;font-size:13px;font-weight:600;border-radius:inherit;backdrop-filter:blur(2px)}" +
    ".tile-conn .spin{width:30px;height:30px;border-radius:50%;border:3px solid rgba(255,255,255,.25);border-top-color:#fff;animation:connspin .9s linear infinite}" +
    "@keyframes connspin{to{transform:rotate(360deg)}}" +
    ".meet-conn{position:fixed;inset:0;z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;background:rgba(15,20,26,.94);color:#fff;font-size:15px;font-weight:700;backdrop-filter:blur(3px)}" +
    ".meet-conn .spin{width:46px;height:46px;border-radius:50%;border:4px solid rgba(255,255,255,.2);border-top-color:#3390ec;animation:connspin .9s linear infinite}";
  document.head.appendChild(st);
}
function showTileConnecting(guestId) {
  try {
    ensureConnCss();
    const tile = document.getElementById("tile-" + guestId);
    if (!tile || tile.querySelector(".tile-conn")) return;
    const d = document.createElement("div");
    d.className = "tile-conn";
    d.innerHTML = '<div class="spin"></div><span>' + T("در حال اتصال...", "Connecting...") + '</span>';
    tile.appendChild(d);
  } catch(e) {}
}
function hideTileConnecting(guestId) {
  try {
    const tile = document.getElementById("tile-" + guestId);
    if (tile) { const o = tile.querySelector(".tile-conn"); if (o) o.remove(); }
  } catch(e) {}
}
function showMeetingOverlay() {
  try {
    ensureConnCss();
    if (document.getElementById("meetConn")) return;
    const d = document.createElement("div");
    d.id = "meetConn";
    d.className = "meet-conn";
    d.innerHTML = '<div class="spin"></div><span>' + T("اتصال قطع شد؛ در حال اتصال به جلسه...", "Connection lost; reconnecting to the meeting...") + '</span>';
    document.body.appendChild(d);
  } catch(e) {}
}
function hideMeetingOverlay() {
  try { const d = document.getElementById("meetConn"); if (d) d.remove(); } catch(e) {}
}
function kickUser(id) {
  if (!confirm(T("این نفر از جلسه حذف شود؟", "Remove this person from the meeting?"))) return;
  sendWs({ type: "kick", targetId: id });
}

// ---- Connection quality bars + tile badges
function startDecorate() {
  if (meetingState.decTimer) clearInterval(meetingState.decTimer);
  let n = 0;
  meetingState.decTimer = setInterval(function() {
    if (currentPage !== "meeting") return;
    n++;
    decorateTiles();
    if (n % 3 === 0) sampleQuality();
    syncLivePlayback();
  }, 1000);
}
// Keep remote audio/video truly live: if a stream falls behind (network hiccup,
// device stall), catch it up quickly instead of letting seconds of delay pile up.
function syncLivePlayback() {
  try {
    document.querySelectorAll("#videoGrid video").forEach(function(v) {
      if (!v.srcObject || v.paused) return;
      let behind = 0;
      try {
        if (v.buffered.length && v.currentTime != null) {
          behind = v.buffered.end(v.buffered.length - 1) - v.currentTime;
        }
      } catch(e) { return; }
      if (behind > 1.0 && v.playbackRate < 1.3) {
        v.playbackRate = 1.3; // fast-forward to drain accumulated delay
      } else if (behind < 0.3 && v.playbackRate !== 1) {
        v.playbackRate = 1;
      }
    });
  } catch(e) {}
}
async function sampleQuality() {
  const levels = [];
  for (const [id, peer] of meetingState.peers) {
    if (!peer.pc || peer.pc.connectionState !== "connected") continue;
    try {
      const stats = await peer.pc.getStats();
      let rtt = null, lost = 0, recv = 0;
      stats.forEach(function(s) {
        if (s.type === "candidate-pair" && (s.nominated || s.state === "succeeded") && s.currentRoundTripTime != null) rtt = s.currentRoundTripTime * 1000;
        if (s.type === "inbound-rtp" && !s.isRemote) { lost += s.packetsLost || 0; recv += s.packetsReceived || 0; }
      });
      const last = peer._qLast || { lost: 0, recv: 0 };
      const dl = lost - last.lost, dr = recv - last.recv;
      peer._qLast = { lost: lost, recv: recv };
      const loss = (dl + dr) > 0 ? Math.max(0, dl) / (dl + dr) * 100 : 0;
      const r = rtt == null ? 100 : rtt;
      const level = (r < 150 && loss < 2) ? 4 : (r < 300 && loss < 5) ? 3 : (r < 600 && loss < 10) ? 2 : 1;
      meetingState.q[id] = { level: level, rtt: r, loss: loss };
      levels.push(level);
    } catch(e) {}
  }
  if (levels.length) {
    const avg = Math.round(levels.reduce(function(a, b) { return a + b; }, 0) / levels.length);
    meetingState.q.local = { level: avg, rtt: 0, loss: 0 };
  }
}
function decorateTiles() {
  const grid = document.getElementById("videoGrid");
  if (!grid) return;
  Array.prototype.forEach.call(grid.children, function(t) {
    const id = t.id.replace("tile-", "");
    const hand = !!meetingState.hands[id];
    let hb = t.querySelector(".hand-badge");
    if (hand && !hb) { hb = document.createElement("div"); hb.className = "hand-badge"; hb.innerHTML = SVG.hand; t.appendChild(hb); }
    else if (!hand && hb) hb.remove();
    const q = meetingState.q[id];
    let qb = t.querySelector(".q-bars");
    if (q) {
      if (!qb) { qb = document.createElement("div"); qb.className = "q-bars"; t.appendChild(qb); }
      const col = q.level >= 4 ? "#34c759" : q.level === 3 ? "#a6d63c" : q.level === 2 ? "#fbbc04" : "#ea4335";
      let h = "";
      for (let i = 1; i <= 4; i++) h += '<i style="height:' + (3 + i * 3) + 'px;' + (i <= q.level ? 'background:' + col : '') + '"></i>';
      if (qb.getAttribute("data-s") !== h) { qb.innerHTML = h; qb.setAttribute("data-s", h); }
      qb.title = Math.round(q.rtt || 0) + " ms, " + (q.loss || 0).toFixed(1) + "%";
    }
  });
  updateMainTile();
}

window.addEventListener("load", init);

// ==================== Broadcast ads — live notify runtime ====================
// Open app  -> hibernating hub WebSocket push (instant)
// Any load  -> /api/broadcasts?after=<lastSeen> pull (missed ads)
// Android   -> routed to AndroidIromeet.adNotify (native BigPicture notification)
var bcWS = null;
var bcLastId = parseInt(localStorage.getItem("ir_bc_last") || "0", 10) || 0;
var IR_ANDROID = false; // set right below from the native bridge
try { IR_ANDROID = !!(window.AndroidIromeet && AndroidIromeet.meetingStart); } catch (e) {}

function bcPlatformOk(t) {
  return t === "all" || (t === "android" && IR_ANDROID) || (t === "web" && !IR_ANDROID);
}

function bcConnect() {
  if (!currentUser || !currentUser.id || currentPage === "meeting") {
    try { if (bcWS) bcWS.close(); } catch (e) {}
    bcWS = null;
    return;
  }
  if (bcWS) return;
  try {
    var ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") +
      location.host + "/ws-hub/?token=" + encodeURIComponent(API.token || ""));
    bcWS = ws;
    ws.onmessage = function(ev) {
      var m; try { m = JSON.parse(ev.data); } catch (e) { return; }
      bcShow(m);
    };
    ws.onclose = function() { if (bcWS === ws) bcWS = null; };
  } catch (e) {}
}

function bcShow(m) {
  if (!m || m.type !== "ad") return;
  if (!bcPlatformOk(m.targets)) return;
  if (m.id && m.id <= bcLastId) return;
  if (m.id) { bcLastId = m.id; localStorage.setItem("ir_bc_last", String(m.id)); }
  if (IR_ANDROID && window.AndroidIromeet && AndroidIromeet.adNotify) {
    AndroidIromeet.adNotify(m.id || 0, m.title || "iromeet", m.body || "", m.image || "", m.url || "");
    return;
  }
  // REAL system notification in the browser too (notification shade),
  // not just the in-page banner. Same tag as the Web Push copy, so the
  // two never stack — the shade keeps one entry per ad id.
  bcSystemNotify(m);
  bcBanner(m);
}

// ---- Web Push: real system notifications, even with the site closed ----
var bcPushSub = null;
function bcUrlB64ToBuf(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  var bin = atob(s), b = new Uint8Array(bin.length);
  for (var i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b.buffer;
}
function bcSystemNotify(m) {
  try {
    if (IR_ANDROID || !("serviceWorker" in navigator) || typeof Notification === "undefined") return;
    if (Notification.permission !== "granted") return;
    navigator.serviceWorker.ready.then(function(reg) {
      return reg.showNotification(m.title || "iromeet", {
        body: m.body || "", icon: "/icon-192.png", badge: "/icon-192.png",
        image: m.image || undefined,
        data: { type: "ad", id: m.id || 0, url: m.url || "" },
        tag: "irovan-ad-" + (m.id || 0), vibrate: [400, 200, 400, 200, 400] });
    }).catch(function() {});
  } catch (e) {}
}
function bcPushSubscribe() {
  if (!navigator.serviceWorker || !navigator.serviceWorker.ready) return Promise.reject("no sw");
  return navigator.serviceWorker.ready.then(function(reg) {
    return reg.pushManager.getSubscription().then(function(sub) {
      if (sub) return sub;
      return fetch("/api/push/vapid").then(function(r) { return r.json(); }).then(function(v) {
        if (!v || !v.key) throw new Error("no vapid key");
        return reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: bcUrlB64ToBuf(v.key) });
      });
    });
  }).then(function(sub) {
    bcPushSub = sub;
    return API.req("/api/push/subscribe", "POST", sub.toJSON());
  });
}
// Ask once (browser rules: notification permission needs a user gesture).
function bcPushSetup() {
  try {
    if (IR_ANDROID || !("serviceWorker" in navigator) || typeof Notification === "undefined") return;
    if (!currentUser || !currentUser.id) return; // logged-in users only
    if (Notification.permission === "granted") { bcPushSubscribe().catch(function() {}); return; }
    if (Notification.permission !== "default") return;
    if (localStorage.getItem("ir_push_asked")) return;
    localStorage.setItem("ir_push_asked", "1");
    var bar = document.createElement("div");
    bar.id = "bcPushBar";
    bar.dir = "rtl";
    bar.style.cssText = "position:fixed;bottom:14px;left:50%;transform:translateX(-50%);z-index:99998;" +
      "background:#1a73e8;color:#fff;border-radius:14px;box-shadow:0 6px 24px rgba(0,0,0,.3);" +
      "padding:10px 14px;display:flex;gap:10px;align-items:center;max-width:min(92vw,420px);font-family:inherit";
    bar.innerHTML = '<span style="font-size:13px">می‌خواهی اعلان‌های مهم را حتی وقتی سایت باز نیست دریافت کنی؟</span>' +
      '<button id="bcPushYes" style="background:#fff;color:#1a73e8;border:0;border-radius:10px;padding:8px 14px;font-weight:700;font-size:13px;cursor:pointer">دریافت اعلان‌ها</button>';
    document.body.appendChild(bar);
    document.getElementById("bcPushYes").onclick = function() {
      Notification.requestPermission().then(function(p) {
        bar.remove();
        if (p === "granted") bcPushSubscribe().catch(function() {});
      });
    };
    setTimeout(function() { if (bar.parentNode) bar.remove(); }, 30000);
  } catch (e) {}
}
setTimeout(bcPushSetup, 5000);
setInterval(bcPushSetup, 300000);

function bcBanner(m) {
  try {
    var old = document.getElementById("bcBanner");
    if (old) old.remove();
    var b = document.createElement("div");
    b.id = "bcBanner";
    b.dir = "rtl";
    b.style.cssText = "position:fixed;top:12px;left:50%;transform:translateX(-50%);z-index:99999;" +
      "background:#fff;color:#222;border-radius:16px;box-shadow:0 8px 30px rgba(0,0,0,.25);" +
      "max-width:min(92vw,380px);overflow:hidden;cursor:pointer;font-family:inherit";
    var html = '<div style="background:#1a73e8;color:#fff;padding:10px 16px;font-weight:600;font-size:14px">' +
      esc(m.title || "iromeet") + '</div>';
    if (m.image) html += '<img src="' + esc(m.image) + '" style="width:100%;max-height:200px;object-fit:cover;display:block">';
    html += '<div style="padding:10px 16px;font-size:13px;color:#444">' + esc(m.body || "") + '</div>';
    b.innerHTML = html;
    b.onclick = function() { b.remove(); if (m.url) { location.href = m.url; } };
    document.body.appendChild(b);
    setTimeout(function() { if (b.parentNode) b.remove(); }, 12000);
  } catch (e) {}
}

function bcCheckMissed() {
  if (!currentUser || !currentUser.id || IR_ANDROID) return;
  API.req("/api/broadcasts?after=" + bcLastId).then(function(r) {
    var items = (r && r.items) || [];
    if (items.length) bcShow({ type: "ad", id: items[0].id, title: items[0].title,
      body: items[0].body, image: items[0].image, url: items[0].url, targets: items[0].targets });
  }).catch(function() {});
}
setTimeout(bcCheckMissed, 4000);
setInterval(bcCheckMissed, 180000);
setInterval(bcConnect, 30000);
setTimeout(bcConnect, 1200); // connect the hub as soon as init() has the user, not 30s in
// keep the native side's session in sync so the offline poll works after login
var bcSyncTok = null;
function bcSyncIdentity() {
  if (!IR_ANDROID || !window.AndroidIromeet || !AndroidIromeet.setUserId) return;
  var tok = currentUser ? (API.token || "") : "";
  if (tok === bcSyncTok) return;
  bcSyncTok = tok;
  try { AndroidIromeet.setUserId(currentUser ? (currentUser.id || "") : "", tok); } catch (e) {}
}
setInterval(bcSyncIdentity, 60000);
setTimeout(bcSyncIdentity, 8000);
// ==================== end broadcast ads ====================

// ---- Source-copy deterrence (best effort; cannot be absolute in a browser) ----
document.addEventListener("contextmenu", function(e) {
  const t = (e.target && e.target.tagName) || "";
  if (t !== "INPUT" && t !== "TEXTAREA") e.preventDefault();
});
document.addEventListener("keydown", function(e) {
  const k = (e.key || "").toLowerCase();
  if ((e.ctrlKey || e.metaKey) && (k === "s" || k === "u")) e.preventDefault();
  if (e.key === "F12") e.preventDefault();
});
window.navigate = navigate;
window.toggleTheme = toggleTheme;
window.toggleLang = toggleLang;
window.doLogin = doLogin;
window.doRegister = doRegister;
window.doLogout = doLogout;
window.createMeeting = createMeeting;
window.joinByCode = joinByCode;
window.joinRoom = joinRoom;
window.toggleLobbyMic = toggleLobbyMic;
window.copyCode = copyCode;
window.toggleLobbyCam = toggleLobbyCam;
window.changeCamera = changeCamera;
window.changeMic = changeMic;
window.toggleMic = toggleMic;
window.toggleCam = toggleCam;
window.toggleScreenShare = toggleScreenShare;
window.toggleTileFull = toggleTileFull;
window.toggleMore = toggleMore;
window.closeMore = closeMore;
window.toggleHand = toggleHand;
window.toggleLayout = toggleLayout;
window.toggleNoise = toggleNoise;
window.toggleBlur = toggleBlur;
window.toggleCaptions = toggleCaptions;
window.wbOpen = wbOpen;
window.wbClose = wbClose;
window.wbClear = wbClear;
window.wbColor = wbColor;
window.toggleRecording = toggleRecording;
window.toggleLock = toggleLock;
window.muteAll = muteAll;
window.muteUser = muteUser;
window.kickUser = kickUser;
window.installApp = installApp;
window.openLightbox = openLightbox;
window.pickHomeDay = pickHomeDay;
window.toggleChat = toggleChat;
window.toggleParticipants = toggleParticipants;
window.sendChat = sendChat;
window.copyMeetingLink = copyMeetingLink;
window.leaveMeeting = leaveMeeting;
window.saveProfile = saveProfile;
window.esc = esc;
window.sendChatFile = sendChatFile;
window.toggleReactions = toggleReactions;
window.sendReaction = sendReaction;
// v3.16: belt-and-braces — delegated tap handler for the reaction bar.
// On some Android WebViews the inline onclick (window.sendReaction) is not
// bound yet / gets dropped, and tapping a sticker does nothing.
document.addEventListener("click", function(e) {
  const btn = e.target && e.target.closest ? e.target.closest(".react-emoji") : null;
  if (!btn || !document.getElementById("reactionBar")) return;
  const img = btn.querySelector("img[alt]");
  const emoji = img ? img.getAttribute("alt") : btn.getAttribute("data-emoji");
  if (emoji) {
    // stop the event so the inline onclick doesn't fire a SECOND send
    e.preventDefault(); e.stopPropagation();
    sendReaction(emoji);
  }
}, true);
// PiP events from the native shell (Android app) — class is toggled there too
window.addEventListener("ir-native-pip", function(e) {
  try { document.body.classList.toggle("ir-pip", !!(e && e.detail)); } catch (err) {}
});
window.toggleSpeaker = toggleSpeaker;
window.flipCamera = flipCamera;
// Poll dialog: ask a question + up to 4 options, broadcast to all participants
function startPoll() {
  var fa = i18n.lang === "fa";
  var q = prompt(fa ? "سوال نظرسنجی را بنویسید:" : "Poll question:");
  if (!q || !q.trim()) return;
  var opts = [];
  for (var i = 1; i <= 4; i++) {
    var o = prompt(fa ? "گزینه " + i + " (خالی بگذارید تا تمام شود):" : "Option " + i + " (leave empty to finish):");
    if (!o || !o.trim()) break;
    opts.push(o.trim());
  }
  if (opts.length < 2) { toast(fa ? "حداقل دو گزینه لازم است" : "At least two options are required"); return; }
  sendWs({ type: "poll-start", question: q.trim(), options: opts });
}
window.toggleCapTranslate = toggleCapTranslate;
window.openBgDialog = openBgDialog;
window.startPoll = startPoll;
window.startChatByEmail = startChatByEmail;
window.reopenMeeting = reopenMeeting;
window.openDm = openDm;
window.closeDm = closeDm;
window.startCallWith = startCallWith;
window.uploadAvatar = uploadAvatar;
window.setPref = setPref;
window.setDmPolicy = setDmPolicy;
window.pickNav = pickNav;
window.endMeetingForAll = endMeetingForAll;
window.sendDm = sendDm;
</script>
</body>
</html>`;
}
