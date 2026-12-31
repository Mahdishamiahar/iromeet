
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
    // v3.31: SLIDING session expiry. Sessions used to die exactly 7 days
    // after the last login — the APK's stored token then got 401 everywhere
    // (hub socket AND poll) and the app went permanently deaf, while the web
    // kept working on a fresh cookie. Now every USE of a session with less
    // than 5 days left extends the 7-day window again (throttled to at most
    // one D1/KV write per hour per session). As long as the app polls, the
    // token never dies.
    try {
      if (session.expires && session.expires - Date.now() < 5 * 24 * 60 * 60 * 1000
          && (!session.lastRefresh || Date.now() - session.lastRefresh > 60 * 60 * 1000)) {
        session.expires = Date.now() + 7 * 24 * 60 * 60 * 1000;
        session.lastRefresh = Date.now();
        const sv = JSON.stringify(session);
        try { await env.MEET_DB.prepare(
          "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
          .bind("session:" + token, sv).run(); } catch (e1) {}
        try { await env.MEET_KV.put("session:" + token, sv); } catch (e2) {}
      }
    } catch (e) {}
    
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

// v3.37: pick the email provider explicitly via EMAIL_PROVIDER, or auto-detect
// it from the API key format (Resend keys start with "re_", Brevo with
// "xkeysib-"). Falls back to Brevo for legacy keys without a known prefix.
function emailProvider(env) {
  const p = String(env.EMAIL_PROVIDER || "").toLowerCase().trim();
  if (p === "brevo" || p === "resend") return p;
  const k = emailApiKey(env);
  if (k.indexOf("re_") === 0) return "resend";
  if (k.indexOf("xkeysib-") === 0) return "brevo";
  return "brevo";
}

async function sendOtpEmail(env, toEmail, code) {
  const provider = emailProvider(env);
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

    // v3.36: automatic personal welcome notification to the fresh account
    await sendWelcome(env, userId, name);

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

  // ==================== Two-step registration (email code verification) ====================
  // Step 1: validate fields, ensure email is free, send a 6-digit code.
  if (path === "/api/auth/register/start" && request.method === "POST") {
    if (!emailApiKey(env)) return json({ ok: false, error: "ثبت‌نام با تأیید ایمیل هنوز فعال نشده است" }, 503);
    const rspIp = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("regstart:" + rspIp, 8, 3600000)) return json({ ok: false, error: "تلاش‌های زیاد؛ یک ساعت دیگر امتحان کنید" }, 429);
    let body = {}; try { body = await request.json(); } catch (e) { return json({ ok: false, error: "درخواست نامعتبر است" }, 400); }
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const name = String(body.name || "").trim().slice(0, 40);
    if (!email || !password || !name) return json({ ok: false, error: "تمام فیلدها الزامی هستند" }, 400);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ ok: false, error: "ایمیل معتبر نیست" }, 400);
    if (password.length < 6) return json({ ok: false, error: "رمز حداقل ۶ کاراکتر" }, 400);
    try {
      const ex = await env.MEET_DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
      if (ex) return json({ ok: false, error: "این ایمیل قبلاً ثبت شده؛ وارد شوید" }, 409);
    } catch (e) {
      try { const ex2 = await env.MEET_KV.get("email:" + email); if (ex2) return json({ ok: false, error: "این ایمیل قبلاً ثبت شده؛ وارد شوید" }, 409); } catch (e2) {}
    }
    const now = Date.now();
    const okey = "otp:" + email;
    const prev = await otpStoreGet(env, okey);
    if (prev && prev.s && now - prev.s < OTP_RESEND_MS) {
      const wait = Math.ceil((OTP_RESEND_MS - (now - prev.s)) / 1000);
      return json({ ok: false, error: "کد قبلاً ارسال شده؛ " + wait + " ثانیه دیگر امتحان کنید", wait }, 429);
    }
    const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
    try { await sendOtpEmail(env, email, code); }
    catch (e) { return json({ ok: false, error: "ارسال ایمیل ناموفق بود؛ بعداً امتحان کنید [" + String((e && e.message) || e).slice(0, 180) + "]" }, 502); }
    await otpStorePut(env, okey, { c: code, e: now + OTP_TTL_MS, a: 0, s: now }, Math.ceil(OTP_TTL_MS / 1000) + 60);
    return json({ ok: true, expires: Math.round(OTP_TTL_MS / 1000) });
  }

  // Step 2: verify the code, then create the account with the provided name/password.
  if (path === "/api/auth/register/verify" && request.method === "POST") {
    const rvpIp = request.headers.get("CF-Connecting-IP") || "?";
    if (!rateLimit("otpver:" + rvpIp, 20, 600000)) return json({ ok: false, error: "تلاش‌های زیاد؛ کمی بعد امتحان کنید" }, 429);
    let body = {}; try { body = await request.json(); } catch (e) { return json({ ok: false, error: "درخواست نامعتبر است" }, 400); }
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const name = String(body.name || "").trim().slice(0, 40);
    const code = String(body.code || "").trim();
    if (!email || !password || !name) return json({ ok: false, error: "تمام فیلدها الزامی هستند" }, 400);
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ ok: false, error: "ایمیل معتبر نیست" }, 400);
    if (password.length < 6) return json({ ok: false, error: "رمز حداقل ۶ کاراکتر" }, 400);
    if (!/^\d{6}$/.test(code)) return json({ ok: false, error: "کد ۶ رقمی را وارد کنید" }, 400);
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
    const userId = genToken().substring(0, 16);
    const hashed = await hashPassword(password);
    try {
      const ex = await env.MEET_DB.prepare("SELECT id FROM users WHERE email = ?").bind(email).first();
      if (ex) return json({ ok: false, error: "این ایمیل قبلاً ثبت شده؛ وارد شوید" }, 409);
      await env.MEET_DB.prepare("INSERT INTO users (id, email, password, name, role, banned, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)")
        .bind(userId, email, hashed, name, "user", Date.now()).run();
    } catch (e) {
      try {
        const ex2 = await env.MEET_KV.get("email:" + email);
        if (ex2) return json({ ok: false, error: "این ایمیل قبلاً ثبت شده؛ وارد شوید" }, 409);
        const uobj = { id: userId, email, password: hashed, name, avatar: "", role: "user", banned: false, created_at: Date.now() };
        await env.MEET_KV.put("user:" + userId, JSON.stringify(uobj));
        await env.MEET_KV.put("email:" + email, userId);
      } catch (e2) { return json({ ok: false, error: "خطا در ساخت حساب؛ بعداً امتحان کنید" }, 500); }
    }
    // v3.36: automatic personal welcome notification to the fresh account
    await sendWelcome(env, userId, name);
    const otoken = genToken();
    const osession = { userId, expires: Date.now() + 7 * 24 * 60 * 60 * 1000 };
    try {
      await env.MEET_DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?)").bind("session:" + otoken, JSON.stringify(osession)).run();
    } catch (e) {
      try { if (env.MEET_KV) await env.MEET_KV.put("session:" + otoken, JSON.stringify(osession)); } catch (e2) {}
    }
    return json({ ok: true, token: otoken, user: { id: userId, name, email, avatar: "", role: "user" } });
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
    catch (e) { return json({ ok: false, error: "ارسال ایمیل ناموفق بود؛ بعداً امتحان کنید [" + String((e && e.message) || e).slice(0, 180) + "]" }, 502); }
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
    // v3.36: welcome notification only when the OTP login created the account
    if (created) await sendWelcome(env, user.id, user.name);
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
      // v3.36: automatic welcome notification to the fresh account
      await sendWelcome(env, guser.id, guser.name);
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
      // v3.36: automatic welcome notification to the fresh account
      await sendWelcome(env, gnuser.id, gnuser.name);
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

  // v3.37: last 100 APK launches (stage ready/timeout/error) — see /api/app-launch
  if (path === "/api/admin/launches" && request.method === "GET") {
    try {
      const r = await env.MEET_DB.prepare("SELECT id, ts, stage, ver, model, os, ua, ip, country, err FROM app_launches ORDER BY id DESC LIMIT 100").all();
      return json({ ok: true, launches: r.results || [] });
    } catch (e) { return json({ ok: true, launches: [] }); }
  }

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
      // v3.35: ?q= searches by name or email (live filter in the panel)
      const u = new URL(request.url);
      const q = String(u.searchParams.get("q") || "").trim().slice(0, 60);
      let r;
      if (q) {
        const like = "%" + q.replace(/[%_]/g, "") + "%";
        r = await env.MEET_DB.prepare(
          "SELECT id, email, name, role, banned, created_at FROM users WHERE name LIKE ? OR email LIKE ? ORDER BY created_at DESC LIMIT 100").bind(like, like).all();
      } else {
        r = await env.MEET_DB.prepare("SELECT id, email, name, role, banned, created_at FROM users ORDER BY created_at DESC LIMIT 100").all();
      }
      return json({ ok: true, users: r.results || [] });
    } catch(e) {
      return json({ ok: true, users: [] });
    }
  }

  // v3.35: ban / unban a user
  if (path === "/api/admin/ban" && request.method === "POST") {
    let b = null;
    try { b = await request.json(); } catch (e) {}
    const userId = String((b && b.userId) || "");
    const banned = (b && b.banned) ? 1 : 0;
    if (!userId) return json({ ok: false, error: "شناسه نامعتبر" }, 400);
    try {
      await env.MEET_DB.prepare("UPDATE users SET banned = ? WHERE id = ?").bind(banned, userId).run();
      return json({ ok: true, banned });
    } catch (e) { return json({ ok: false, error: "خطای دیتابیس" }, 500); }
  }

  // v3.35: personal notification — goes ONLY to this user (hub socket + Web
  // Push), never to the public broadcast feed
  if (path === "/api/admin/notify-user" && request.method === "POST") {
    let b = null;
    try { b = await request.json(); } catch (e) {}
    const userId = String((b && b.userId) || "").slice(0, 32);
    const title = String((b && b.title) || "").trim().slice(0, 80);
    const body = String((b && b.body) || "").trim().slice(0, 300);
    const image = String((b && b.image) || "").trim().slice(0, 500);
    const link = String((b && b.url) || "").trim().slice(0, 500);
    if (!userId || !title) return json({ ok: false, error: "عنوان و کاربر الزامی است" }, 400);
    if (image && !/^https:\/\//.test(image)) return json({ ok: false, error: "آدرس عکس باید https باشد" }, 400);
    let target = null;
    try { target = await env.MEET_DB.prepare("SELECT id, name, banned FROM users WHERE id = ?").bind(userId).first(); } catch (e) {}
    if (!target) return json({ ok: false, error: "کاربر پیدا نشد" }, 404);
    // v3.36: shared sender (row + hub push + Web Push + reach counter)
    const pr = await pushPersonal(env, userId, title, body, link, image);
    if (!pr.id) return json({ ok: false, error: "خطای دیتابیس" }, 500);
    return json({ ok: true, id: pr.id, delivered: pr.delivered, pushed: pr.pushed, name: target.name });
  }

  // v3.35: LIVE dashboard — open hub sockets (right now) + 7-day trends
  // (new users / meetings / participant joins, Tehran-timezone days)
  if (path === "/api/admin/live" && request.method === "GET") {
    let live = { total: 0, users: 0, anon: 0 };
    try {
      const stub = env.HUB.get(env.HUB.idFromName("hub"));
      const hr = await stub.fetch("https://hub/count");
      live = await hr.json();
    } catch (e) {}
    const TOTZ = 12600000; // Tehran UTC+03:30 offset in ms
    const since = Date.now() - 7 * 86400000;
    const today = Math.floor((Date.now() + TOTZ) / 86400000);
    const days = []; // index 0 = 6 days ago ... 6 = today
    for (let i = 0; i < 7; i++) days.push({ day: today - 6 + i, users: 0, rooms: 0, joins: 0 });
    const byDay = (rows, col) => { for (const r of (rows || [])) { const i = r.d - (today - 6); if (i >= 0 && i < 7) days[i][col] = r.c; } };
    try {
      const q1 = await env.MEET_DB.prepare(
        "SELECT CAST((created_at + ?) / 86400000 AS INTEGER) d, COUNT(*) c FROM users WHERE created_at > ? GROUP BY d").bind(TOTZ, since).all();
      byDay(q1.results, "users");
      const q2 = await env.MEET_DB.prepare(
        "SELECT CAST((created_at + ?) / 86400000 AS INTEGER) d, COUNT(*) c FROM rooms WHERE created_at > ? GROUP BY d").bind(TOTZ, since).all();
      byDay(q2.results, "rooms");
      const q3 = await env.MEET_DB.prepare(
        "SELECT CAST((joined_at + ?) / 86400000 AS INTEGER) d, COUNT(*) c FROM room_participants WHERE joined_at > ? GROUP BY d").bind(TOTZ, since).all();
      byDay(q3.results, "joins");
    } catch (e) {}
    return json({ ok: true, live, days });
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
    // v3.33: SCHEDULED SEND — sendAt in the future stores the row (sent=0) and
    // the every-minute cron scheduler fans it out at the right minute.
    // Accepted: epoch-ms number, or "YYYY-MM-DDTHH:mm" (Tehran, UTC+03:30).
    let sendAt = 0;
    if (b.sendAt) {
      if (typeof b.sendAt === "number") sendAt = b.sendAt;
      else {
        const m = String(b.sendAt).match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})/);
        if (m) sendAt = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]) - 210 * 60000;
      }
    }
    const scheduleIt = sendAt > now + 30000;
    let id = 0;
    try {
      const r = await env.MEET_DB.prepare(
        "INSERT INTO broadcasts (title, body, image, url, targets, created_at, send_at, sent) VALUES (?,?,?,?,?,?,?,?)")
        .bind(title, body, image, link, targets, now, scheduleIt ? sendAt : 0, scheduleIt ? 0 : 1).run();
      id = r.meta.last_row_id;
    } catch (e) {
      return json({ ok: false, error: "خطای دیتابیس: " + String(e?.message || e) }, 500);
    }
    if (scheduleIt) return json({ ok: true, id, scheduled: true, sendAt });

    const payload = { type: "ad", id, title, body, image, url: link, targets, ts: now };
    const fo = await fanoutBroadcast(env, payload, targets);
    return json({ ok: true, id, delivered: fo.delivered, pushed: fo.pushed });
  }

  // v3.33: delete a notification from the history — a deleted row can never
  // reach a device again (polls read straight from this table).
  if (path === "/api/admin/broadcast" && request.method === "DELETE") {
    await ensureBroadcast(env);
    const u = new URL(request.url);
    const id = parseInt(u.searchParams.get("id") || "0", 10) || 0;
    if (!id) return json({ ok: false, error: "شناسه نامعتبر" }, 400);
    try { await env.MEET_DB.prepare("DELETE FROM broadcasts WHERE id = ?").bind(id).run(); }
    catch (e) { return json({ ok: false, error: "خطای دیتابیس" }, 500); }
    return json({ ok: true });
  }

  if (path === "/api/admin/broadcasts" && request.method === "GET") {
    await ensureBroadcast(env);
    try {
      const r = await env.MEET_DB.prepare(
        "SELECT id, title, body, image, url, targets, created_at, send_at, sent, target_user, reach FROM broadcasts ORDER BY id DESC LIMIT 50").all();
      // resolve personal notification targets to display names
      const names = {};
      const tids = [...new Set((r.results || []).map(x => x.target_user).filter(Boolean))];
      for (const tid of tids) {
        try {
          const t = await env.MEET_DB.prepare("SELECT name FROM users WHERE id = ?").bind(tid).first();
          names[tid] = t ? t.name : tid;
        } catch (e) { names[tid] = tid; }
      }
      return json({ ok: true, items: r.results || [], names });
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
      created_at INTEGER NOT NULL,
      send_at INTEGER DEFAULT 0,
      sent INTEGER DEFAULT 1
    )`).run();
  } catch (e) {}
  // v3.33: upgrade pre-existing installs (ALTER errors are fine when the
  // column already exists)
  try { await env.MEET_DB.prepare("ALTER TABLE broadcasts ADD COLUMN send_at INTEGER DEFAULT 0").run(); } catch (e) {}
  try { await env.MEET_DB.prepare("ALTER TABLE broadcasts ADD COLUMN sent INTEGER DEFAULT 1").run(); } catch (e) {}
  // v3.35: personal (single-user) notifications are stored here so the panel
  // history shows them too; public reads exclude rows with a target_user.
  try { await env.MEET_DB.prepare("ALTER TABLE broadcasts ADD COLUMN target_user TEXT DEFAULT ''").run(); } catch (e) {}
  // v3.36: instant-reach counter — how many devices got the notification the
  // moment it was sent (open hub sockets + successful Web Pushes).
  try { await env.MEET_DB.prepare("ALTER TABLE broadcasts ADD COLUMN reach INTEGER DEFAULT 0").run(); } catch (e) {}
}

// ==================== v3.36: shared personal-notification sender ============
// Stores the row (target_user set, so it never appears in the public feed)
// then pushes it to that one user over the hub socket + Web Push. Used by the
// panel "notify-user" button, the automatic welcome message and the weekly
// admin report.
async function pushPersonal(env, userId, title, body, url, image) {
  await ensureBroadcast(env);
  const now = Date.now();
  let id = 0;
  try {
    const r = await env.MEET_DB.prepare(
      "INSERT INTO broadcasts (title, body, image, url, targets, created_at, send_at, sent, target_user) VALUES (?,?,?,?,?,?,?,?,?)")
      .bind(title, body || "", image || "", url || "", "all", now, 0, 1, userId).run();
    id = r.meta.last_row_id;
  } catch (e) { return { id: 0, delivered: 0, pushed: 0 }; }
  const payload = { type: "ad", id, title, body: body || "", image: image || "", url: url || "", targets: "all", ts: now };
  let delivered = 0, pushed = 0;
  try {
    const hub = env.HUB.get(env.HUB.idFromName("hub"));
    const hr = await hub.fetch("https://hub/push", { method: "POST",
      body: JSON.stringify({ userIds: [userId], payload }) });
    const hd = await hr.json();
    delivered = (hd.delivered || []).length;
  } catch (e) {}
  try { pushed = await webPushToUser(env, userId, payload); } catch (e) {}
  try { await env.MEET_DB.prepare("UPDATE broadcasts SET reach = ? WHERE id = ?").bind(delivered + pushed, id).run(); } catch (e) {}
  return { id, delivered, pushed };
}

// v3.36: automatic welcome message to every newly created account — personal
// notification only for that user, sent the moment the account exists.
async function sendWelcome(env, userId, name) {
  try {
    await pushPersonal(env, userId,
      "خوش آمدید، " + (name || "دوست من") + "!",
      "حساب شما در iromeet ساخته شد. اولین جلسه‌تان را بسازید و لینکش را برای دوستان بفرستید — یا با شناسه جلسه به یک جلسه بپیوندید.",
      "/");
  } catch (e) {}
}

// ==================== v3.36: weekly auto-report to the admins ===============
// Every Friday after 12:00 Tehran time the every-minute cron sends each admin
// a personal notification summarising the last 7 days. Once per week (the
// marker is stored in KV, so a worker restart cannot duplicate it).
async function weeklyAdminReport(env) {
  if (!env.MEET_KV) return;
  const TOTZ = 12600000; // Tehran UTC+03:30
  const t = new Date(Date.now() + TOTZ);
  if (t.getUTCDay() !== 5 || t.getUTCHours() < 12) return; // 5 = Friday
  const weekIdx = Math.floor((Date.now() + TOTZ) / (7 * 86400000));
  let last = 0;
  try { last = parseInt((await env.MEET_KV.get("report:lastWeek")) || "0", 10) || 0; } catch (e) {}
  if (last === weekIdx) return;
  const since = Date.now() - 7 * 86400000;
  let users = 0, rooms = 0, joins = 0, total = 0;
  try { users = ((await env.MEET_DB.prepare("SELECT COUNT(*) c FROM users WHERE created_at > ?").bind(since).first()) || {}).c || 0; } catch (e) {}
  try { rooms = ((await env.MEET_DB.prepare("SELECT COUNT(*) c FROM rooms WHERE created_at > ?").bind(since).first()) || {}).c || 0; } catch (e) {}
  try { joins = ((await env.MEET_DB.prepare("SELECT COUNT(*) c FROM room_participants WHERE joined_at > ?").bind(since).first()) || {}).c || 0; } catch (e) {}
  try { total = ((await env.MEET_DB.prepare("SELECT COUNT(*) c FROM users").first()) || {}).c || 0; } catch (e) {}
  const body = "\u06f7 \u0631\u0648\u0632 \u06af\u0630\u0634\u062a\u0647: " + users + " \u06a9\u0627\u0631\u0628\u0631 \u062c\u062f\u06cc\u062f\u060c " + rooms + " \u062c\u0644\u0633\u0647 \u062c\u062f\u06cc\u062f\u060c " + joins + " \u0648\u0631\u0648\u062f \u0628\u0647 \u062c\u0644\u0633\u0647 \u2014 \u0645\u062c\u0645\u0648\u0639 \u06a9\u0627\u0631\u0628\u0631\u0627\u0646: " + total;
  try {
    const admins = await env.MEET_DB.prepare("SELECT id FROM users WHERE role = 'admin' AND banned = 0").all();
    for (const a of (admins.results || [])) {
      try { await pushPersonal(env, a.id, "\u06af\u0632\u0627\u0631\u0634 \u0647\u0641\u062a\u06af\u06cc iromeet", body, "/"); } catch (e) {}
    }
  } catch (e) {}
  try { await env.MEET_KV.put("report:lastWeek", String(weekIdx)); } catch (e) {}
}

// v3.35: Web Push to ONE user only (personal notification)
async function webPushToUser(env, userId, payload) {
  await ensurePushTable(env);
  let subs = [];
  try {
    const r = await env.MEET_DB.prepare("SELECT endpoint, p256dh, auth FROM push_subs WHERE user_id = ?").bind(userId).all();
    subs = r.results || [];
  } catch (e) { return 0; }
  let sent = 0;
  await Promise.allSettled(subs.map(async (s) => {
    try { if ((await webPushSend(env, s, payload)) === "sent") sent++; } catch (e) {}
  }));
  return sent;
}

// ==================== Fanout: hub sockets + Web Push (shared by instant and
// scheduled sends) ====================
async function fanoutBroadcast(env, payload, targets) {
  let delivered = 0, pushed = 0;
  // instant push to every open app (Android WebView + browser)
  try {
    const ur = await env.MEET_DB.prepare("SELECT id FROM users WHERE banned = 0 LIMIT 5000").all();
    const ids = (ur.results || []).map(r => r.id);
    // v3.32: anonymous app sockets (guests without an account) get the ad too
    if (!ids.includes("anon")) ids.push("anon");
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
  try { pushed = await webPushFanout(env, payload, targets); } catch (e) {}
  // v3.36: remember the instant reach of this broadcast (shared by instant and
  // scheduled sends — both go through here with payload.id set)
  try { if (payload.id) await env.MEET_DB.prepare("UPDATE broadcasts SET reach = ? WHERE id = ?").bind(delivered + pushed, payload.id).run(); } catch (e) {}
  return { delivered, pushed };
}

// ==================== Scheduled broadcast dispatcher ====================
// Runs every minute from the worker's cron trigger (registered via the
// /schedules REST endpoint in deploy_worker.sh). Picks up rows inserted with
// a future send_at (sent=0) and fans them out the moment they are due —
// identical to an instant send. A row is marked sent=1 AFTER the fanout, so
// a crashed attempt retries on the next tick (at-least-once delivery).
async function dispatchScheduledBroadcasts(env) {
  await ensureBroadcast(env);
  const now = Date.now();
  let due = [];
  try {
    const r = await env.MEET_DB.prepare(
      "SELECT id, title, body, image, url, targets, send_at FROM broadcasts WHERE sent = 0 AND send_at > 0 AND send_at <= ? ORDER BY id ASC LIMIT 5")
      .bind(now).all();
    due = r.results || [];
  } catch (e) { return; }
  for (const row of due) {
    try {
      const payload = { type: "ad", id: row.id, title: row.title, body: row.body,
        image: row.image, url: row.url, targets: row.targets, ts: row.send_at };
      await fanoutBroadcast(env, payload, row.targets);
    } catch (e) {}
    try { await env.MEET_DB.prepare("UPDATE broadcasts SET sent = 1 WHERE id = ?").bind(row.id).run(); } catch (e) {}
  }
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
      // v3.32: guests (user_id "0", no users row) receive ads as well
      "SELECT s.endpoint, s.p256dh, s.auth FROM push_subs s LEFT JOIN users u ON u.id = s.user_id WHERE u.id IS NULL OR u.banned = 0").all();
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
    // v3.32: guests may subscribe too — anonymous browsers get REAL push
    // notifications without an account (user_id "0" = guest). When the guest
    // later logs in, the endpoint upsert re-attaches the subscription to the
    // real user id.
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
        .bind(user ? user.id : "0", endpoint, p256dh, auth, Date.now()).run();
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
  // v3.36: personal notifications (welcome message, admin notify, weekly
  // report) are served to their OWNER alongside the public feed — a device
  // that was offline at send time still gets them on its next poll.
  let me = "";
  try { const mu = await getUser(env, token); if (mu && mu.id) me = mu.id; } catch (e) {}
  // v3.32: public read — users WITHOUT an account get ads on load / poll too
  // (broadcast content is public by design; the 401 gate kept guests deaf).
  await ensureBroadcast(env);
  const after = parseInt(u.searchParams.get("after") || "0", 10) || 0;
  const now = Date.now();
  try {
    // v3.33: latest = id of the newest SENT broadcast. Fresh installs first
    // SYNC to it (silently) so the whole history never replays on a new
    // device or after a reinstall / app update. Unsent (scheduled) rows are
    // never visible here.
    const lr = await env.MEET_DB.prepare("SELECT MAX(id) AS latest FROM broadcasts WHERE sent = 1 AND (target_user IS NULL OR target_user = '')").first();
    const latest = (lr && lr.latest) || 0;
    // after=0 (a device we know nothing about): only ads from the LAST
    // 10 MINUTES are eligible — never the whole history. Personal rows are
    // included only when they belong to the caller.
    if (after === 0) {
      const rr = await env.MEET_DB.prepare(
        "SELECT id, title, body, image, url, targets, created_at FROM broadcasts WHERE sent = 1 AND created_at > ? AND (target_user IS NULL OR target_user = '' OR target_user = ?) ORDER BY id DESC LIMIT 10")
        .bind(now - 10 * 60 * 1000, me).all();
      return json({ ok: true, items: rr.results || [], latest });
    }
    const r = await env.MEET_DB.prepare(
      "SELECT id, title, body, image, url, targets, created_at FROM broadcasts WHERE sent = 1 AND id > ? AND (target_user IS NULL OR target_user = '' OR target_user = ?) ORDER BY id DESC LIMIT 10")
      .bind(after, me).all();
    return json({ ok: true, items: r.results || [], latest });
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
      // Real capacity of this room (voice call rooms are created with 2)
      const roomCap = Math.max(2, parseInt(urlParams.get("cap")) || 10);
      // A reconnecting user whose old seat is still held (grace period) must
      // never be counted against the capacity check below.
      let priorSeat = null;
      for (const st of this.sessions.values()) {
        if (st.disconnected && ((userId && st.userId === userId) || (!userId && !st.userId && st.name === name))) { priorSeat = st; break; }
      }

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

      if (!isHost && !priorSeat && this.sessions.size >= roomCap) {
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

      case "ping":
        try { sender.ws.send(JSON.stringify({ type: "pong" })); } catch(e) {}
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
        if (target && target.ws && target.ws.readyState === 1) {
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

    if (url.pathname === "/count") {
      // v3.35: live stats for the admin panel — total open hub sockets,
      // split into identified users and anonymous (guest) app sockets.
      const all = this.state.getWebSockets();
      const anon = this.state.getWebSockets(["anon"]).length;
      return new Response(JSON.stringify({ total: all.length, anon, users: all.length - anon }),
        { headers: { "Content-Type": "application/json" } });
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
  // v3.33: cron trigger (every minute) dispatches scheduled broadcasts.
  // v3.36: the same cron also sends the weekly report to the admins.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(dispatchScheduledBroadcasts(env));
    ctx.waitUntil(weeklyAdminReport(env));
  },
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
          // v3.32: ANONYMOUS app sockets — users WITHOUT an account get instant
          // broadcast ads too. Only the APK connects with ?anon=1; web guests use
          // Web Push. No private data can reach an anon socket: it is tagged
          // "anon" and the hub only ever delivers broadcast payloads to it.
          const anon = !hubUser && reqUrl.searchParams.get("anon") === "1";
          if (!hubUser && !anon) return new Response("unauthorized", { status: 401 });
          const trusted = new URL(request.url);
          trusted.searchParams.delete("token");
          trusted.searchParams.set("user_id", hubUser ? hubUser.id : "anon");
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
        // Real room capacity goes to the DO so small rooms (voice call = 2) are enforced there too
        trusted.searchParams.set("cap", String(room.capacity || 10));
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

    // v3.37: APK launch beacon — shows whether a device (e.g. a store
    // reviewer's) actually reached the server and how the load went:
    //   stage=ready    page rendered, appReady received
    //   stage=timeout  page did not render within 15 s (native watchdog)
    //   stage=error    main document failed (HTTP code / description in err)
    // Read with GET /api/admin/launches (admin only). Never blocks the caller.
    if (path === "/api/app-launch" && request.method === "GET") {
      const ip = request.headers.get("CF-Connecting-IP") || "";
      if (!rateLimit("launch:" + ip, 30, 60000)) return json({ ok: true });
      const u = new URL(request.url);
      const stage = u.searchParams.get("stage") || "";
      const clip = (k, n) => String(u.searchParams.get(k) || "").replace(/[^\w.\- :/]/g, "").slice(0, n);
      const ipCoarse = ip.includes(".") ? ip.split(".").slice(0, 2).join(".") + ".x.x" : "";
      try {
        await env.MEET_DB.prepare("CREATE TABLE IF NOT EXISTS app_launches (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, stage TEXT, ver TEXT, model TEXT, os TEXT, ua TEXT, ip TEXT, country TEXT, err TEXT)").run();
        await env.MEET_DB.prepare("INSERT INTO app_launches (ts, stage, ver, model, os, ua, ip, country, err) VALUES (?,?,?,?,?,?,?,?,?)")
          .bind(Date.now(), ["ready", "timeout", "error"].includes(stage) ? stage : "other",
                clip("v", 12), clip("model", 40), clip("os", 12), clip("sdk", 12), ipCoarse,
                String(request.headers.get("CF-IPCountry") || "").slice(0, 2), clip("err", 120)).run();
      } catch (e) {}
      return json({ ok: true });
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
        name: "Irovan Meet", short_name: "Irovan Meet", description: "Irovan Meet",
        start_url: "/", scope: "/", display: "standalone", orientation: "any",
        background_color: "#ffffff", theme_color: "#1a73e8", lang: "fa", dir: "rtl",
        icons: [
          { src: "/icon-192.png?v=9", sizes: "192x192", type: "image/png", purpose: "any" },
          { src: "/icon-512.png?v=9", sizes: "512x512", type: "image/png", purpose: "any" },
          { src: "/icon-512.png?v=9", sizes: "512x512", type: "image/png", purpose: "maskable" }
        ]
      }), { headers: { "Content-Type": "application/manifest+json; charset=utf-8", "Cache-Control": "public, max-age=3600" } });
    }
    if (path === "/sw.js") {
      const SW_SRC = `self.addEventListener('install',function(){self.skipWaiting()});
self.addEventListener('activate',function(e){e.waitUntil(caches.keys().then(function(ks){return Promise.all(ks.map(function(k){return k===SHELL_CACHE?null:caches.delete(k)}))}).then(function(){return self.clients.claim()}))});
var SHELL_CACHE='irovan-shell-v9';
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
    if (path === "/icon-192.png" || path === "/icon-512.png" || path === "/favicon.ico" || path === "/apple-touch-icon.png") {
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
      if (!rateLimit("key:" + ip, 60, 60000)) return new Response("if(window._kfail)window._kfail();", { status: 429, headers: { "Content-Type": "text/javascript", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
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
    // v3.37: the Android APK gets the real page directly — no protected loader
    // (no /k key round-trip, no protection cookie, no document.write). On a
    // fresh install any hiccup in that chain left the user on the splash
    // screen forever (Cafe Bazaar rejected v3.33 for exactly that). Detected
    // by the app's own UA suffix / header, or the generic Android WebView
    // marker, which also covers APKs already shipped to users.
    if (isAppRequest(request)) {
      return new Response(await buildAppPage(env), { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=60, stale-while-revalidate=600", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "strict-origin-when-cross-origin", "Permissions-Policy": "camera=(self), microphone=(self), display-capture=(self)", "Content-Security-Policy": _CSP, "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Vary": "User-Agent", "Link": "</fonts/vazirmatn.woff2>; rel=preload; as=font; type=font/woff2; crossorigin, </icon-192.png?v=9>; rel=preload; as=image" } });
    }
    return new Response(await buildProtectedPage(env), { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "public, max-age=60, stale-while-revalidate=600", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "strict-origin-when-cross-origin", "Permissions-Policy": "camera=(self), microphone=(self), display-capture=(self)", "Content-Security-Policy": _CSP, "Vary": "User-Agent", "Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Link": "</fonts/vazirmatn.woff2>; rel=preload; as=font; type=font/woff2; crossorigin, </icon-192.png?v=9>; rel=preload; as=image" } });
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
function injectSourceGuard(html, blanking = true) {
  const guard = '<script>(function(){var d=document;try{console.clear();var _n=function(){};console.log=_n;console.info=_n;console.warn=_n;console.dir=_n;}catch(e){}'
    + 'try{d.addEventListener("contextmenu",function(e){e.preventDefault();return false;},true);'
    + 'd.addEventListener("keydown",function(e){var c=e.keyCode||0;if(c===123){e.preventDefault();return false;}if((e.ctrlKey||e.metaKey)&&e.shiftKey&&(c===73||c===74||c===67)){e.preventDefault();return false;}if((e.ctrlKey||e.metaKey)&&(c===85||c===83)){e.preventDefault();return false;}},true);}catch(e){}'
    + (blanking
      ? 'function _w(){try{document.documentElement.innerHTML="";}catch(e){}}'
        + 'setInterval(function(){try{var w=window.outerWidth-window.innerWidth,h=window.outerHeight-window.innerHeight;if(w>200||h>240){_w();}}catch(e){}},1500);'
        + 'setInterval(function(){try{var t=performance.now();(function(){}).constructor("debugger")();if(performance.now()-t>200){_w();}}catch(e){}},5000);'
      : '')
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
    ? 'if(!window.DecompressionStream){location.replace("/legacy");return;}new Response(new Blob([u]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer().then(function(ab){var t=new TextDecoder("utf-8").decode(ab);setTimeout(function(){document.open();document.write(t);document.close();},Math.max(0,3000-(Date.now()-_t0)));}).catch(function(){window._decdone=0;if(window._kfail)window._kfail();});'
    : 'var t=new TextDecoder("utf-8").decode(u);setTimeout(function(){document.open();document.write(t);document.close();},Math.max(0,3000-(Date.now()-_t0)));';
    const retry = '(function(){var n=0;window._kfail=function(){n++;if(n<4){setTimeout(go,700)}else{try{if(sessionStorage.getItem("_spkr")==="1"){sessionStorage.removeItem("_spkr");var l=document.getElementById("ld");if(l)l.innerHTML=\'<div style="color:#dbe6f0;font-size:15px;font-weight:600;font-family:sans-serif;margin-bottom:18px">ارتباط برقرار نشد</div><button onclick="location.reload()" style="padding:14px 44px;border-radius:16px;border:1px solid #3b556e;background:#16233a;color:#8fc9f6;font-size:15px;font-weight:600;font-family:sans-serif;cursor:pointer">تلاش دوباره</button>\';try{if(window.AndroidIromeet&&window.AndroidIromeet.loadFail)window.AndroidIromeet.loadFail();}catch(e){}}else{sessionStorage.setItem("_spkr","1");location.reload()}}catch(e){location.reload()}}};function go(){var s=document.createElement("script");s.src="/k?id="+_I;s.onerror=window._kfail;document.head.appendChild(s)}go();setTimeout(function(){if(!window._decdone&&window._kfail)window._kfail()},12000)})();';
  return '<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">'
    + '<meta name="theme-color" content="#1a73e8"><title>Irovan Meet</title>'
    + '<link rel="manifest" href="/manifest.webmanifest?v=9"><link rel="icon" type="image/png" href="/icon-192.png?v=9"><link rel="apple-touch-icon" href="/icon-192.png?v=9">'
    // start downloading the Persian font and app icon IMMEDIATELY, in parallel
    // with payload download + decompress - first paint with real text is faster
    + '<link rel="preload" href="/fonts/vazirmatn.woff2" as="font" type="font/woff2" crossorigin>'
    + '</head><body>'
    // instant branded splash: on slow mobile networks the user sees a loading
    // screen in the app colors right away instead of a blank white page
    + '<div id="ld" style="position:fixed;inset:0;z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:24px;background:#0d0d0d">'
    + '<div style="width:106px;height:106px;animation:_ldfloat 3.2s ease-in-out infinite">'
    + '<img src="/icon-512.png" width="106" height="106" alt="">'
    + '</div>'
    + '<div style="color:#dbe6f0;font-size:16px;font-weight:600;font-family:sans-serif;letter-spacing:.4px">Irovan Meet</div>'
    + '<div style="display:flex;gap:8px"><span style="width:9px;height:9px;border-radius:50%;background:#8fc9f6;animation:_ldb 1s ease-in-out infinite"></span><span style="width:9px;height:9px;border-radius:50%;background:#9bb6f2;animation:_ldb 1s ease-in-out .15s infinite"></span><span style="width:9px;height:9px;border-radius:50%;background:#a89bf4;animation:_ldb 1s ease-in-out .3s infinite"></span></div>'
    + '<style>@keyframes _ldmorph{0%,100%{clip-path:polygon(50.0% 1.2%,62.7% 2.5%,73.3% 9.7%,80.3% 19.7%,85.4% 29.6%,90.6% 39.1%,95.6% 50.0%,97.1% 62.6%,92.6% 74.6%,82.9% 82.9%,71.4% 87.0%,60.6% 89.4%,50.0% 92.1%,38.2% 94.1%,25.6% 92.3%,15.2% 84.8%,9.8% 73.2%,8.7% 61.1%,9.2% 50.0%,9.3% 39.1%,10.4% 27.1%,15.4% 15.4%,25.4% 7.5%,38.0% 5.2%);transform:rotate(0deg) scale(1)}25%{clip-path:polygon(50.0% 1.7%,61.7% 6.2%,71.2% 13.3%,78.5% 21.5%,84.6% 30.0%,90.0% 39.3%,94.2% 50.0%,95.6% 62.2%,93.0% 74.8%,85.6% 85.6%,74.7% 92.7%,62.1% 95.2%,50.0% 93.7%,39.4% 89.7%,30.1% 84.5%,21.4% 78.6%,13.0% 71.4%,5.7% 61.9%,1.3% 50.0%,1.5% 37.0%,6.7% 25.0%,16.0% 16.0%,27.4% 10.9%,39.1% 9.3%);transform:rotate(90deg) scale(1.06)}50%{clip-path:polygon(50.0% 4.9%,62.5% 3.5%,74.7% 7.2%,84.1% 15.9%,89.1% 27.4%,90.6% 39.1%,90.8% 50.0%,90.6% 60.9%,89.1% 72.6%,84.1% 84.1%,74.7% 92.8%,62.5% 96.5%,50.0% 95.1%,39.1% 90.6%,29.6% 85.3%,20.3% 79.7%,10.9% 72.6%,3.5% 62.5%,0.6% 50.0%,3.5% 37.5%,10.9% 27.4%,20.3% 20.3%,29.6% 14.7%,39.1% 9.4%);transform:rotate(180deg) scale(.95)}75%{clip-path:polygon(50.0% 3.4%,58.6% 18.0%,73.3% 9.7%,73.4% 26.6%,90.3% 26.7%,82.0% 41.4%,96.6% 50.0%,82.0% 58.6%,90.3% 73.3%,73.4% 73.4%,73.3% 90.3%,58.6% 82.0%,50.0% 96.6%,41.4% 82.0%,26.7% 90.3%,26.6% 73.4%,9.7% 73.3%,18.0% 58.6%,3.4% 50.0%,18.0% 41.4%,9.7% 26.7%,26.6% 26.6%,26.7% 9.7%,41.4% 18.0%);transform:rotate(270deg) scale(1.03)}}@keyframes _ldfloat{0%,100%{transform:translateY(0)}50%{transform:translateY(-12px)}}@keyframes _ldb{0%,100%{transform:translateY(0);opacity:.35}50%{transform:translateY(-8px);opacity:1}}</style>'
    + '<script>var _t0=Date.now();var _P="' + b64 + '";var _I="' + id + '";window._dec=function(){if(window._decdone)return;try{var s=atob(_P),u=new Uint8Array(s.length);for(var i=0;i<s.length;i++)u[i]=s.charCodeAt(i)^_k[i%_k.length];try{sessionStorage.removeItem("_spkr")}catch(e){}window._decdone=1;' + dec + '}catch(e){try{if(sessionStorage.getItem("_spkr")!=="1"){sessionStorage.setItem("_spkr","1");location.reload()}else{sessionStorage.removeItem("_spkr");if(window._kfail)window._kfail()}}catch(e){if(window._kfail)window._kfail()}}};' + retry + '<\/script>'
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
let _appCache = null;      // plain page for the Android APK
function isAppRequest(request) {
  try {
    if (request.headers.get("X-Iromeet-App")) return true;
    const ua = request.headers.get("User-Agent") || "";
    return /IromeetApp\/|;\s*wv\)/.test(ua);
  } catch (e) { return false; }
}
async function buildAppPage(env) {
  if (_appCache) return _appCache;
  // Without the page-blanking devtools guard: on a slow device a >200 ms
  // pause between two performance.now() calls would wipe the whole screen.
  _appCache = injectSourceGuard(getFrontendHTML(env), false);
  return _appCache;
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
<link rel="manifest" href="/manifest.webmanifest?v=9">
<link rel="icon" type="image/png" href="/icon-192.png?v=9">
<link rel="apple-touch-icon" href="/icon-192.png?v=9">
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

/* Admin panel / history layout (dashboard page removed) */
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
.irv-blob {width:56px;height:56px;background:url(/icon-192.png) center/contain no-repeat;}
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
</head>
<body>
<div id="ld" style="position:fixed;inset:0;z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:24px;background:#0d0d0d">
  <div style="width:106px;height:106px;animation:_ldfloat 3.2s ease-in-out infinite">
    <img src="/icon-512.png" width="106" height="106" alt="">
  </div>
  <div style="color:#dbe6f0;font-size:16px;font-weight:600;font-family:sans-serif;letter-spacing:.4px">Irovan Meet</div>
  <div style="display:flex;gap:8px"><span style="width:9px;height:9px;border-radius:50%;background:#8fc9f6;animation:_ldb 1s ease-in-out infinite"></span><span style="width:9px;height:9px;border-radius:50%;background:#9bb6f2;animation:_ldb 1s ease-in-out .15s infinite"></span><span style="width:9px;height:9px;border-radius:50%;background:#a89bf4;animation:_ldb 1s ease-in-out .3s infinite"></span></div>
</div>
<style>@keyframes _ldfloat{0%,100%{transform:translateY(0)}50%{transform:translateY(-12px)}}@keyframes _ldb{0%,100%{transform:translateY(0);opacity:.35}50%{transform:translateY(-8px);opacity:1}}</style>
<script>
(function(){
  // Boot splash can NEVER stick: hidden by the app's first render (see
  // window._hideBootSplash in render()) plus this hard 4 s cap. The markup
  // ships inside the already-delivered page, so no network step can block it.
  var cap = setTimeout(function(){ var e = document.getElementById('ld'); if (e) e.remove(); }, 4000);
  window._hideBootSplash = function(){ clearTimeout(cap); var e = document.getElementById('ld'); if (e) e.remove(); };
})();
</script>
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
      return { ok: false, netDown: true, error: i18n.lang === "fa" ? "اینترنت خاموش است؛ لطفاً آن را روشن کنید" : "Could not reach the server" };
    } finally {
      if (typeof IrvLoad !== "undefined") IrvLoad.done();
    }
  },
  setToken(t) { this.token = t; if (t) localStorage.setItem("irovan_token", t); else localStorage.removeItem("irovan_token"); }
};

const I18N_EXTRA = {
  ar: { createMeeting: "إنشاء اجتماع جديد", joinMeeting: "الانضمام إلى الاجتماع", enterCode: "أدخل رمز الاجتماع", join: "انضم", login: "تسجيل الدخول", register: "إنشاء حساب", logout: "تسجيل الخروج", home: "الرئيسية", profile: "الملف الشخصي", settings: "الإعدادات", history: "سجل الاجتماعات", about: "حول", meetingTitle: "عنوان الاجتماع", yourName: "اسمك", password: "كلمة المرور", capacity: "السعة", allowGuests: "السماح للضيوف", create: "إنشاء", email: "البريد الإلكتروني", name: "الاسم", signIn: "تسجيل الدخول", signUp: "إنشاء حساب", noAccount: "ليس لديك حساب؟", haveAccount: "لديك حساب؟", cameraOff: "الكاميرا متوقفة", micOff: "الميكروفون متوقف", joinNow: "انضم الآن", participants: "المشاركون", chat: "الدردشة", send: "إرسال", typeMessage: "اكتب رسالة...", leave: "مغادرة", screenShare: "مشاركة الشاشة", micOn: "تشغيل الميكروفون", micOff2: "إيقاف الميكروفون", camOn: "تشغيل الكاميرا", camOff: "إيقاف الكاميرا", enterName: "أدخل اسمك", enterCode2: "رمز الاجتماع", noCamera: "لم يتم العثور على كاميرا", allowCamera: "يرجى السماح بالوصول إلى الكاميرا والميكروفون", copyLink: "نسخ الرابط", linkCopied: "تم نسخ الرابط", host: "المضيف", you: "أنت", ended: "انتهى الاجتماع", kicked: "تمت إزالتك من الاجتماع" },
  tr: { createMeeting: "Yeni toplantı oluştur", joinMeeting: "Toplantıya katıl", enterCode: "Toplantı kodunu girin", join: "Katıl", login: "Giriş yap", register: "Kayıt ol", logout: "Çıkış", home: "Ana sayfa", profile: "Profil", settings: "Ayarlar", history: "Toplantı geçmişi", about: "Hakkında", meetingTitle: "Toplantı başlığı", yourName: "Adınız", password: "Şifre", capacity: "Kapasite", allowGuests: "Misafirlere izin ver", create: "Oluştur", email: "E-posta", name: "Ad", signIn: "Giriş yap", signUp: "Kayıt ol", noAccount: "Hesabınız yok mu?", haveAccount: "Hesabınız var mı?", cameraOff: "Kamera kapalı", micOff: "Mikrofon kapalı", joinNow: "Şimdi katıl", participants: "Katılımcılar", chat: "Sohbet", send: "Gönder", typeMessage: "Bir mesaj yazın...", leave: "Ayrıl", screenShare: "Ekranı paylaş", micOn: "Mikrofon açık", micOff2: "Mikrofon kapalı", camOn: "Kamera açık", camOff: "Kamera kapalı", enterName: "Adınızı girin", enterCode2: "Toplantı kodu", noCamera: "Kamera bulunamadı", allowCamera: "Lütfen kamera ve mikrofon erişimine izin verin", copyLink: "Bağlantıyı kopyala", linkCopied: "Bağlantı kopyalandı", host: "Sunucu", you: "Siz", ended: "Toplantı sona erdi", kicked: "Toplantıdan çıkarıldınız" }
};
const i18n = {
  lang: localStorage.getItem("irovan_lang") || "fa",
  t(key) {
    const dict = {
      fa: {
        createMeeting: "ایجاد جلسه جدید", joinMeeting: "پیوستن به جلسه", enterCode: "کد جلسه را وارد کنید",
        join: "ورود", login: "ورود به حساب", register: "ثبت‌نام", logout: "خروج",
        home: "خانه", profile: "پروفایل", settings: "تنظیمات", history: "تاریخچه جلسات",
        about: "درباره ما", meetingTitle: "عنوان جلسه", yourName: "نام شما",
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
        about: "About", meetingTitle: "Meeting Title", yourName: "Your Name",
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

// "Android" here means ONLY the native iromeet APK (its WebView exposes the
// AndroidIromeet bridge). Browsers on Android phones (Chrome, Firefox, ...)
// are the WEB and voice calls work there. Voice calls are disabled only
// inside the APK: every version shows the option as disabled and can never
// start or join one.
function isAndroidDevice() {
  try {
    if (window.AndroidIromeet) return true;
  } catch(e) {}
  return false;
}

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
  logo: '<img src="/icon-192.png" style="width:32px;height:32px;border-radius:8px" alt="Irovan Meet"/><svg style="display:none" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="4" width="14" height="12" rx="2"/><path d="M16 8l6-3v10l-6-3"/><circle cx="9" cy="10" r="2"/></svg>',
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
const PAGE_PATHS = { home: "/", meetings: "/meeting", create: "/create", history: "/history", settings: "/settings", profile: "/profile", login: "/login", register: "/register", admin: "/admin" };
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
  if (page === "vcall" && isAndroidDevice()) {
    toast(i18n.lang === "fa" ? "موقتا در اندروید غیرفعال است" : "Temporarily disabled on Android");
    page = "home";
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
    case "vcall": app.innerHTML = renderVcall(params); initVcall(params); break;
    case "profile": app.innerHTML = renderProfile(); if (!currentUser) checkGoogle(); break;
    case "meetings": app.innerHTML = renderMeetings(); initMeetings(); break;
    case "history": app.innerHTML = renderHistory(); initHistory(); break;
    case "settings": app.innerHTML = renderSettingsPage(); initSettings(); break;
    case "admin": app.innerHTML = renderAdmin(); initAdmin(); break;
    default: app.innerHTML = renderHome(); initHome();
  }
  attachEvents();
  // v3.37: tell the APK shell the page has rendered — cancels its "still
  // loading" watchdog and lets it run the deferred first-run prompts.
  try { if (window._hideBootSplash) window._hideBootSplash(); if (window.AndroidIromeet && window.AndroidIromeet.appReady) window.AndroidIromeet.appReady(); } catch (e) {}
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
  p += '<button style="' + newBtnStyle.replace('height:52px','height:40px') + '" onclick="chooseMeetingType()">' + vidPlus + '<span>' + (fa ? 'جدید' : 'New') + '</span></button>';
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
  p += navT(fa ? 'ایجاد جلسه' : 'Create', ICON_CREATE, 'create', "chooseMeetingType()");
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
.vauth{position:fixed;inset:0;z-index:300;background:#eef1ef;color:#1f2937;display:flex;flex-direction:column;overflow-y:auto;overflow-x:hidden;font-family:'Vazirmatn','Segoe UI',-apple-system,sans-serif;color-scheme:light;-webkit-tap-highlight-color:transparent;background-image:radial-gradient(rgba(9,127,93,.10) 1.2px,transparent 1.2px);background-size:22px 22px}
.vauth *{box-sizing:border-box}
.vauth-box{width:100%;max-width:320px;margin:auto;padding:40px 16px calc(52px + env(safe-area-inset-bottom,0px))}
.vauth-logo{display:flex;justify-content:center;margin-bottom:16px}
.vauth-logo img{width:60px!important;height:60px!important;border-radius:15px!important;box-shadow:0 6px 24px rgba(9,127,93,.16);background:#fff}
.vauth-box h1{font-size:21px;font-weight:800;line-height:1.6;text-align:center;color:#101828;margin:0 0 16px}
.vauth-sub{font-size:13.5px;color:#667085;text-align:center;margin:0 0 20px;line-height:1.8}
.vauth-card{background:#fff;border-radius:18px;padding:20px 18px;box-shadow:0 8px 30px rgba(16,24,40,.08);border:1px solid #eef0ee}
.vauth .auth-error{color:#dc2626;font-size:13px;text-align:center;margin:0 0 10px;min-height:18px}
.vbtn{width:100%;padding:12px 14px;border-radius:12px;border:1px solid #d7dbd9;background:#fff;color:#1f2937;font-size:14.5px;font-weight:700;font-family:inherit;display:flex;align-items:center;justify-content:center;gap:9px;cursor:pointer;margin-bottom:10px;transition:background .15s,border-color .15s,transform .1s}
.vbtn:hover{background:#f7f9f8;border-color:#b9c1bd}
.vbtn:active{transform:scale(.99)}
.vbtn:disabled{opacity:.45;cursor:default}
.vbtn svg{width:19px;height:19px;flex:none}
.vbtn-primary{background:#097f5d;border-color:#097f5d;color:#fff;font-weight:700;margin-top:6px}
.vbtn-primary:hover{background:#0a8f68;border-color:#0a8f68}
.vfield{margin-bottom:14px}
.vfield-row{display:flex;align-items:baseline;justify-content:space-between;margin-bottom:6px}
.vfield label{font-size:13px;font-weight:700;color:#344054;margin:0}
.vfield .vforgot{font-size:12.5px;font-weight:700;color:#097f5d;cursor:pointer;text-decoration:none}
.vfield .vopt{font-size:11.5px;color:#98a2b3;font-weight:500}
.vfield input{width:100%;padding:12px 13px;border-radius:12px;background:#f4f5f3;border:1px solid #e7e9e6;color:#101828;font-size:14.5px;font-family:inherit;outline:none;transition:border-color .15s,box-shadow .15s}
.vfield input:focus{border-color:#097f5d;background:#fff;box-shadow:0 0 0 4px rgba(9,127,93,.12)}
.vauth-or{display:flex;align-items:center;gap:14px;margin:6px 0 18px;color:#98a2b3;font-size:12px;letter-spacing:1px}
.vauth-or::before,.vauth-or::after{content:"";flex:1;height:1px;background:#e4e7e5}
.vauth-link{text-align:center;margin-top:18px;font-size:13.5px;color:#475467}
.vauth-link a{color:#097f5d;font-weight:700;cursor:pointer;text-decoration:none}
.vauth-terms{text-align:center;margin:14px 0 0;font-size:12.5px;color:#98a2b3;line-height:1.9}
.vauth-back{display:block;text-align:center;margin-top:16px;font-size:13.5px;color:#097f5d;font-weight:700;cursor:pointer}
.votp-code{letter-spacing:8px;text-align:center;font-size:20px;font-weight:700;direction:ltr}
.votp-hint{font-size:12.5px;color:#667085;margin:0 0 12px;text-align:center;line-height:1.9}
.votp-resend{text-align:center;margin-top:12px;font-size:13px;color:#667085;min-height:18px}
.votp-resend a{color:#097f5d;font-weight:700;cursor:pointer}
@media (max-width:380px){.vauth-box{padding-left:12px;padding-right:12px}.vauth-card{padding:18px 14px}}
@font-face{font-family:'Vazirmatn';src:url('/fonts/vazirmatn.woff2') format('woff2');font-weight:100 900;font-style:normal;font-display:swap;}
</style>\`;

function renderLogin() {
  const fa = i18n.lang === "fa";
  return VAUTH_CSS + \`
  <div class="vauth" dir="\${fa ? "rtl" : "ltr"}">
    <div class="vauth-box">
      <div class="vauth-logo">\${SVG.logo}</div>
      <h1>\${fa ? "به Irovan Meet خوش آمدید" : "Welcome to Irovan Meet"}</h1>
      <div class="vauth-card">
        <div class="auth-error" id="loginErr"></div>
        <button class="vbtn" id="gBtn1" style="display:none" onclick="googleAuth()">\${G_LOGO} \${fa ? "ادامه با گوگل" : "Continue with Google"}</button>
        <div class="vauth-or" id="gOr1" style="display:none"><span>\${fa ? "یا" : "OR"}</span></div>
        <div id="paneOtp">
          <div class="vfield"><label>\${i18n.t("email")}</label><input type="email" id="otpEmail" placeholder="you@example.com" dir="ltr"></div>
          <button class="vbtn vbtn-primary" id="otpSendBtn" onclick="sendOtp()">\${fa ? "ادامه با کد ایمیل" : "Continue with email code"}</button>
          <div id="otpStep2" style="display:none;margin-top:18px">
            <p class="votp-hint" id="otpHint"></p>
            <div class="vfield"><input type="text" id="otpCode" inputmode="numeric" maxlength="6" class="votp-code" placeholder="------" oninput="this.value=this.value.replace(/[^0-9]/g,'')" onkeydown="if(event.key==='Enter')verifyOtp()"></div>
            <button class="vbtn vbtn-primary" id="otpVerifyBtn" onclick="verifyOtp()">\${fa ? "ورود" : "Sign in"}</button>
            <p class="votp-resend" id="otpResend"></p>
          </div>
          <p class="votp-hint" style="margin-top:14px">\${fa ? "اگر حساب ندارید، با تأیید کد به‌طور خودکار حساب برایتان ساخته می‌شود" : "No account? One is created automatically when the code is verified"}</p>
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
      <div class="vauth-card">
        <div class="auth-error" id="regErr"></div>
        <button class="vbtn" id="gBtn2" style="display:none" onclick="googleAuth()">\${G_LOGO} \${fa ? "ادامه با گوگل" : "Continue with Google"}</button>
        <div class="vauth-or" id="gOr2" style="display:none"><span>\${fa ? "یا" : "OR"}</span></div>
        <div id="regStep1">
        <div class="vfield"><label>\${i18n.t("name")}</label><input type="text" id="regName" placeholder="\${fa ? "نام نمایشی شما" : "Your display name"}"></div>
        <div class="vfield"><label>\${i18n.t("email")}</label><input type="email" id="regEmail" placeholder="you@example.com" dir="ltr"></div>
        <div class="vfield"><div class="vfield-row"><label>\${i18n.t("password")}</label><span class="vopt">\${fa ? "حداقل ۶ کاراکتر" : "At least 6 characters"}</span></div><input type="password" id="regPass" placeholder="\${fa ? "یک رمز امن انتخاب کنید" : "Choose a strong password"}" dir="ltr"></div>
        <button class="vbtn vbtn-primary" id="regBtn" onclick="doRegister()">\${fa ? "ادامه و ارسال کد تأیید" : "Continue — email me a code"}</button>
        <p class="votp-hint" style="margin:12px 0 0">\${fa ? "برای تکمیل ثبت‌نام، کد ۶ رقمی به ایمیلتان فرستاده می‌شود" : "A 6-digit verification code will be emailed to you"}</p>
        </div>
        <div id="regStep2" style="display:none">
          <p class="votp-hint" id="regHint"></p>
          <div class="vfield"><input type="text" id="regCode" inputmode="numeric" maxlength="6" class="votp-code" placeholder="------" oninput="this.value=this.value.replace(/[^0-9]/g,'')" onkeydown="if(event.key==='Enter')verifyRegister()"></div>
          <button class="vbtn vbtn-primary" id="regVerifyBtn" onclick="verifyRegister()">\${fa ? "ساخت حساب" : "Create account"}</button>
          <p class="votp-resend" id="regResend"></p>
          <a class="vauth-back" onclick="regBackStep()">\${fa ? "ویرایش اطلاعات یا ارسال دوباره کد" : "Edit details / resend code"}</a>
        </div>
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
function startOtpCountdown(sec, elId, fn) {
  const el = document.getElementById(elId || "otpResend");
  if (!el) return;
  if (otpTimer) clearInterval(otpTimer);
  let left = sec;
  const fname = fn || "sendOtp";
  const tick = () => {
    if (left > 0) { el.textContent = i18n.lang === "fa" ? ("ارسال مجدد تا " + left + " ثانیه") : ("Resend in " + left + "s"); left--; }
    else { clearInterval(otpTimer); otpTimer = null; el.innerHTML = i18n.lang === "fa" ? ("کد نرسید؟ <a onclick='" + fname + "()'>ارسال دوباره</a>") : ("No code? <a onclick='" + fname + "()'>Resend</a>"); }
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
    { const pp = pendingPage; pendingPage = null; navigate(pp || "home"); }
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
  if (r.ok) { API.setToken(r.token); currentUser = r.user; toast(i18n.lang==="fa"?"خوش آمدید":"Welcome"); { const pp = pendingPage; pendingPage = null; navigate(pp || "home"); } setTimeout(bcConnect, 600); }
  else err.textContent = r.error;
}

async function doRegister() {
  const name = document.getElementById("regName").value.trim();
  const email = document.getElementById("regEmail").value.trim();
  const pass = document.getElementById("regPass").value;
  const err = document.getElementById("regErr");
  const btn = document.getElementById("regBtn");
  if (!name || !email || !pass) { err.textContent = i18n.lang==="fa"?"تمام فیلدها الزامی":"All fields required"; return; }
  if (pass.length < 6) { err.textContent = i18n.lang==="fa"?"رمز حداقل ۶ کاراکتر":"Password: at least 6 characters"; return; }
  btnLoad(btn, true);
  const r = await API.req("/api/auth/register/start", "POST", { name, email, password: pass });
  btnLoad(btn, false);
  if (!r.ok) { err.textContent = r.error; return; }
  err.textContent = "";
  const s1 = document.getElementById("regStep1"), s2 = document.getElementById("regStep2");
  if (s1) s1.style.display = "none";
  if (s2) s2.style.display = "block";
  const gb2 = document.getElementById("gBtn2"), or2 = document.getElementById("gOr2");
  if (gb2) gb2.style.display = "none";
  if (or2) or2.style.display = "none";
  const hint = document.getElementById("regHint");
  if (hint) hint.textContent = i18n.lang === "fa" ? ("کد ۶ رقمی به " + email + " ارسال شد؛ برای ساخت حساب واردش کنید") : ("A 6-digit code was sent to " + email + ". Enter it to finish");
  try { document.getElementById("regCode").focus(); } catch (e) {}
  startOtpCountdown(60, "regResend", "resendRegCode");
  toast(i18n.lang === "fa" ? "کد تأیید ارسال شد" : "Verification code sent");
}
async function resendRegCode() { await doRegister(); }
function regBackStep() {
  const s1 = document.getElementById("regStep1"), s2 = document.getElementById("regStep2");
  if (s2) s2.style.display = "none";
  if (s1) s1.style.display = "block";
  const gb2 = document.getElementById("gBtn2"), or2 = document.getElementById("gOr2");
  if (gb2 && googleReady) gb2.style.display = "flex";
  if (or2 && googleReady) or2.style.display = "flex";
  const err = document.getElementById("regErr"); if (err) err.textContent = "";
  if (otpTimer) { clearInterval(otpTimer); otpTimer = null; }
}
async function verifyRegister() {
  const name = document.getElementById("regName").value.trim();
  const email = document.getElementById("regEmail").value.trim();
  const pass = document.getElementById("regPass").value;
  const code = document.getElementById("regCode").value.trim();
  const err = document.getElementById("regErr");
  const btn = document.getElementById("regVerifyBtn");
  if (code.length !== 6) { err.textContent = i18n.lang==="fa"?"کد ۶ رقمی را وارد کنید":"Enter the 6-digit code"; return; }
  btnLoad(btn, true);
  const r = await API.req("/api/auth/register/verify", "POST", { name, email, password: pass, code });
  btnLoad(btn, false);
  if (r.ok) { API.setToken(r.token); currentUser = r.user; toast(i18n.lang==="fa"?"حساب ساخته شد؛ خوش آمدید":"Account created; welcome"); { const pp = pendingPage; pendingPage = null; navigate(pp || "home"); } setTimeout(bcConnect, 600); }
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
    ms(fa2 ? 'شبکه' : 'Network') +
    mi('mNet', SVG.refresh, fa2 ? 'کیفیت اینترنت' : 'Network quality', 'closeMore();netQualityDialog()') +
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
  // NetSentry: fresh per-meeting state; data-saver starts at the SD tier
  netSentryLoadPrefs();
  netSentryReset();
  if (netSentry.dataSaver) netSentryApply(1, "data-saver start");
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
      if (currentPage !== "meeting" || meetingState.ws !== ws) return;
      // Network is down right now: do not burn retries, wait for the 'online'
      // event (bound once below) which reconnects the moment the link is back
      if (navigator.onLine === false) { meetingState._waitOnline = true; return; }
      openSocket(params);
    }, delay);
  };
  ws.onerror = () => { console.log("WebSocket error"); };
  // Reconnect as soon as the device is back online (temporary network drop)
  if (!meetingState._onlineBound) {
    meetingState._onlineBound = true;
    window.addEventListener("online", function() {
      if (currentPage !== "meeting") return;
      if (meetingState._waitOnline || !meetingState.ws || meetingState.ws.readyState > 1) {
        meetingState._waitOnline = false;
        meetingState.retry = 0;
        toast(i18n.lang === "fa" ? "اینترنت وصل شد؛ در حال بازگشت به جلسه..." : "Back online; rejoining the meeting...");
        openSocket(meetingState.params || {});
      }
    });
  }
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
    if (pc.connectionState === "connected") { tuneMedia(pc); netSentrySendParams(pc); ensureOutgoingMedia(peer); }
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
  // Keep the Android meeting notification (mic state line) in sync
  try { if (window.AndroidIromeet && AndroidIromeet.micState) AndroidIromeet.micState(meetingState.micOn); } catch(e) {}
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

// ==================== NetSentry — حالت هوشمند اینترنت ضعیف (v3.36) ====================
// Detects a degraded link from real WebRTC stats and walks the outgoing video
// down tier by tier instead of letting the picture collapse. On a very weak
// link it pauses the video and keeps only the audio (the meeting stays open),
// then restores the picture gradually as the connection recovers. A manual
// quality picker in the More sheet sets the ceiling for the auto engine.
var NET_TIERS = [
  { key: "hd",    scale: 1,   fps: 30, kbps: 0,    video: true,  degrade: "balanced" },
  { key: "sd",    scale: 2,   fps: 24, kbps: 800,  video: true,  degrade: "balanced" },
  { key: "low",   scale: 2.5, fps: 15, kbps: 350,  video: true,  degrade: "maintain-framerate" },
  { key: "audio", scale: 4,   fps: 10, kbps: 0,    video: false, degrade: "maintain-framerate" }
];
var netSentry = {
  mode: "auto",        // manual ceiling: auto | hd | sd | low | audio
  dataSaver: false,    // "کم‌مصرف اینترنت": caps the engine at SD and starts there
  tier: 0,             // currently applied tier index
  bad: 0, good: 0, cooldownUntil: 0,
  _outPrev: null, _fps: null, _videoOff: false, active: false
};

function netSentryLoadPrefs() {
  try { var m = localStorage.getItem("ir_netmode"); if (m) netSentry.mode = m; } catch(e) {}
  try { netSentry.dataSaver = localStorage.getItem("ir_datasaver") === "1"; } catch(e) {}
}

// Best tier the user allows (manual mode / data-saver cap). 0 = HD.
function netSentryCeiling() {
  var c = 0;
  if (netSentry.mode === "hd") c = 0;
  else if (netSentry.mode === "sd") c = 1;
  else if (netSentry.mode === "low") c = 2;
  else if (netSentry.mode === "audio") c = 3;
  if (netSentry.dataSaver && c < 1) c = 1;
  return c;
}

// Push the current tier's encoding parameters onto one PeerConnection
function netSentrySendParams(pc) {
  try {
    var t = NET_TIERS[netSentry.tier] || NET_TIERS[0];
    (pc.getSenders() || []).forEach(function(s) {
      if (!s || !s.track || s.track.kind !== "video") return;
      var isScreen = !!(meetingState.screenStream && meetingState.screenStream.getVideoTracks()[0] === s.track);
      if (isScreen) return; // never degrade shared content
      var p = s.getParameters();
      if (!p.encodings || !p.encodings.length) p.encodings = [{}];
      p.encodings[0].scaleResolutionDownBy = t.scale;
      p.encodings[0].maxFramerate = t.fps;
      if (t.kbps > 0) p.encodings[0].maxBitrate = t.kbps * 1000;
      try { p.encodings[0].degradationPreference = t.degrade; } catch(e) {}
      s.setParameters(p).catch(function() {});
    });
  } catch(e) {}
}

// Pause / resume OUR outgoing camera without flipping the cam-toggle state,
// so the user's camera button and what others see stay consistent after recovery
function netSentryVideoEnabled(on) {
  var st = meetingState.localStream;
  if (st && st.getVideoTracks().length) st.getVideoTracks()[0].enabled = on;
  meetingState.peers.forEach(function(p) {
    try {
      var vs = p.pc.getSenders().find(function(s) { return s.track && s.track.kind === "video"; });
      if (vs && vs.track && !meetingState.screenStream) vs.track.enabled = on;
    } catch(e) {}
  });
  try {
    var tile = document.getElementById("tile-local");
    if (tile) {
      tile.style.position = "relative";
      var ov = tile.querySelector(".ns-audio-only");
      if (!on && !ov) {
        ov = document.createElement("div");
        ov.className = "ns-audio-only";
        ov.style.cssText = "position:absolute;top:0;left:0;right:0;bottom:0;display:flex;align-items:center;justify-content:center;background:rgba(10,15,22,.72);color:#fff;font-size:13px;font-weight:600;z-index:4;text-align:center;padding:8px";
        ov.textContent = (i18n.lang === "fa" ? "اینترنت ضعیف — فقط صدا" : "Weak network — audio only");
        tile.appendChild(ov);
      } else if (on && ov) {
        ov.remove();
      }
    }
  } catch(e) {}
}

// Apply a tier to every live PeerConnection and refresh the banner
function netSentryApply(idx, why) {
  idx = Math.max(0, Math.min(NET_TIERS.length - 1, idx));
  var changed = idx !== netSentry.tier;
  netSentry.tier = idx;
  netSentry.cooldownUntil = Date.now() + 8000;
  netSentry.bad = 0; netSentry.good = 0;
  meetingState.peers.forEach(function(p) { netSentrySendParams(p.pc); });
  var wantVideo = NET_TIERS[idx].video && meetingState.camOn !== false;
  if (!wantVideo && !netSentry._videoOff) { netSentry._videoOff = true; netSentryVideoEnabled(false); }
  else if (wantVideo && netSentry._videoOff) { netSentry._videoOff = false; netSentryVideoEnabled(true); }
  netSentryBanner(idx);
  if (changed) console.log("NetSentry tier ->", NET_TIERS[idx].key, why || "");
}

// Fixed top banner: yellow "quality reduced", red "video paused — audio only"
function netSentryBanner(idx) {
  var old = document.getElementById("nsBanner");
  if (old) old.remove();
  if (idx <= 0) return;
  var fa = i18n.lang === "fa";
  var audio = !NET_TIERS[idx].video;
  var b = document.createElement("div");
  b.id = "nsBanner";
  b.style.cssText = "position:fixed;top:10px;left:50%;transform:translateX(-50%);z-index:300;display:flex;align-items:center;gap:10px;background:" + (audio ? "#b3261e" : "#a35c00") + ";color:#fff;padding:9px 14px;border-radius:16px;font-size:13px;font-weight:600;box-shadow:0 6px 18px rgba(0,0,0,.35);max-width:92vw";
  var txt = audio
    ? (fa ? "اینترنت ضعیف است — ویدیو خاموش شد تا صدای جلسه قطع نشود" : "Weak connection — video paused to keep audio stable")
    : (fa ? "اینترنت ضعیف است — کیفیت تصویر خودکار کاهش یافت" : "Weak connection — video quality reduced");
  b.innerHTML = "<span>" + txt + "</span>";
  if (audio) {
    var back = document.createElement("button");
    back.textContent = fa ? "بازگشت تصویر" : "Restore video";
    back.style.cssText = "background:rgba(255,255,255,.22);color:#fff;border:none;border-radius:12px;padding:6px 12px;font-size:12px;font-weight:700;cursor:pointer;flex:none";
    back.onclick = function() { netSentryForceVideo(); };
    b.appendChild(back);
  }
  var gear = document.createElement("button");
  gear.textContent = fa ? "کیفیت" : "Quality";
  gear.style.cssText = "background:rgba(255,255,255,.22);color:#fff;border:none;border-radius:12px;padding:6px 12px;font-size:12px;font-weight:700;cursor:pointer;flex:none";
  gear.onclick = function() { netQualityDialog(); };
  b.appendChild(gear);
  document.body.appendChild(b);
}

// "بازگشت تصویر": climb one tier up right away; if the link is still bad the
// engine will step down again after its cooldown, so this is always safe
function netSentryForceVideo() {
  netSentry.bad = 0; netSentry.good = 0;
  netSentryApply(Math.max(0, Math.min(2, netSentry.tier - 1)), "user restore");
}

// Outgoing video fps from the first connected peer (encoder starving = weak link)
function netSentryOutFps(now) {
  if (meetingState.screenStream) return null;
  for (var it = meetingState.peers.values(), r = it.next(); !r.done; r = it.next()) {
    var peer = r.value;
    try {
      if (!peer.pc || peer.pc.connectionState !== "connected") continue;
      var vs = videoSenderOf(peer.pc);
      if (!vs || !vs.track || !vs.track.enabled) return null;
      var done = false;
      peer.pc.getStats().then(function(stats) {
        stats.forEach(function(s) {
          if (done || s.type !== "outbound-rtp" || s.kind !== "video" || !(s.framesEncoded > 0)) return;
          done = true;
          var prev = netSentry._outPrev;
          if (prev && now - prev.t >= 2000) netSentry._fps = Math.max(0, (s.framesEncoded - prev.frames) * 1000 / (now - prev.t));
          netSentry._outPrev = { frames: s.framesEncoded, t: now };
        });
      }).catch(function() {});
      return netSentry._fps == null ? null : netSentry._fps;
    } catch(e) {}
  }
  return null;
}

// Called every ~3 s from startDecorate(). Uses the per-peer quality samples
// that sampleQuality() already collected (meetingState.q) plus the outgoing
// encoder rate. Two bad samples in a row step one tier down; five good ones
// step back up (never above the user's ceiling).
function netSentryTick() {
  if (currentPage !== "meeting" || !meetingState.peers) return;
  if (!netSentry.active) { netSentryLoadPrefs(); netSentry.active = true; }
  var now = Date.now();
  var worst = null;
  meetingState.q && Object.keys(meetingState.q).forEach(function(id) {
    if (id === "local") return;
    var q = meetingState.q[id];
    if (!worst || q.level < worst.level) worst = q;
  });
  var outFps = (meetingState.camOn && !netSentry._videoOff) ? netSentryOutFps(now) : null;
  var bad = false, good = false;
  if (worst) {
    bad = worst.level <= 2 || (worst.rtt || 0) > 400 || (worst.loss || 0) > 10;
    good = worst.level >= 4 && (worst.rtt || 0) < 200 && (worst.loss || 0) < 4;
  }
  if (outFps !== null) {
    if (outFps < 5) bad = true;
    else if (outFps >= 14) good = good || worst != null;
  }
  if (now < netSentry.cooldownUntil) return;
  if (bad) {
    netSentry.bad++; netSentry.good = 0;
    if (netSentry.bad >= 2) {
      if (netSentry.tier < NET_TIERS.length - 1) netSentryApply(netSentry.tier + 1, "weak link");
      else netSentry.bad = 0; // already audio-only, stay there
    }
  } else if (good) {
    netSentry.good++; netSentry.bad = 0;
    var ceil = netSentryCeiling();
    if (netSentry.good >= 5 && netSentry.tier > ceil) {
      netSentryApply(Math.max(ceil, netSentry.tier - 1), "link recovered");
    }
  } else {
    netSentry.bad = Math.max(0, netSentry.bad - 1); // middling quality: decay slowly
  }
}

// Clear per-meeting state (called from initMeeting / leaveMeeting)
function netSentryReset() {
  netSentry.active = false; netSentry.tier = 0; netSentry.bad = 0; netSentry.good = 0;
  netSentry.cooldownUntil = 0; netSentry._outPrev = null; netSentry._fps = null; netSentry._videoOff = false;
  var b = document.getElementById("nsBanner"); if (b) b.remove();
  var dlg = document.getElementById("nsDialog"); if (dlg) dlg.remove();
}

// Manual quality dialog (More sheet -> "کیفیت اینترنت")
function netQualityDialog() {
  var old = document.getElementById("nsDialog");
  if (old) { old.remove(); return; }
  var fa = i18n.lang === "fa";
  var d = document.createElement("div");
  d.id = "nsDialog";
  d.style.cssText = "position:fixed;top:0;left:0;right:0;bottom:0;z-index:320;background:rgba(0,0,0,.45);display:flex;align-items:flex-end;justify-content:center";
  d.onclick = function(e) { if (e.target === d) d.remove(); };
  var card = document.createElement("div");
  card.style.cssText = "background:#1f2a33;color:#fff;border-radius:24px 24px 0 0;padding:18px 16px 26px;width:100%;max-width:480px;max-height:80vh;overflow-y:auto";
  var h = document.createElement("div");
  h.textContent = fa ? "کیفیت ویدیو و اینترنت" : "Video & network quality";
  h.style.cssText = "font-size:16px;font-weight:700;margin-bottom:4px";
  card.appendChild(h);
  var sub = document.createElement("div");
  sub.textContent = fa ? "در حالت «خودکار» اگر اینترنت ضعیف شود کیفیت به‌طور خودکار کم می‌شود." : "In Auto mode quality drops automatically on a weak connection.";
  sub.style.cssText = "font-size:12px;color:#9fb2c4;margin-bottom:14px";
  card.appendChild(sub);
  var modes = [
    ["auto",  fa ? "خودکار (پیشنهادی)" : "Auto (recommended)"],
    ["hd",    fa ? "کیفیت بالا — HD" : "High — HD"],
    ["sd",    fa ? "عادی — SD" : "Normal — SD"],
    ["low",   fa ? "کم‌مصرف" : "Low data"],
    ["audio", fa ? "فقط صدا" : "Audio only"]
  ];
  modes.forEach(function(m) {
    var sel = netSentry.mode === m[0];
    var row = document.createElement("button");
    row.style.cssText = "display:flex;align-items:center;gap:10px;width:100%;background:" + (sel ? "#2c3d50" : "transparent") + ";color:#fff;border:none;border-radius:14px;padding:12px;font-size:14px;font-weight:600;cursor:pointer;text-align:" + (fa ? "right" : "left");
    row.innerHTML = '<span style="width:16px;height:16px;border-radius:50%;border:2px solid #8fc9f6;background:' + (sel ? "#8fc9f6" : "transparent") + ';flex:none"></span><span>' + m[1] + '</span>';
    row.onclick = function() { netSetMode(m[0]); };
    card.appendChild(row);
  });
  var sep = document.createElement("div");
  sep.style.cssText = "height:1px;background:#31445a;margin:12px 0";
  card.appendChild(sep);
  var ds = document.createElement("button");
  ds.style.cssText = "display:flex;align-items:center;gap:10px;width:100%;background:transparent;color:#fff;border:none;border-radius:14px;padding:12px;font-size:14px;font-weight:600;cursor:pointer;text-align:" + (fa ? "right" : "left");
  ds.innerHTML = '<span style="width:40px;height:22px;border-radius:11px;background:' + (netSentry.dataSaver ? "#2fbf71" : "#3b556e") + ';position:relative;flex:none"><span style="position:absolute;top:2px;' + (netSentry.dataSaver ? "left:2px" : "right:2px") + ';width:18px;height:18px;border-radius:50%;background:#fff"></span></span><span>' + (fa ? "کم‌مصرف کردن اینترنت" : "Data saver") + '</span>';
  ds.onclick = function() { netToggleDataSaver(); };
  card.appendChild(ds);
  d.appendChild(card);
  document.body.appendChild(d);
}

function netSetMode(m) {
  netSentry.mode = m;
  try { localStorage.setItem("ir_netmode", m); } catch(e) {}
  var idx = 0;
  if (m === "sd") idx = 1; else if (m === "low") idx = 2; else if (m === "audio") idx = 3;
  else if (m === "auto" && netSentry.dataSaver) idx = 1;
  netSentryApply(idx, "manual " + m);
  netQualityDialog(); // re-render with the new selection
}

function netToggleDataSaver() {
  netSentry.dataSaver = !netSentry.dataSaver;
  try { localStorage.setItem("ir_datasaver", netSentry.dataSaver ? "1" : "0"); } catch(e) {}
  var c = netSentryCeiling();
  if (netSentry.tier > c || (netSentry.dataSaver && netSentry.tier === 0)) netSentryApply(Math.max(c, netSentry.dataSaver ? 1 : netSentry.tier), "data saver");
  netQualityDialog(); // re-render with the new toggle state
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
  try { netSentryReset(); } catch(e) {}
  navigate("home");
}

// ==================== Freemium time limit — REMOVED (meetings are unlimited) ====================

// ==================== Profile ====================
function renderProfile() {
  var fa = i18n.lang === "fa";
  var dir = fa ? "rtl" : "ltr";
  // Language and theme now live in the Settings page only
  var prefs =
    (window.__installEv ? settingRow(fa ? "نصب برنامه" : "Install app", '<button class="btn-h primary" onclick="installApp()">' + (fa ? "نصب" : "Install") + '</button>') : "");
  if (!currentUser) {
    // Signed-out profile shows the real login page (link to register included)
    return renderLogin();
  }
  const av = currentUser.avatar
    ? '<img src="' + esc(currentUser.avatar) + '" class="av-ring" style="width:104px;height:104px;border-radius:50%;object-fit:cover" alt="">'
    : '<div class="av-ring" style="width:104px;height:104px;border-radius:50%;background:linear-gradient(135deg,#1a73e8,#4285f4);color:#fff;display:flex;align-items:center;justify-content:center;font-size:40px;font-weight:700">' + esc((currentUser.name || "?").charAt(0)) + '</div>';
  const pencil = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 013 3L7 19l-4 1 1-4z"/></svg>';
  const lock = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="4" y="10" width="16" height="10" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/></svg>';
  const plus = '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>';
  const readonlyRow = 'display:flex;align-items:center;gap:8px;background:var(--bg-input);border:1.5px solid var(--border-soft);border-radius:16px;padding:13px 16px';
  return renderHeader() +
    '<div class="page active" dir="' + dir + '"><div class="auth-page"><div class="auth-card wide" style="max-width:340px;padding:28px 22px">' +
    '<h2>' + (fa ? "حساب من" : "My account") + '</h2>' +
    '<div style="display:flex;flex-direction:column;align-items:center;gap:10px;margin:14px 0 16px">' + av +
    '<div style="position:relative">' +
    '<button class="btn-h primary" style="width:46px;height:46px;border-radius:50%;padding:0;justify-content:center" onclick="event.stopPropagation();toggleAvMenu()" aria-label="' + (fa ? "تغییر عکس پروفایل" : "Change profile photo") + '">' + plus + '</button>' +
    '<div id="avMenu" style="display:none;position:absolute;top:calc(100% + 8px);left:50%;transform:translateX(-50%);background:var(--bg-card);border:1px solid var(--border-soft);border-radius:14px;box-shadow:var(--shadow-md);padding:6px;z-index:30;white-space:nowrap">' +
    '<div style="display:flex;align-items:center;gap:8px;padding:10px 16px;border-radius:10px;cursor:pointer;font-size:14px;font-weight:600;color:var(--text)" onclick="pickAvatar(&#39;gallery&#39;)">' + SVG.image + (fa ? " گالری" : " Gallery") + '</div>' +
    '<div style="display:flex;align-items:center;gap:8px;padding:10px 16px;border-radius:10px;cursor:pointer;font-size:14px;font-weight:600;color:var(--text)" onclick="pickAvatar(&#39;camera&#39;)">' + SVG.cameraIcon + (fa ? " دوربین" : " Camera") + '</div>' +
    '</div></div>' +
    '<input type="file" accept="image/*" id="avGal" hidden onchange="uploadAvatar(this)">' +
    '<input type="file" accept="image/*" capture="user" id="avCam" hidden onchange="uploadAvatar(this)">' +
    '</div>' +
    '<div class="field"><label>' + i18n.t("name") + '</label>' +
    '<div id="nameView" style="' + readonlyRow + '">' +
    '<span style="flex:1;font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(currentUser.name) + '</span>' +
    '<button style="flex:none;width:34px;height:34px;border-radius:10px;background:var(--bg-card);border:1px solid var(--border-soft);display:flex;align-items:center;justify-content:center;color:var(--blue);cursor:pointer" onclick="editName()" aria-label="' + (fa ? "ویرایش نام" : "Edit name") + '">' + pencil + '</button></div>' +
    '<div id="nameEdit" style="display:none"><input type="text" id="profName" value="' + esc(currentUser.name) + '" style="width:100%;box-sizing:border-box;padding:13px 16px;border-radius:16px;background:var(--bg-input);border:1.5px solid var(--border-soft);font-size:14px" onkeydown="if(event.key===&#39;Enter&#39;)saveProfile()">' +
    '<div style="display:flex;gap:8px;margin-top:10px"><button class="btn-h primary" style="padding:9px 22px" onclick="saveProfile()">' + (fa ? "ذخیره" : "Save") + '</button>' +
    '<button class="btn-h" style="padding:9px 22px" onclick="cancelNameEdit()">' + (fa ? "انصراف" : "Cancel") + '</button></div></div></div>' +
    '<div class="field"><label>' + i18n.t("email") + '</label>' +
    '<div style="' + readonlyRow + '">' +
    '<span dir="ltr" style="flex:1;font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">' + esc(currentUser.email) + '</span>' +
    '<span style="flex:none;display:flex;color:var(--text-muted)" title="' + (fa ? "ایمیل قابل تغییر نیست" : "Email cannot be changed") + '">' + lock + '</span></div></div>' +
    (prefs ? '<div style="margin-top:12px">' + prefs + '</div>' : "") +
    '<button class="btn-submit" style="margin-top:14px;background:#e53935;max-width:200px;margin-inline:auto;display:block;padding:12px;font-size:14px;border-radius:16px" onclick="doLogout()">' + i18n.t("logout") + '</button>' +
    '</div></div></div>' + floatNav("profile");
}

function toggleAvMenu() {
  const m = document.getElementById("avMenu");
  if (!m) return;
  m.style.display = m.style.display === "none" ? "block" : "none";
  if (m.style.display === "block" && !window.__avMenuCloser) {
    window.__avMenuCloser = true;
    document.addEventListener("click", function () { if (m.style.display !== "none") m.style.display = "none"; });
  }
}
function pickAvatar(kind) {
  const m = document.getElementById("avMenu"); if (m) m.style.display = "none";
  const inp = document.getElementById(kind === "camera" ? "avCam" : "avGal");
  if (inp) inp.click();
}
function editName() {
  const v = document.getElementById("nameView"), ed = document.getElementById("nameEdit");
  if (v && ed) { v.style.display = "none"; ed.style.display = "block"; try { document.getElementById("profName").focus(); } catch (e) {} }
}
function cancelNameEdit() {
  const v = document.getElementById("nameView"), ed = document.getElementById("nameEdit");
  if (v && ed) { ed.style.display = "none"; v.style.display = "flex"; const i = document.getElementById("profName"); if (i && currentUser) i.value = currentUser.name || ""; }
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
        <div class="stat-card"><div class="label">دستگاه‌های متصل (لحظه‌ای)</div><div class="value" id="aStatLive">—</div></div>
        <div class="stat-card"><div class="label">کاربران</div><div class="value" id="aStatUsers">—</div></div>
        <div class="stat-card"><div class="label">کل جلسات</div><div class="value" id="aStatRooms">—</div></div>
        <div class="stat-card"><div class="label">جلسات فعال</div><div class="value" id="aStatActive">—</div></div>
      </div>
      <div id="livePanel" style="margin-top:14px;background:#fff;border-radius:16px;padding:18px;box-shadow:0 4px 16px rgba(0,0,0,.08)">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
          <h3 style="margin:0;font-size:15px">۷ روز اخیر</h3>
          <div style="font-size:12px;color:#6b7b8c;display:flex;gap:14px">
            <span><span style="display:inline-block;width:10px;height:10px;background:#3390ec;border-radius:3px"></span> کاربران جدید</span>
            <span><span style="display:inline-block;width:10px;height:10px;background:#22b573;border-radius:3px"></span> جلسات</span>
            <span><span style="display:inline-block;width:10px;height:10px;background:#f59e0b;border-radius:3px"></span> ورود به جلسه</span>
          </div>
        </div>
        <div id="aChart" dir="ltr" style="display:flex;align-items:flex-end;gap:10px;height:110px;margin-top:14px"></div>
        <div id="aChartDays" dir="ltr" style="display:flex;gap:10px;margin-top:4px"></div>
      </div>
      <div id="userPanel" style="margin-top:14px;background:#fff;border-radius:16px;padding:18px;box-shadow:0 4px 16px rgba(0,0,0,.08)">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap">
          <h3 style="margin:0;font-size:15px">مدیریت کاربران</h3>
          <input id="userSearch" placeholder="جستجوی نام یا ایمیل..." style="padding:8px 12px;border:1px solid #dfe6ee;border-radius:10px;font-size:13px;min-width:220px">
        </div>
        <div id="userList" style="margin-top:10px;font-size:13px;color:#3d4f60">—</div>
        <div id="notifyForm" style="display:none;margin-top:14px;border-top:1px solid #eef2f6;padding-top:12px">
          <div style="font-size:13px;margin-bottom:8px">اعلان شخصی برای: <b id="nuName"></b></div>
          <input id="nuTitle" placeholder="عنوان اعلان" maxlength="80" style="width:100%;padding:9px 12px;border:1px solid #dfe6ee;border-radius:10px;font-size:13px;margin-bottom:8px;box-sizing:border-box">
          <textarea id="nuBody" placeholder="متن پیام" maxlength="300" rows="2" style="width:100%;padding:9px 12px;border:1px solid #dfe6ee;border-radius:10px;font-size:13px;resize:vertical;box-sizing:border-box"></textarea>
          <div style="display:flex;gap:10px;align-items:center;margin-top:8px;flex-wrap:wrap">
            <button id="nuSend" style="padding:8px 18px;background:#3390ec;color:#fff;border:0;border-radius:10px;font-size:13px;font-weight:600;cursor:pointer">ارسال شخصی</button>
            <button id="nuCancel" style="padding:8px 14px;background:#eef2f6;color:#3d4f60;border:0;border-radius:10px;font-size:13px;cursor:pointer">انصراف</button>
            <span id="nuResult" style="font-size:12px;color:#6b7b8c"></span>
          </div>
        </div>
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
          <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
            <label for="adWhen" style="font-size:13px;color:#3d4f60">ارسال زمان‌بندی‌شده:</label>
            <input id="adWhen" type="datetime-local" dir="ltr" style="padding:8px 10px;border:1px solid #dfe6ee;border-radius:10px;font-size:13px;background:#f8fafc">
            <span style="font-size:12px;color:#8a99a8">خالی = ارسال فوری — به وقت تهران (UTC+03:30)</span>
          </div>
          <div id="adPrev" style="display:none;border:1px solid #dfe6ee;border-radius:14px;overflow:hidden;max-width:420px">
            <div style="background:#1a73e8;color:#fff;padding:10px 14px;font-weight:600"><span id="adPrevTitle"></span></div>
            <img id="adPrevImg" style="display:none;width:100%;max-height:220px;object-fit:cover">
            <div id="adPrevBody" style="padding:10px 14px;font-size:13px;color:#333"></div>
          </div>
        </div>
        <h3 style="margin:20px 0 10px;font-size:15px">اعلان‌های قبلی</h3>
        <div style="font-size:12px;color:#8a99a8;margin-bottom:6px">اعلان‌های حذف‌شده دیگر هیچ‌وقت به دستگاه‌ها نمی‌رسند</div>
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
  livePanelInit();
  userPanelInit();
}

// ==================== Live dashboard (v3.35) ====================
var _aLiveTimer = null;
function livePanelInit() {
  liveRefresh();
  if (_aLiveTimer) clearInterval(_aLiveTimer);
  _aLiveTimer = setInterval(liveRefresh, 30000); // every 30 s
}

async function liveRefresh() {
  try {
    var r = await API.req("/api/admin/live");
    if (!r || !r.ok) return;
    var lv = r.live || {};
    document.getElementById("aStatLive").textContent = (lv.total || 0) + " (" + (lv.users || 0) + " عضو + " + (lv.anon || 0) + " مهمان)";
    renderWeekChart(r.days || []);
  } catch (e) {}
}

function renderWeekChart(days) {
  var box = document.getElementById("aChart");
  var dl = document.getElementById("aChartDays");
  if (!box) return;
  var max = 1;
  days.forEach(function(d) { max = Math.max(max, d.users || 0, d.rooms || 0, d.joins || 0); });
  box.innerHTML = days.map(function(d) {
    return '<div style="flex:1;display:flex;align-items:flex-end;justify-content:center;gap:3px;height:100%">' +
      bar(d.users, max, "#3390ec") + bar(d.rooms, max, "#22b573") + bar(d.joins, max, "#f59e0b") + '</div>';
  }).join("");
  dl.innerHTML = days.map(function(d, i) {
    var dt = new Date();
    dt.setDate(dt.getDate() - (6 - i));
    return '<div style="flex:1;text-align:center;font-size:11px;color:#8a99a8">' +
      dt.toLocaleDateString("fa-IR", { weekday: "short" }) + '</div>';
  }).join("");
}
function bar(v, max, color) {
  var h = Math.round((v / max) * 100);
  var t = v > 0 ? String(v) : "";
  return '<div title="' + v + '" style="width:12px;max-width:33%;height:' + Math.max(h, 3) + '%;background:' + color + ';border-radius:4px 4px 0 0;position:relative"><span style="position:absolute;top:-14px;left:50%;transform:translateX(-50%);font-size:10px;color:#6b7b8c">' + t + '</span></div>';
}

// ==================== User management (v3.35) ====================
var _userTarget = null, _userSearchT = null, _usersById = {};
function userPanelInit() {
  var s = document.getElementById("userSearch");
  if (s && !s._bound) {
    s._bound = true;
    s.addEventListener("input", function() {
      clearTimeout(_userSearchT);
      _userSearchT = setTimeout(function() { loadUsers(s.value.trim()); }, 300);
    });
  }
  var send = document.getElementById("nuSend");
  if (send && !send._bound) {
    send._bound = true;
    send.addEventListener("click", sendPersonal);
    document.getElementById("nuCancel").addEventListener("click", function() {
      document.getElementById("notifyForm").style.display = "none";
      _userTarget = null;
    });
  }
  loadUsers("");
}

async function loadUsers(q) {
  var box = document.getElementById("userList");
  if (!box) return;
  try {
    var r = await API.req("/api/admin/users" + (q ? "?q=" + encodeURIComponent(q) : ""));
    var us = (r && r.users) || [];
    if (!us.length) { box.textContent = q ? "چیزی پیدا نشد" : "هنوز کاربری ثبت نشده"; return; }
    _usersById = {};
    box.innerHTML = us.map(function(u) {
      _usersById[u.id] = u;
      var d = new Date(u.created_at || 0);
      var dt = d.toLocaleDateString("fa-IR");
      var badge = u.banned
        ? '<span style="background:#fde8e8;color:#c0392b;border-radius:6px;padding:2px 8px;font-size:11px">بن‌شده</span>'
        : '<span style="background:#e8f6ee;color:#1e8e4e;border-radius:6px;padding:2px 8px;font-size:11px">عادی</span>';
      var role = u.role === "admin" ? '<span style="background:#fff4d6;color:#8a6d1a;border-radius:6px;padding:2px 8px;font-size:11px">مدیر</span>' : '';
      return '<div style="display:flex;gap:10px;align-items:center;padding:8px 0;border-bottom:1px solid #eef2f6;flex-wrap:wrap">' +
        '<div style="flex:1;min-width:150px"><div style="font-weight:600">' + esc(u.name || "") + '</div>' +
        '<div dir="ltr" style="color:#6b7b8c;font-size:12px;text-align:right">' + esc(u.email || "") + '</div></div>' +
        badge + role +
        '<div style="color:#8a99a8;font-size:12px;white-space:nowrap">' + dt + '</div>' +
        '<button onclick="adNotify(&#39;' + u.id + '&#39;)" style="background:#e8f1fd;color:#3390ec;border:0;border-radius:8px;padding:5px 10px;font-size:12px;font-weight:600;cursor:pointer">اعلان شخصی</button>' +
        '<button onclick="adBan(&#39;' + u.id + '&#39;,' + (u.banned ? 0 : 1) + ')" style="background:' + (u.banned ? '#e8f6ee;color:#1e8e4e' : '#fde8e8;color:#c0392b') + ';border:0;border-radius:8px;padding:5px 10px;font-size:12px;font-weight:600;cursor:pointer">' + (u.banned ? 'رفع بن' : 'بن') + '</button>' +
        '</div>';
    }).join("");
  } catch (e) { box.textContent = "—"; }
}

async function adBan(id, banned) {
  if (banned && !confirm("این کاربر بن شود؟ دیگر نمی‌تواند وارد شود یا جلسه بسازد.")) return;
  if (!banned && !confirm("بن این کاربر رفع شود؟")) return;
  try { await API.req("/api/admin/ban", "POST", { userId: id, banned: banned }); } catch (e) {}
  loadUsers(document.getElementById("userSearch").value.trim());
}

function adNotify(id) {
  var u = _usersById[id] || {};
  _userTarget = { id: id, name: u.name || id };
  document.getElementById("nuName").textContent = _userTarget.name;
  document.getElementById("nuTitle").value = "";
  document.getElementById("nuBody").value = "";
  document.getElementById("nuResult").textContent = "";
  document.getElementById("notifyForm").style.display = "block";
  document.getElementById("nuTitle").focus();
}

async function sendPersonal() {
  if (!_userTarget) return;
  var title = document.getElementById("nuTitle").value.trim();
  if (!title) { document.getElementById("nuResult").textContent = "عنوان را بنویسید"; return; }
  var res = document.getElementById("nuResult");
  res.textContent = "در حال ارسال...";
  try {
    var r = await API.req("/api/admin/notify-user", "POST", {
      userId: _userTarget.id,
      title: title,
      body: document.getElementById("nuBody").value.trim()
    });
    res.textContent = r && r.ok
      ? "ارسال شد ✓ — آنی: " + (r.delivered || 0) + " دستگاه | نوتیفیکیشن سیستم: " + (r.pushed || 0)
      : (r && r.error) || "خطا در ارسال";
    if (r && r.ok) adLoadHistory();
  } catch (e) { res.textContent = "خطا در ارسال"; }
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
        targets: document.getElementById("adTargets").value,
        sendAt: document.getElementById("adWhen").value || ""
      });
      if (r && r.ok) {
        if (r.scheduled) {
          var wd = new Date(r.sendAt || Date.now());
          document.getElementById("adResult").textContent =
            "زمان‌بندی شد ✓ — ارسال خودکار در " + wd.toLocaleDateString("fa-IR") + " " + wd.toLocaleTimeString("fa-IR", { hour: "2-digit", minute: "2-digit" });
        } else {
          document.getElementById("adResult").textContent =
            "ارسال شد — آنی: " + (r.delivered || 0) + " دستگاه | بقیه هنگام باز کردن برنامه/سایت می‌بینند";
        }
        document.getElementById("adTitle").value = "";
        document.getElementById("adBody").value = "";
        document.getElementById("adWhen").value = "";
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
      var tg = m.target_user
        ? '<span style="background:#e8f1fd;color:#3390ec;border-radius:6px;padding:2px 8px;font-size:11px;white-space:nowrap">شخصی — ' + esc((r.names && r.names[m.target_user]) || m.target_user) + '</span> '
        : (m.targets === "all" ? "همه" : m.targets === "android" ? "فقط اندروید" : "فقط وب");
      var sched = "";
      if (m.sent === 0 && m.send_at) {
        var sd = new Date(m.send_at);
        sched = '<span style="background:#fff4d6;color:#8a6d1a;border-radius:6px;padding:2px 8px;font-size:11px;white-space:nowrap">زمان‌بندی‌شده — ' +
          sd.toLocaleDateString("fa-IR") + " " + sd.toLocaleTimeString("fa-IR", { hour: "2-digit", minute: "2-digit" }) + '</span> ';
      }
      // v3.36: instant reach — how many devices got it the moment it was sent
      var reach = "";
      if (m.sent === 1 && (m.reach || 0) > 0) {
        reach = '<span style="background:#efe8fd;color:#6d3ab5;border-radius:6px;padding:2px 8px;font-size:11px;white-space:nowrap">تحویل آنی: ' + m.reach + ' دستگاه</span> ';
      }
      return '<div style="display:flex;gap:10px;align-items:center;padding:8px 0;border-bottom:1px solid #eef2f6">' +
        (m.image ? '<img src="' + esc(m.image) + '" style="width:46px;height:34px;object-fit:cover;border-radius:6px">' : '') +
        '<div style="flex:1;min-width:0"><div style="font-weight:600">' + esc(m.title) + '</div>' +
        '<div style="color:#6b7b8c;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">' + esc(m.body || "") + '</div></div>' +
        sched + reach +
        '<div style="color:#6b7b8c;font-size:12px;white-space:nowrap">' + tg + ' — ' + dt + '</div>' +
        '<button onclick="adDelete(' + m.id + ')" title="حذف" style="background:#fde8e8;color:#c0392b;border:0;border-radius:8px;padding:5px 10px;font-size:12px;font-weight:700;cursor:pointer;white-space:nowrap">حذف</button></div>';
    }).join("");
  } catch (e) {
    box.textContent = "—";
  }
}

// v3.33: remove a notification from history — deleted rows can never be
// delivered again (clients read this table directly)
async function adDelete(id) {
  if (!confirm("این اعلان برای همیشه حذف شود؟ دیگر به هیچ دستگاهی نمی‌رسد.")) return;
  try { await API.req("/api/admin/broadcast?id=" + id, "DELETE"); } catch (e) {}
  adLoadHistory();
}
window.adDelete = adDelete;
window.adBan = adBan;
window.adNotify = adNotify;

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

// ==================== Meeting type chooser + Voice Call (WEB ONLY, max 2) ====================
// The "Create" button opens this chooser first: a full meeting or a 1:1 voice
// call. Voice calls work ONLY on the web; on Android (any version) the option
// is disabled and can never be started or joined.
function chooseMeetingType() {
  const android = isAndroidDevice();
  const fa = i18n.lang === "fa";
  const old = document.getElementById("mtChoice");
  if (old) old.remove();
  const scrim = document.createElement("div");
  scrim.id = "mtChoice";
  scrim.style.cssText = "position:fixed;inset:0;z-index:130;background:rgba(0,0,0,.5);display:flex;align-items:flex-end;justify-content:center";
  const sheet = document.createElement("div");
  sheet.style.cssText = "width:min(100%,460px);background:#ffffff;border-radius:26px 26px 0 0;padding:22px 20px calc(20px + env(safe-area-inset-bottom,0px));box-shadow:0 -10px 40px rgba(0,0,0,.25);font-family:inherit;animation:vcUp .18s ease";
  sheet.dir = fa ? "rtl" : "ltr";
  const title = document.createElement("div");
  title.textContent = fa ? "جلسه می‌خواهید یا تماس صوتی؟" : "Meeting or voice call?";
  title.style.cssText = "font-size:18px;font-weight:800;color:#1f2d3d;text-align:center;margin-bottom:16px";
  const row = document.createElement("div");
  row.style.cssText = "display:flex;gap:10px";
  const mkOpt = function(iconHtml, label, sub, bg, color, fn, disabled, subColor) {
    const b = document.createElement("button");
    b.type = "button";
    b.style.cssText = "flex:1;border:0;border-radius:20px;padding:16px 10px;cursor:" + (disabled ? "not-allowed" : "pointer") + ";font-family:inherit;background:" + bg + ";color:" + color + ";display:flex;flex-direction:column;align-items:center;gap:8px";
    b.innerHTML = iconHtml + '<span style="font-size:15px;font-weight:700">' + label + '</span>' + (sub ? '<span style="font-size:11px;font-weight:700;opacity:' + (subColor ? "1" : ".85") + ';' + (subColor ? "color:" + subColor : "") + '">' + sub + '</span>' : '');
    b.onclick = function() {
      scrim.remove();
      if (disabled) toast(fa ? "موقتا در اندروید غیرفعال است" : "Temporarily disabled on Android");
      else fn();
    };
    return b;
  };
  const iconMeet = '<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="14" height="14" rx="3"/><path d="M16 10l6-3v10l-6-3"/></svg>';
  const iconPhone = '<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72c.127.96.361 1.903.7 2.81a2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0 1 22 16.92z"/></svg>';
  row.appendChild(mkOpt(iconMeet, fa ? "جلسه" : "Meeting", fa ? "با تصویر و امکانات کامل" : "Video + full features", "#e8f1fd", "#1557b0", function() { navigate("create"); }, false));
  row.appendChild(mkOpt(iconPhone, fa ? "تماس صوتی" : "Voice call", android ? (fa ? "غیرفعال" : "Disabled") : (fa ? "فقط وب • حداکثر ۲ نفر" : "Web only • max 2 people"), android ? "#f1f3f4" : "#e9f7ef", android ? "#9aa0a6" : "#1e8e3e", startVoiceCall, android, android ? "#d93025" : null));
  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.textContent = fa ? "انصراف" : "Cancel";
  cancel.style.cssText = "margin-top:12px;width:100%;border:0;border-radius:999px;padding:12px;background:#f1f3f4;color:#5f6368;font-weight:700;font-size:14px;font-family:inherit;cursor:pointer";
  cancel.onclick = function() { scrim.remove(); };
  sheet.appendChild(title); sheet.appendChild(row); sheet.appendChild(cancel);
  scrim.appendChild(sheet);
  scrim.addEventListener("click", function(e) { if (e.target === scrim) scrim.remove(); });
  document.body.appendChild(scrim);
}

async function startVoiceCall() {
  if (isAndroidDevice()) { toast(i18n.lang === "fa" ? "موقتا در اندروید غیرفعال است" : "Temporarily disabled on Android"); return; }
  if (!currentUser) { pendingPage = "create"; toast(i18n.lang === "fa" ? "برای ایجاد تماس صوتی ابتدا وارد حساب شوید" : "Sign in to start a voice call"); navigate("login"); return; }
  toast(i18n.lang === "fa" ? "در حال ایجاد تماس صوتی..." : "Creating voice call...");
  const r = await API.req("/api/rooms/create", "POST", { title: i18n.lang === "fa" ? "تماس صوتی" : "Voice call", host_name: currentUser.name, password: "", capacity: 2, allow_guests: true });
  if (!r.ok) { toast(r.error || (i18n.lang === "fa" ? "خطا در ایجاد تماس صوتی" : "Voice call failed")); return; }
  const link = location.origin + "/?vcall=" + r.room.id;
  try { await navigator.clipboard.writeText(link); } catch(e) {}
  toast(i18n.lang === "fa" ? "تماس صوتی ساخته شد؛ لینک دعوت کپی شد (حداکثر ۲ نفر)" : "Voice call created; invite link copied (max 2 people)");
  navigate("vcall", { roomId: r.room.id, isHost: true });
}

// ---- Voice call page (looks exactly like the native call screen) ----
let vcState = null;

// Clean Material-style call icons (filled handset for End, speaker with
// waves / x, mic on / mic-off with slash). Global so toggles can swap them.
const VC_IC = {
  speaker: '<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 5L6 9H2v6h4l5 4V5z" fill="currentColor" stroke="none"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>',
  speakerOff: '<svg viewBox="0 0 24 24" width="30" height="30" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 5L6 9H2v6h4l5 4V5z" fill="currentColor" stroke="none"/><line x1="17" y1="9" x2="23" y2="15"/><line x1="23" y1="9" x2="17" y2="15"/></svg>',
  end: '<svg viewBox="0 0 24 24" width="30" height="30" fill="currentColor" stroke="none" style="transform:rotate(135deg)"><path d="M6.62 10.79a15.05 15.05 0 0 0 6.59 6.59l2.2-2.2a1 1 0 0 1 1.02-.24c1.12.37 2.33.57 3.57.57a1 1 0 0 1 1 1V20a1 1 0 0 1-1 1A17 17 0 0 1 3 4a1 1 0 0 1 1-1h3.5a1 1 0 0 1 1 1c0 1.24.2 2.45.57 3.57a1 1 0 0 1-.25 1.02l-2.2 2.2z"/></svg>',
  mic: '<svg viewBox="0 0 24 24" width="30" height="30" fill="currentColor" stroke="none"><path d="M12 14c1.66 0 3-1.34 3-3V5c0-1.66-1.34-3-3-3S9 3.34 9 5v6c0 1.66 1.34 3 3 3zm5.91-3c-.49 0-.9.36-.98.85C16.52 14.2 14.47 16 12 16s-4.52-1.8-4.93-4.15c-.08-.49-.49-.85-.98-.85-.61 0-1.09.54-1 1.14.49 3 2.89 5.35 5.91 5.78V20c0 .55.45 1 1 1s1-.45 1-1v-2.08c3.02-.43 5.42-2.78 5.91-5.78.1-.6-.39-1.14-1-1.14z"/></svg>',
  micOff: '<svg viewBox="0 0 24 24" width="30" height="30" fill="currentColor" stroke="none"><path d="M19 11h-1.7c0 .74-.16 1.43-.43 2.05l1.23 1.23c.56-.98.9-2.09.9-3.28zm-4.02.17c0-.06.02-.11.02-.17V5c0-1.66-1.34-3-3-3S9 3.34 9 5v.18l5.98 5.99zM4.27 3L3 4.27l6.01 6.01V11c0 1.66 1.33 3 2.99 3 .22 0 .44-.03.65-.08l1.66 1.66c-.71.33-1.5.53-2.31.53-2.76 0-5.3-2.1-5.3-5.1H5c0 3.41 2.72 6.23 6 6.72V21h2v-2.28c.91-.13 1.77-.45 2.54-.9L19.73 21 21 19.73 4.27 3z"/></svg>',
  link: '<svg viewBox="0 0 24 24" width="21" height="21" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>'
};

function renderVcall(params) {
  // Call avatar: person silhouette inside a frosted glass circle - like real
  // dialer apps, instead of the old cloud doodle.
  const avatarSvg = '<div style="width:128px;height:128px;border-radius:50%;background:rgba(255,255,255,.20);border:1px solid rgba(255,255,255,.38);display:flex;align-items:center;justify-content:center;box-shadow:0 12px 36px rgba(0,0,0,.24);backdrop-filter:blur(6px);-webkit-backdrop-filter:blur(6px)">' +
    '<svg viewBox="0 0 24 24" width="72" height="72" fill="#ffffff"><circle cx="12" cy="8" r="4.4"/><path d="M12 14.2c-4.6 0-8.4 2.34-8.4 5.24V21h16.8v-1.56c0-2.9-3.8-5.24-8.4-5.24z"/></svg></div>';
  const muteIc = VC_IC.mic;
  return '<style>@keyframes vcUp{from{transform:translateY(40px);opacity:0}to{transform:translateY(0);opacity:1}}' +
    '#vcRoot{position:fixed;inset:0;z-index:60;display:flex;flex-direction:column;align-items:center;background:radial-gradient(130% 100% at 50% 22%, #67a3de 0%, #4080c5 55%, #2a5e9c 100%);font-family:inherit}' +
    '.vc-circle{width:76px;height:76px;min-width:76px;border-radius:50%;border:0;display:flex;align-items:center;justify-content:center;cursor:pointer;padding:0}' +
    '</style>' +
    '<div id="vcRoot" dir="ltr">' +
    '<button type="button" id="vcCopyBtn" onclick="vcCopyInvite()" title="' + (i18n.lang === "fa" ? "کپی لینک دعوت" : "Copy invite link") + '" style="position:absolute;top:calc(16px + env(safe-area-inset-top,0px));left:16px;width:46px;height:46px;border-radius:50%;border:0;background:rgba(255,255,255,.22);color:#ffffff;display:flex;align-items:center;justify-content:center;cursor:pointer;backdrop-filter:blur(4px);-webkit-backdrop-filter:blur(4px);box-shadow:0 2px 10px rgba(0,0,0,.15)">' + VC_IC.link + '</button>' +
    '<div style="margin-top:14vh;display:flex;flex-direction:column;align-items:center">' +
    avatarSvg +
    '<div id="vcName" style="margin-top:14px;color:#ffffff;font-size:24px;font-weight:700;text-shadow:0 1px 6px rgba(0,0,0,.25)">' + esc(params.peerName || "") + '</div>' +
    '<div id="vcTimer" style="margin-top:6px;color:#ffffff;font-size:17px;font-weight:600;opacity:.95;letter-spacing:2px;direction:ltr">00:00</div>' +
    '<div id="vcStatus" style="margin-top:4px;color:rgba(255,255,255,.85);font-size:13px">' + (i18n.lang === "fa" ? "در حال برقراری تماس..." : "Connecting...") + '</div>' +
    '</div>' +
    '<div style="flex:1"></div>' +
    '<div style="display:flex;justify-content:center;align-items:center;justify-content:space-between;gap:12px;width:calc(100% - 56px);max-width:372px;box-sizing:border-box;padding:11px 22px;margin:0 14px calc(26px + env(safe-area-inset-bottom,0px));background:#ffffff;border-radius:100px;box-shadow:0 10px 34px rgba(0,0,0,.22)">' +
    '<button type="button" class="vc-circle" id="vcSpeakerBtn" onclick="vcToggleSpeaker()" style="background:#ffffff;color:#16202e;box-shadow:inset 0 0 0 1.5px #e6ebf1">' + VC_IC.speaker + '</button>' +
    '<button type="button" class="vc-circle" id="vcEndBtn" onclick="vcEnd(true)" style="background:#e53935;color:#ffffff">' + VC_IC.end + '</button>' +
    '<button type="button" class="vc-circle" id="vcMuteBtn" onclick="vcToggleMute()" style="background:rgba(38,54,73,.62);color:#ffffff">' + muteIc + '</button>' +
    '</div>' +
    '<audio id="vcAudio" autoplay playsinline style="display:none"></audio>' +
    '</div>';
}

function setVcStatus(txt) { const el = document.getElementById("vcStatus"); if (el) el.textContent = txt; }
function setVcName(txt) { const el = document.getElementById("vcName"); if (el && txt) el.textContent = txt; }

async function initVcall(params) {
  if (isAndroidDevice()) {
    toast(i18n.lang === "fa" ? "موقتا در اندروید غیرفعال است" : "Temporarily disabled on Android");
    setTimeout(function() { navigate("home"); }, 50);
    return;
  }
  if (vcState) vcallCleanup();
  vcState = { roomId: params.roomId, isHost: params.isHost === true, ws: null, peers: new Map(), localStream: null, micOn: true, speakerOn: true, startedAt: 0, timer: null, ended: false, retry: 0, params: params };
  setVcName(params.peerName || "");
  // mic only - no video on a voice call
  try {
    // Voice-call mic profile: the optional extras (voiceIsolation, fixed
    // sampleRate/sampleSize, echoCancellationType) trigger harsh crackling
    // ("khosh-khosh") under speech on several phones - drop them here and let
    // the platform's default processing chain run.
    const vcAudioC = audioConstraints();
    delete vcAudioC.voiceIsolation; delete vcAudioC.sampleRate; delete vcAudioC.sampleSize; delete vcAudioC.echoCancellationType;
    vcState.localStream = await navigator.mediaDevices.getUserMedia({ audio: vcAudioC, video: false });
    // Some devices silently ignore the soft getUserMedia constraints - force
    // the echo canceller, noise suppressor and AGC on afterwards. Without them
    // the loudspeaker leaks back into the mic and the far end hears crackle.
    vcState.localStream.getAudioTracks().forEach(function(t) {
      if (t.applyConstraints) t.applyConstraints({ echoCancellation: true, noiseSuppression: true, autoGainControl: true }).catch(function() {});
    });
  } catch(e) {
    setVcStatus(i18n.lang === "fa" ? "دسترسی به میکروفن داده نشد" : "Microphone permission denied");
  }
  openVcSocket();
  window.addEventListener("pagehide", vcPagehide);
}

function vcSend(obj) { if (vcState && vcState.ws && vcState.ws.readyState === 1) vcState.ws.send(JSON.stringify(obj)); }

function openVcSocket() {
  if (!vcState) return;
  const p = vcState.params || {};
  const wsUrl = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/" + vcState.roomId +
    "?name=" + encodeURIComponent((currentUser && currentUser.name) || "مهمان") +
    "&user_id=" + encodeURIComponent((currentUser && currentUser.id) || "") +
    "&is_host=" + vcState.isHost + "&token=" + encodeURIComponent(API.token || "");
  const ws = new WebSocket(wsUrl);
  vcState.ws = ws;
  ws.onopen = function() {
    if (vcState) vcState.retry = 0;
    // NAT/ISP keepalive: a silent websocket on mobile networks is dropped
    // after a minute or two, which produced the endless "connection lost -
    // retrying" loop. A tiny ping every 25s keeps the path alive.
    if (vcState && !vcState.pingTimer) vcState.pingTimer = setInterval(function() { vcSend({ type: "ping" }); }, 25000);
  };
  ws.onmessage = function(ev) { try { Promise.resolve(vcallHandleMsg(JSON.parse(ev.data))).catch(function(e) { console.log("vc msg error:", e && e.message); }); } catch(e) {} };
  ws.onclose = function(ev) {
    if (!vcState || vcState.ws !== ws || vcState.ended) return;
    vcState.peers.forEach(function(peer) { try { peer.pc.close(); } catch(e) {} });
    vcState.peers.clear();
    const attempt = vcState.retry || 0;
    vcState.retry = attempt + 1;
    const delay = Math.min(8000, 1000 * Math.pow(2, attempt));
    setVcStatus(i18n.lang === "fa" ? "اتصال قطع شد؛ در حال تلاش مجدد..." : "Reconnecting...");
    setTimeout(function() { if (vcState && !vcState.ended && vcState.ws === ws) openVcSocket(); }, delay);
  };
  ws.onerror = function() {};
}

async function vcallHandleMsg(msg) {
  if (!vcState) return;
  switch (msg.type) {
    case "room-state": {
      vcState.sessionId = msg.sessionId;
      // Server is the source of truth for host status: a deep-link join always
      // navigates with isHost:false, yet the room owner must admit the guest
      // and offer. Without this sync the call hangs on "connecting..." forever.
      if (typeof msg.isHost === "boolean") vcState.isHost = msg.isHost;
      const others = msg.participants || [];
      if (others.length) setVcName(others[0].name);
      // Alone in the call is NOT "connecting" - the socket is fine, we are
      // simply waiting for the other person to arrive.
      setVcStatus(others.length ?
        (i18n.lang === "fa" ? "در حال اتصال..." : "Connecting...") :
        (i18n.lang === "fa" ? "در انتظار ورود طرف مقابل..." : "Waiting for the other person..."));
      for (const o of others) {
        // Only the HOST proactively offers (no glare/double-offer race);
        // the guest registers a passive peer and answers the host's offer.
        if (!vcState.peers.has(o.guestId)) await vcCreatePeer(o.guestId, o.name, vcState.isHost);
      }
      break;
    }
    case "user-joined":
      setVcName(msg.name);
      setVcStatus(i18n.lang === "fa" ? "در حال اتصال..." : "Connecting...");
      // The HOST proactively offers to the new participant (no glare: the
      // guest only answers). room-state only arrives at own join, so the
      // offer must start here.
      if (vcState.isHost && msg.guestId) {
        const ex = vcState.peers.get(msg.guestId);
        // A peer whose WebRTC never reached "connected" (or died during a WS
        // blip) must be rebuilt - otherwise the host never re-offers and both
        // sides hang on "connecting..." forever.
        if (ex && ex.pc.connectionState !== "connected") {
          vcState.peers.delete(msg.guestId);
          try { ex.pc.close(); } catch(e2) {}
        }
        if (!vcState.peers.has(msg.guestId)) {
          try { await vcCreatePeer(msg.guestId, msg.name, true); } catch(e) {}
        }
      }
      break;
    case "join-request":
      // 1:1 call - the host admits the other side automatically
      if (vcState.isHost) vcSend({ type: "admit", requestId: msg.requestId });
      break;
    case "admitted":
      setVcStatus(i18n.lang === "fa" ? "در حال اتصال..." : "Connecting...");
      break;
    case "denied":
      toast(i18n.lang === "fa" ? "تماس رد شد" : "Call denied");
      vcEnd(false);
      break;
    case "waiting":
      setVcStatus(i18n.lang === "fa" ? "در انتظار پاسخ..." : "Waiting...");
      break;
    case "offer":
      await vcHandleOffer(msg);
      break;
    case "answer":
      await vcHandleAnswer(msg);
      break;
    case "ice-candidate":
      await vcHandleIce(msg);
      break;
    case "room-full":
      toast(i18n.lang === "fa" ? "ظرفیت تماس تکمیل است (حداکثر ۲ نفر)" : "Call is full (max 2 people)");
      vcEnd(false);
      break;
    case "user-disconnected":
      // The other side lost its socket - drop the dead peer so when it comes
      // back a completely fresh WebRTC handshake happens.
      if (msg.guestId && vcState.peers.has(msg.guestId)) {
        const dpeer = vcState.peers.get(msg.guestId);
        vcState.peers.delete(msg.guestId);
        try { dpeer.pc.close(); } catch(e) {}
      }
      break;
    case "user-left":
      if (msg.name) toast(msg.name + (i18n.lang === "fa" ? " تماس را پایان داد" : " ended the call"));
      vcEnd(false);
      break;
    case "meeting-ended":
    case "room-ended":
      vcEnd(false);
      break;
  }
}

async function vcCreatePeer(guestId, name, initiator) {
  if (!vcState || vcState.peers.has(guestId)) return vcState ? vcState.peers.get(guestId) : null;
  let config = { iceServers: [{ urls: "stun:stun.l.google.com:19302" }] };
  try { config = await getRtcConfig(); } catch(e) {}
  const pc = new RTCPeerConnection(config);
  const peer = { pc, guestId, name, remoteSet: false, pendingIce: [] };
  vcState.peers.set(guestId, peer);
  if (vcState.localStream) {
    vcState.localStream.getAudioTracks().forEach(function(t) { try { pc.addTrack(t, vcState.localStream); } catch(e) {} });
  } else if (initiator) {
    pc.addTransceiver("audio", { direction: "recvonly" });
  }
  pc.ontrack = function(ev) {
    const audio = document.getElementById("vcAudio");
    if (audio) {
      audio.srcObject = ev.streams[0] || new MediaStream([ev.track]);
      audio.muted = !vcState.speakerOn;
      audio.play().catch(function() {});
    }
    vcStartTimer();
  };
  pc.onicecandidate = function(ev) {
    if (ev.candidate) vcSend({ type: "ice-candidate", targetId: guestId, candidate: ev.candidate.toJSON ? ev.candidate.toJSON() : { candidate: ev.candidate.candidate, sdpMid: ev.candidate.sdpMid, sdpMLineIndex: ev.candidate.sdpMLineIndex } });
  };
  pc.onconnectionstatechange = function() {
    if (pc.connectionState === "connected") vcStartTimer();
    if (pc.connectionState === "failed") { try { pc.restartIce && pc.restartIce(); } catch(e) {} }
  };
  if (initiator) {
    try {
      // Low-latency path: send the offer IMMEDIATELY and trickle ICE
      // candidates as they are found (no waiting for full gathering).
      const offer = await pc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: false });
      await pc.setLocalDescription(offer);
      vcSend({ type: "offer", targetId: guestId, offer: { type: pc.localDescription.type, sdp: pc.localDescription.sdp } });
    } catch(e) { console.log("vc offer failed:", e && e.message); }
  }
  return peer;
}

async function vcHandleOffer(msg) {
  if (!vcState) return;
  if (msg.fromId === vcState.sessionId) return; // never signal ourselves
  let peer = vcState.peers.get(msg.fromId);
  // Rebuild a dead/stale peer left over from a socket blip: calling
  // setRemoteDescription on a closed pc throws and the message is lost.
  if (peer && (peer.pc.connectionState === "closed" || peer.pc.connectionState === "failed")) {
    vcState.peers.delete(msg.fromId);
    try { peer.pc.close(); } catch(e) {}
    peer = null;
  }
  if (!peer) peer = await vcCreatePeer(msg.fromId, msg.fromName, false);
  if (!peer) return;
  // Glare: both sides offered at once (e.g. the same account signed in on two
  // devices is host on both). Resolve deterministically - the side whose
  // sessionId sorts lower keeps its offer, the other rolls back and answers.
  if (peer.pc.signalingState === "have-local-offer") {
    if (String(msg.fromId) < String(vcState.sessionId || "")) return;
    try { await peer.pc.setLocalDescription({ type: "rollback" }); } catch(e) {}
  }
  try {
    await peer.pc.setRemoteDescription(new RTCSessionDescription(msg.offer));
    peer.remoteSet = true;
    for (const c of peer.pendingIce) { try { await peer.pc.addIceCandidate(new RTCIceCandidate(c)); } catch(e) {} }
    peer.pendingIce = [];
    const answer = await peer.pc.createAnswer();
    await peer.pc.setLocalDescription(answer);
    vcSend({ type: "answer", targetId: msg.fromId, answer: { type: peer.pc.localDescription.type, sdp: peer.pc.localDescription.sdp } });
    vcStartTimer();
  } catch(e) { console.log("vc offer error:", e && e.message); }
}

async function vcHandleAnswer(msg) {
  if (!vcState) return;
  const peer = vcState.peers.get(msg.fromId);
  if (!peer || peer.pc.connectionState === "closed" || peer.pc.signalingState !== "have-local-offer") return;
  try {
    await peer.pc.setRemoteDescription(new RTCSessionDescription(msg.answer));
    peer.remoteSet = true;
    for (const c of peer.pendingIce) { try { await peer.pc.addIceCandidate(new RTCIceCandidate(c)); } catch(e) {} }
    peer.pendingIce = [];
  } catch(e) { console.log("vc answer error:", e && e.message); }
}

async function vcHandleIce(msg) {
  if (!vcState) return;
  const peer = vcState.peers.get(msg.fromId);
  if (!peer) return;
  if (!peer.remoteSet || !peer.pc.remoteDescription) { peer.pendingIce.push(msg.candidate); return; }
  try { await peer.pc.addIceCandidate(new RTCIceCandidate(msg.candidate)); } catch(e) {}
}

function vcStartTimer() {
  if (!vcState) return;
  // Clear the "connecting..." status even when the timer is already running
  // (after a reconnect the handshake completes but the old timer persists).
  setVcStatus("");
  if (vcState.timer) return;
  vcState.startedAt = Date.now();
  const el = document.getElementById("vcTimer");
  vcState.timer = setInterval(function() {
    const s = Math.floor((Date.now() - vcState.startedAt) / 1000);
    const mm = String(Math.floor(s / 60)).padStart(2, "0");
    const ss = String(s % 60).padStart(2, "0");
    if (el) el.textContent = mm + ":" + ss;
  }, 500);
}

function vcToggleSpeaker() {
  if (!vcState) return;
  vcState.speakerOn = !vcState.speakerOn;
  const audio = document.getElementById("vcAudio");
  if (audio) audio.muted = !vcState.speakerOn;
  const btn = document.getElementById("vcSpeakerBtn");
  if (btn) {
    btn.innerHTML = vcState.speakerOn ? VC_IC.speaker : VC_IC.speakerOff;
    btn.style.background = vcState.speakerOn ? "#ffffff" : "#e7ecf2";
    btn.style.color = "#16202e";
    btn.style.boxShadow = vcState.speakerOn ? "inset 0 0 0 1.5px #e6ebf1" : "none";
  }
  toast(i18n.lang === "fa" ? (vcState.speakerOn ? "بلندگو روشن شد" : "بلندگو خاموش شد") : (vcState.speakerOn ? "Speaker on" : "Speaker off"));
}

function vcToggleMute() {
  if (!vcState) return;
  vcState.micOn = !vcState.micOn;
  if (vcState.localStream) vcState.localStream.getAudioTracks().forEach(function(t) { t.enabled = vcState.micOn; });
  const btn = document.getElementById("vcMuteBtn");
  if (btn) {
    btn.innerHTML = vcState.micOn ? VC_IC.mic : VC_IC.micOff;
    btn.style.background = vcState.micOn ? "rgba(38,54,73,.62)" : "#e53935";
  }
  vcSend({ type: "mic-toggle", micOn: vcState.micOn });
  toast(i18n.lang === "fa" ? (vcState.micOn ? "میکروفون روشن شد" : "میکروفون خاموش شد") : (vcState.micOn ? "Microphone on" : "Microphone muted"));
}

async function vcCopyInvite() {
  if (!vcState) return;
  const link = location.origin + "/?vcall=" + vcState.roomId;
  let ok = false;
  try { await navigator.clipboard.writeText(link); ok = true; } catch(e) {}
  if (!ok) {
    try {
      const ta = document.createElement("textarea");
      ta.value = link;
      ta.style.cssText = "position:fixed;top:0;left:0;opacity:0";
      document.body.appendChild(ta);
      ta.focus(); ta.select();
      ok = document.execCommand("copy");
      ta.remove();
    } catch(e) {}
  }
  toast(ok ? (i18n.lang === "fa" ? "لینک دعوت کپی شد؛ برای دوستتان بفرستید" : "Invite link copied") : link);
}

function vcPagehide() { try { vcSend({ type: "leave" }); } catch(e) {} }

function vcallCleanup() {
  if (!vcState) return;
  try { if (vcState.timer) clearInterval(vcState.timer); } catch(e) {}
  try { if (vcState.pingTimer) clearInterval(vcState.pingTimer); } catch(e) {}
  vcState.peers.forEach(function(peer) { try { peer.pc.close(); } catch(e) {} });
  vcState.peers.clear();
  if (vcState.localStream) vcState.localStream.getTracks().forEach(function(t) { try { t.stop(); } catch(e) {} });
  if (vcState.ws) { try { vcState.ws.close(1000, "bye"); } catch(e) {} }
  vcState = null;
}

function vcEnd(explicit) {
  if (!vcState || vcState.ended) return;
  vcState.ended = true;
  try { vcSend({ type: "leave" }); } catch(e) {}
  const started = !!vcState.startedAt;
  vcallCleanup();
  const el = document.getElementById("vcTimer");
  const st = document.getElementById("vcStatus");
  if (el) el.textContent = "00:00";
  if (st) st.textContent = i18n.lang === "fa" ? "تماس پایان یافت" : "Call ended";
  setTimeout(function() {
    navigate("home");
    if (explicit || started) toast(i18n.lang === "fa" ? "تماس پایان یافت" : "Call ended");
  }, 1600);
}

// ==================== Events & Init ====================
function attachEvents() {
  if (window.__deepLinked) return;
  const params = new URLSearchParams(location.search);
  // Voice call invite link: /?vcall=CODE (WEB ONLY - blocked on Android)
  let vcode = (params.get("vcall") || "").toUpperCase().split("-").join("").slice(0, 8);
  if (vcode && currentPage === "home") {
    window.__deepLinked = true;
    try { history.replaceState(null, "", "/"); } catch(e) {}
    if (isAndroidDevice()) {
      toast(i18n.lang === "fa" ? "موقتا در اندروید غیرفعال است" : "Temporarily disabled on Android");
    } else {
      navigate("vcall", { roomId: vcode, isHost: false });
    }
    return;
  }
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
  // Voice-call invite deep link (?vcall=CODE): handle HERE, before the first
  // render. The old render-time path (attachEvents) raced against the boot
  // sequence and some guests landed on the home page instead of the call.
  const vcDeep = (new URLSearchParams(location.search).get("vcall") || "").toUpperCase().split("-").join("").slice(0, 8);
  if (vcDeep) {
    window.__deepLinked = true;
    try { history.replaceState(null, "", "/"); } catch (e) {}
    if (isAndroidDevice()) {
      toast(i18n.lang === "fa" ? "موقتا در اندروید غیرفعال است" : "Temporarily disabled on Android");
    } else {
      navigate("vcall", { roomId: vcDeep, isHost: false });
      startPresence();
      return;
    }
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
    if (n % 3 === 0) { sampleQuality(); netSentryTick(); }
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
    // v3.32: guests (no account) are offered push too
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
    // v3.33: a browser we know nothing about (fresh storage) first syncs to
    // the newest id — old notifications never replay on load
    if (!bcLastId && r && r.latest) {
      bcLastId = r.latest;
      localStorage.setItem("ir_bc_last", String(r.latest));
      return;
    }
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
window.netQualityDialog = netQualityDialog;
window.netSetMode = netSetMode;
window.netToggleDataSaver = netToggleDataSaver;
window.netSentryForceVideo = netSentryForceVideo;
window.netSentryApply = netSentryApply;
window.netSentryReset = netSentryReset;
window.netSentryTick = netSentryTick;
</script>
</body>
</html>`;
}
