package ir.irovan.meet;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.SystemClock;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.util.Calendar;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Broadcast-ad receiver — delivery paths:
 *
 *   1. app open / meeting running -> hub WebSocket (UserHub DO) pushes
 *      instantly, the web layer calls AndroidIromeet.adNotify -> postAd.
 *      The poller does NOTHING in this state (zero extra radio).
 *   2. app closed -> this receiver polls
 *      https://irovanai.cv/api/broadcasts?after=<adLastId>&t=<token>
 *      and posts every new ad as a native notification (BigPictureStyle).
 *
 * v3.28 FAST DELIVERY (restores the v3.18 feel, per user request):
 *
 *   - app visible or meeting running : the hub WebSocket is the instant path,
 *     and the poller ALSO GETs every 2 min as a cheap safety net (panel
 *     pushes must never depend on a single channel)
 *   - screen ON, app closed          : fixed 90 s (stretching to 3 min only
 *     after 10 consecutive empty polls) — ads arrive within ~1.5 min
 *   - screen OFF                     : fixed 15 min (no more 30/60 min
 *     stretching, no quiet-hours clamp — v3.19's ultra-frugal schedule made
 *     notifications effectively never arrive)
 *   - Doze: GET is skipped (network is restricted there); missed ads are
 *     caught up on the first normal tick
 *   - offline: GET is skipped and the next tick books 5 min (not 90 s)
 *
 * v3.29 RELIABILITY FIXES (three real bugs found by remote audit):
 *
 *   1. DEAD SCREEN-OFF CHAIN: v3.18-v3.28 booked screen-on ticks as a
 *      NON-wakeup alarm (ELAPSED_REALTIME). If the screen went OFF between
 *      two ticks, that pending alarm could never fire during sleep, so the
 *      documented "15 min WAKEUP" tier was unreachable dead code — no poll
 *      at all while the screen was off. Fix: every tick is now a WAKEUP
 *      alarm. While the screen is on the device is awake anyway (zero extra
 *      cost); when it turns off the next tick fires once and re-books the
 *      15 min WAKEUP chain — the documented behaviour finally becomes real.
 *      Battery cost: one extra CPU wake per screen-off transition.
 *   2. SILENT CONSUMPTION: createChannels() only ran in MainActivity, so a
 *      poll that woke a fresh process with no channel yet could advance
 *      adLastId while notify() failed — the ad was consumed and never
 *      shown. Fix: postAd() now ensures the channel exists (idempotent),
 *      adLastId only advances AFTER a successful notify(), and a failed
 *      post stops the loop so the next poll retries the same id.
 *   3. NO CATCH-UP ON OPEN: the web layer skips bcCheckMissed on Android,
 *      and onResume only re-booked the alarm — missed ads waited for the
 *      next tick. Fix: MainActivity.onResume() now fires pollNow() so the
 *      missed ads are pulled the instant the app opens.
 *
 * Every fire reschedules itself, so the interval always matches the CURRENT
 * screen state — no SCREEN_ON/OFF receiver needed. Any delivered ad resets
 * the backoff to the fastest tier.
 *
 * Wiring (AndroidManifest.xml):
 *   <receiver android:name=".LivePollReceiver" android:exported="false"/>
 *
 * Dedup: the server only returns rows with id > adLastId; we store the
 * newest id in SharedPreferences ("adLastId") after every poll (including
 * web-only rows, so they are fetched exactly once). The web layer keeps its
 * own copy in localStorage, so no device ever sees an ad twice.
 */
public class LivePollReceiver extends BroadcastReceiver {

    private static final long T_FAST = 90 * 1000L;        // screen on (fixed)
    private static final long T_SLOW = 3 * 60 * 1000L;    // screen on, 10+ empty polls
    private static final long T_OFF = 15 * 60 * 1000L;    // screen off (fixed)
    private static final long T_FG = 2 * 60 * 1000L;      // app open: fallback poll
    private static final long T_NO_NET = 5 * 60 * 1000L;  // offline retry
    private static final int REQ_CODE = 707;
    private static final String BASE = MainActivity.URL_HOME; // https://irovanai.cv

    /** consecutive polls with nothing new — drives the backoff */
    private static int emptyStreak = 0;
    /** screen state at the previous schedule; a change resets the backoff */
    private static boolean lastScreenOn = true;

    @Override
    public void onReceive(Context ctx, Intent intent) {
        // self-heal: always book the next tick first (interval follows the
        // CURRENT screen state — this is what makes the schedule adaptive)
        scheduleNext(ctx);

        // The hub WebSocket is the instant path while the app is open, but
        // the GET still runs as a cheap safety net (device awake, radio up) —
        // panel pushes must never depend on a single channel.

        // Doze: network is restricted, the GET would fail and just burn
        // battery; missed ads are caught up on the first normal tick
        android.os.PowerManager pm =
                (android.os.PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
        if (pm != null && android.os.Build.VERSION.SDK_INT >= 23 && pm.isDeviceIdleMode())
            return;

        if (!isOnline(ctx)) {
            // no network — don't hammer; retry in 5 min (v3.29: still a
            // WAKEUP alarm so the chain never dies)
            scheduleNextIn(ctx, T_NO_NET, true);
            return;
        }

        // keep the process alive for the short HTTP call (no wakelock —
        // receivers already get a short execution window; 6 s timeouts fit)
        final PendingResult pr = goAsync();
        final Context c = ctx.getApplicationContext();
        new Thread(new Runnable() { public void run() {
            boolean got = false;
            try { got = pollAndNotify(c); } catch (Exception e) {}
            finally {
                emptyStreak = got ? 0 : emptyStreak + 1;
                try { pr.finish(); } catch (Exception e) {}
            }
        }}).start();
    }

    /** true when the app UI is visible OR a meeting is running in the WebView. */
    private static boolean appBusy() {
        return MainActivity.appFg || MainActivity.inMeeting;
    }

    /** Book ONE next poll; the interval adapts to the current state. */
    public static void scheduleNext(Context ctx) {
        try {
            android.os.PowerManager pm =
                    (android.os.PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
            boolean screenOn = pm != null && pm.isInteractive();

            long interval;
            // v3.29: WAKEUP for every tier. A non-wakeup screen-on alarm could
            // never fire after the screen went off — it silently froze the
            // whole chain during sleep (see header, bug 1). The device is
            // awake while the screen is on, so a wakeup alarm costs nothing
            // there; when the screen turns off the next tick re-books the
            // 15 min WAKEUP tier and the chain survives.
            boolean wakeup = true;
            if (appBusy()) {
                // app open: the hub socket is the instant path, this is only
                // a cheap safety net (device is awake, radio already up)
                interval = T_FG;
            } else if (screenOn != lastScreenOn) {
                // screen state changed — back to the fastest tier
                emptyStreak = 0;
                lastScreenOn = screenOn;
                interval = screenOn ? T_FAST : T_OFF;
            } else if (screenOn) {
                interval = emptyStreak >= 10 ? T_SLOW : T_FAST;
            } else {
                interval = T_OFF;
            }
            scheduleNextIn(ctx, interval, wakeup);
        } catch (Exception e) {
            scheduleNextIn(ctx, T_OFF, true); // safe fallback
        }
    }

    private static void scheduleNextIn(Context ctx, long interval, boolean wakeup) {
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            PendingIntent pi = PendingIntent.getBroadcast(ctx, REQ_CODE,
                    new Intent(ctx, LivePollReceiver.class),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            // setAndAllowWhileIdle: no special alarm permission, fires even in
            // Doze (rate-limited to 1 per 9 min per app in idle — our ticks
            // are 15-60 min there, far above it)
            am.setAndAllowWhileIdle(wakeup ? AlarmManager.ELAPSED_REALTIME_WAKEUP
                                           : AlarmManager.ELAPSED_REALTIME,
                    SystemClock.elapsedRealtime() + interval, pi);
        } catch (Exception e) {
            // extreme fallback: old-style inexact repeating (always WAKEUP)
            try {
                AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
                PendingIntent pi = PendingIntent.getBroadcast(ctx, REQ_CODE,
                        new Intent(ctx, LivePollReceiver.class),
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                am.setInexactRepeating(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        SystemClock.elapsedRealtime() + T_OFF, T_OFF, pi);
            } catch (Exception e2) {}
        }
    }

    /** Fire ONE poll right now (boot / app open) + book the next tick. */
    public static void pollNow(final Context ctx) {
        scheduleNext(ctx);
        try {
            final Context c = ctx.getApplicationContext();
            new Thread(new Runnable() { public void run() {
                boolean got = false;
                try { got = pollAndNotify(c); } catch (Exception e) {}
                finally { emptyStreak = got ? 0 : emptyStreak + 1; }
            }}).start();
        } catch (Exception e) {}
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getSharedPreferences("iromeet", Context.MODE_PRIVATE);
    }

    /**
     * v3.29 (bug 2): make sure the ir_msg channel exists before any notify.
     * createChannels() used to run only in MainActivity.onCreate — a poll or
     * hub push that woke a fresh process (after data clear / before the first
     * app open) notified into a nonexistent channel: the notification was
     * silently dropped while adLastId still advanced. Idempotent + cheap.
     */
    static void ensureChannels(Context ctx) {
        if (android.os.Build.VERSION.SDK_INT < 26) return;
        try {
            NotificationManager nm =
                    (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null && nm.getNotificationChannel(MainActivity.CH_MSG) == null) {
                nm.createNotificationChannel(new android.app.NotificationChannel(
                        MainActivity.CH_MSG, "پیام‌ها", NotificationManager.IMPORTANCE_DEFAULT));
            }
        } catch (Exception e) {}
    }

    private static boolean isOnline(Context ctx) {
        try {
            ConnectivityManager cm =
                    (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return false;
            android.net.Network n = cm.getActiveNetwork();
            NetworkCapabilities cap = n != null ? cm.getNetworkCapabilities(n) : null;
            return cap != null && cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        } catch (Exception e) { return false; }
    }

    /** @return true if at least one NEW broadcast row was processed. */
    private static boolean pollAndNotify(Context ctx) {
        SharedPreferences sp = prefs(ctx);
        String token = sp.getString("token", "");
        // v3.32: guests (no account) poll too — /api/broadcasts is a public
        // read now, so logged-out devices still receive ads (and the same
        // per-device adLastId dedup applies)
        int lastId = sp.getInt("adLastId", 0);
        // v3.33: FIRST POLL EVER on this device (fresh install / reinstall /
        // cleared data) — sync silently to the newest id, never replay history
        boolean fresh = lastId == 0;
        boolean got = false;

        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(BASE + "/api/broadcasts?after=" + lastId
                    + (fresh ? "&sync=1" : "")
                    + (token.length() == 0 ? ""
                        : "&t=" + URLEncoder.encode(token, "UTF-8"))).openConnection();
            c.setConnectTimeout(6000);
            c.setReadTimeout(6000);
            c.setUseCaches(false);
            c.setRequestProperty("Connection", "close"); // no lingering sockets
            int code = c.getResponseCode();
            if (code != 200) {
                // v3.31: 401/403 = the stored in-app session died (sessions
                // used to expire after exactly 7 days — pre-v3.31 server).
                // The socket gets the same 401 and the app goes permanently
                // deaf while the web keeps working (fresh cookie). Tell the
                // user ONCE per day why notifications stopped.
                if (code == 401 || code == 403) maybeAuthWarn(ctx);
                return false;
            }

            BufferedReader r = new BufferedReader(
                    new InputStreamReader(c.getInputStream(), "UTF-8"));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = r.readLine()) != null) sb.append(line);
            r.close();

            // server returns the newest first (ORDER BY id DESC) — post them
            // OLDEST first so the adLastId dedup inside postAd (id must be
            // greater than the last shown id) lets every missed ad through
            // v3.33: `latest` = newest sent id on the server — a fresh device
            // jumps straight past ALL history after showing the (rare) ads
            // that are less than 10 minutes old
            JSONObject resp = new JSONObject(sb.toString());
            int latest = resp.optInt("latest", 0);
            JSONArray items = resp.optJSONArray("items");
            if (items == null || items.length() == 0) {
                if (fresh && latest > 0) sp.edit().putInt("adLastId", latest).apply();
                return false;
            }

            // v3.29 (bug 2): adLastId only advances to ids that were truly
            // CONSUMED — either posted as a notification (postAd returned
            // true) or skipped as web-only. A failed post stops the loop, so
            // the next poll fetches the same id again instead of silently
            // swallowing it.
            int consumed = lastId;
            for (int i = items.length() - 1; i >= 0; i--) {
                JSONObject it = items.optJSONObject(i);
                if (it == null) continue;
                int id = it.optInt("id", 0);
                if (id <= consumed) continue;

                // audience filter: the app is Android — skip web-only ads
                String targets = it.optString("targets", "all");
                if (!("all".equals(targets) || "android".equals(targets))) {
                    consumed = id; // not for this platform — consumed silently
                    continue;
                }

                String title = it.optString("title", "iromeet");
                String body = it.optString("body", "");
                String image = it.optString("image", "");
                String url = it.optString("url", "");

                Bitmap bmp = null;
                try {
                    if (image != null && image.startsWith("https://")) bmp = fetchBitmap(image);
                } catch (Exception e) {}
                if (postAd(ctx, id, title, body, url, bmp)) {
                    consumed = id; // posted (or already shown before) — safe to advance
                    got = true;
                } else {
                    break; // post failed — retry the SAME id on the next poll
                }
            }
            // v3.33: a brand-new install must NEVER replay the whole history —
            // after processing the genuinely-new ads (< 10 min old) jump the
            // offset past every older broadcast
            if (fresh && latest > consumed) consumed = latest;
            if (consumed > lastId) {
                sp.edit().putInt("adLastId", consumed).apply();
                got = true;
            }
            return got;
        } catch (Exception e) {
            return false;
        } finally {
            if (c != null) try { c.disconnect(); } catch (Exception e) {}
        }
    }

    /**
     * Global "already shown" guard — the ad can arrive from THREE paths at
     * nearly the same moment (native hub socket, WebView hub socket, offline
     * poll). One memory: every shown id lands here AND raises adLastId, and
     * anything not greater than adLastId (or already in the set) is dropped.
     */
    private static final java.util.LinkedHashSet<Integer> SHOWN_IDS =
            new java.util.LinkedHashSet<Integer>();

    /**
     * Fetch the ad image over HTTPS and decode it small for BigPictureStyle.
     * Two-pass decode (bounds first, then inSampleSize) — a 4000px photo
     * decodes ~16x cheaper on CPU and RAM. Some image hosts (e.g.
     * cdn.imgurl.ir) serve an INCOMPLETE TLS chain — the leaf without the
     * intermediate CA. Desktop browsers fetch the missing certificate
     * automatically, Android never does, so the first attempt can fail with
     * an SSL error. We retry once with a permissive check (image fetch only —
     * no cookies, no credentials, admin-supplied URL).
     */
    public static Bitmap fetchBitmap(String src) {
        if (src == null || !src.startsWith("http")) return null;
        Bitmap b = tryFetch(src, false);
        if (b == null) b = tryFetch(src, true);
        if (b == null) return null;
        int w = b.getWidth(), h = b.getHeight();
        if (w > 1024) {
            int nh = Math.max(1, (int) ((long) h * 1024L / w));
            b = Bitmap.createScaledBitmap(b, 1024, nh, true);
        }
        return b;
    }

    private static HttpURLConnection openImage(String src) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(src).openConnection();
        c.setConnectTimeout(6000);
        c.setReadTimeout(6000);
        c.setUseCaches(false);
        c.setRequestProperty("Connection", "close");
        c.setRequestProperty("User-Agent",
                "Mozilla/5.0 (Linux; Android) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36");
        return c;
    }

    private static Bitmap tryFetch(String src, boolean insecure) {
        HttpURLConnection c = null;
        try {
            c = openImage(src);
            if (insecure && c instanceof javax.net.ssl.HttpsURLConnection) {
                javax.net.ssl.HttpsURLConnection h = (javax.net.ssl.HttpsURLConnection) c;
                javax.net.ssl.TrustManager[] tm = new javax.net.ssl.TrustManager[]{
                    new javax.net.ssl.X509TrustManager() {
                        public void checkClientTrusted(java.security.cert.X509Certificate[] ch, String a) {}
                        public void checkServerTrusted(java.security.cert.X509Certificate[] ch, String a) {}
                        public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                            return new java.security.cert.X509Certificate[0];
                        }
                    }};
                javax.net.ssl.SSLContext sc = javax.net.ssl.SSLContext.getInstance("TLS");
                sc.init(null, tm, new java.security.SecureRandom());
                h.setSSLSocketFactory(sc.getSocketFactory());
                h.setHostnameVerifier(new javax.net.ssl.HostnameVerifier() {
                    public boolean verify(String hn, javax.net.ssl.SSLSession ss) { return true; }
                });
            }
            if (c.getResponseCode() != 200) return null;
            InputStream in = c.getInputStream();
            try {
                // pass 1: bounds only (no pixels)
                BitmapFactory.Options o = new BitmapFactory.Options();
                o.inJustDecodeBounds = true;
                BitmapFactory.decodeStream(in, null, o);
                if (o.outWidth <= 0 || o.outHeight <= 0) return null;
                // pass 2: decode at ~1/4 resolution (display max is 1024 px)
                BitmapFactory.Options o2 = new BitmapFactory.Options();
                o2.inSampleSize = sampleFor(o.outWidth, o.outHeight, 1024);
                in.close();
                c.disconnect();
                HttpURLConnection c2 = openImage(src);
                if (insecure && c2 instanceof javax.net.ssl.HttpsURLConnection) {
                    javax.net.ssl.HttpsURLConnection h2 = (javax.net.ssl.HttpsURLConnection) c2;
                    javax.net.ssl.TrustManager[] tm = new javax.net.ssl.TrustManager[]{
                        new javax.net.ssl.X509TrustManager() {
                            public void checkClientTrusted(java.security.cert.X509Certificate[] ch, String a) {}
                            public void checkServerTrusted(java.security.cert.X509Certificate[] ch, String a) {}
                            public java.security.cert.X509Certificate[] getAcceptedIssuers() {
                                return new java.security.cert.X509Certificate[0];
                            }
                        }};
                    javax.net.ssl.SSLContext sc2 = javax.net.ssl.SSLContext.getInstance("TLS");
                    sc2.init(null, tm, new java.security.SecureRandom());
                    h2.setSSLSocketFactory(sc2.getSocketFactory());
                    h2.setHostnameVerifier(new javax.net.ssl.HostnameVerifier() {
                        public boolean verify(String hn, javax.net.ssl.SSLSession ss) { return true; }
                    });
                }
                if (c2.getResponseCode() != 200) return null;
                InputStream in2 = c2.getInputStream();
                Bitmap b = BitmapFactory.decodeStream(in2, null, o2);
                in2.close();
                return b;
            } finally {
                try { in.close(); } catch (Exception e) {}
            }
        } catch (Exception e) {
            return null;
        } finally {
            if (c != null) try { c.disconnect(); } catch (Exception e) {}
        }
    }

    private static int sampleFor(int w, int h, int max) {
        int s = 1;
        while (w / (s * 2) >= max || h / (s * 2) >= max) s *= 2;
        return s;
    }

    /** Square center-crop for setLargeIcon — the image stays visible even when
     * the notification is collapsed (BigPicture only shows when expanded). */
    private static Bitmap squareIcon(Bitmap src, int size) {
        try {
            int w = src.getWidth(), h = src.getHeight();
            int m = Math.min(w, h);
            Bitmap c = Bitmap.createBitmap(src, (w - m) / 2, (h - m) / 2, m, m);
            return Bitmap.createScaledBitmap(c, size, size, true);
        } catch (Exception e) {
            return src;
        }
    }

    /**
     * Native ad notification — the same style for the instant (WebSocket) path
     * and the offline (poll) path: big picture when we have the image, big text
     * otherwise, vibration, tap opens the link inside the app.
     *
     * v3.29 (bug 2): returns TRUE when the ad is consumed (posted, or already
     * shown earlier), FALSE when the notification could NOT be delivered —
     * in that case adLastId is NOT advanced, so the poll retries the same id.
     * The channel is ensured before notify (createChannels used to run only
     * in MainActivity, so a fresh-process poll could silently drop ads).
     */
    /** v3.31: one-per-day notification when the in-app session expired. */
    private static void maybeAuthWarn(Context ctx) {
        try {
            SharedPreferences sp = prefs(ctx);
            long now = System.currentTimeMillis();
            if (now - sp.getLong("authWarnAt", 0) < 24L * 3600 * 1000) return;
            sp.edit().putLong("authWarnAt", now).apply();
            ensureChannels(ctx);
            Intent open = new Intent(ctx, MainActivity.class);
            open.putExtra(MainActivity.EXTRA_URL, MainActivity.URL_HOME + "/login");
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pi = PendingIntent.getActivity(ctx, 424242, open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification.Builder b = MainActivity.nb(ctx, MainActivity.CH_MSG)
                    .setSmallIcon(R.mipmap.ic_launcher)
                    .setContentTitle("اعلان‌های iromeet قطع شده")
                    .setContentText("برای ادامه دریافت اعلان‌ها، iromeet را باز کنید و وارد حساب شوید")
                    .setContentIntent(pi)
                    .setAutoCancel(true);
            ((NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE))
                    .notify(987001, b.build());
        } catch (Exception e) {}
    }

    public static boolean postAd(Context ctx, int id, String title, String body,
                                 String url, Bitmap bmp) {
        boolean added = false;
        try {
            SharedPreferences sp = prefs(ctx);
            if (id > 0) {
                synchronized (SHOWN_IDS) {
                    int last = sp.getInt("adLastId", 0);
                    if (id <= last || SHOWN_IDS.contains(id)) return true; // consumed before
                    SHOWN_IDS.add(id);
                    added = true;
                    while (SHOWN_IDS.size() > 50) {
                        java.util.Iterator<Integer> it = SHOWN_IDS.iterator();
                        if (it == null || !it.hasNext()) break;
                        it.next(); it.remove();
                    }
                }
            }
            ensureChannels(ctx);
            String link = (url == null || url.length() == 0) ? BASE : url;
            if (link.startsWith("/")) link = BASE + link; // relative SPA route
            Intent open = new Intent(ctx, MainActivity.class);
            open.putExtra(MainActivity.EXTRA_URL, link);
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pi = PendingIntent.getActivity(ctx,
                    (String.valueOf(link).hashCode() & 0x7fffffff), open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

            Notification.Builder b = MainActivity.nb(ctx, MainActivity.CH_MSG)
                    .setSmallIcon(R.mipmap.ic_launcher)
                    .setContentTitle(title == null || title.length() == 0 ? "iromeet" : title)
                    .setContentText(body == null ? "" : body)
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setVibrate(new long[]{400, 200, 400, 200, 400});
            if (bmp != null) {
                // large icon = the ad image itself, so even the COLLAPSED
                // notification shows the picture (right-hand side); the full
                // BigPicture appears when the user expands it
                b.setLargeIcon(squareIcon(bmp, 256));
                b.setStyle(new Notification.BigPictureStyle()
                        .bigPicture(bmp)
                        .setBigContentTitle(title == null || title.length() == 0 ? "iromeet" : title)
                        .setSummaryText(body == null ? "" : body)
                        .bigLargeIcon((android.graphics.Bitmap) null));
            } else if (body != null && body.length() > 40) {
                b.setStyle(new Notification.BigTextStyle().bigText(body));
            }
            ((NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE))
                    .notify(id != 0 ? id : (int) (System.currentTimeMillis() % 100000), b.build());
            // v3.29: adLastId advances ONLY after a successful notify — an id
            // whose notification failed is retried by the next poll
            if (id > 0) sp.edit().putInt("adLastId", id).apply();
            return true;
        } catch (Exception e) {
            if (added) {
                synchronized (SHOWN_IDS) { SHOWN_IDS.remove(Integer.valueOf(id)); }
            }
            return false;
        }
    }
}
