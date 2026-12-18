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
 * v3.19 ULTRA-LOW-BATTERY poll schedule (supersedes v3.18):
 *
 *   - app visible or meeting running : 10 min fallback tick, GET skipped
 *     entirely (the hub socket is the instant path)
 *   - screen ON                      : 90 s, stretching to 3 min (5 empty
 *     polls) and 5 min (10 empty polls) — the radio is already up, one tiny
 *     HTTPS GET costs almost nothing, ads arrive within ~1-5 min
 *   - screen OFF                     : 15 min, stretching to 30 min (2 empty)
 *     and 60 min (4 empty); quiet hours (00:00-07:00) never go below 30 min.
 *     1-4 radio wakes per hour instead of a permanent connection all night.
 *   - screen ON ticks use a NON-wakeup alarm (ELAPSED_REALTIME): the device
 *     is awake anyway, so we never ASK for a CPU/radio wake
 *   - Doze: GET is skipped (network is restricted there, it would fail and
 *     burn battery); missed ads are caught up on the first normal tick
 *   - offline: GET is skipped and the next tick books 5 min (not 90 s)
 *
 * Every fire reschedules itself, so the interval always matches the CURRENT
 * screen state — no SCREEN_ON/OFF receiver needed. Any delivered ad resets
 * the backoff to the fastest tier.
 *
 * Dedup: the server only returns rows with id > adLastId; we store the
 * newest id in SharedPreferences ("adLastId") after every poll (including
 * web-only rows, so they are fetched exactly once). The web layer keeps its
 * own copy in localStorage, so no device ever sees an ad twice.
 *
 * Wiring (AndroidManifest.xml):
 *   <receiver android:name=".LivePollReceiver" android:exported="false"/>
 */
public class LivePollReceiver extends BroadcastReceiver {

    private static final long T_FAST = 90 * 1000L;        // screen on, hot
    private static final long T_MID = 3 * 60 * 1000L;     // screen on, 5 empty
    private static final long T_SLOW = 5 * 60 * 1000L;    // screen on, 10 empty
    private static final long T_OFF = 15 * 60 * 1000L;    // screen off, hot
    private static final long T_OFF2 = 30 * 60 * 1000L;   // screen off, 2 empty / night
    private static final long T_OFF3 = 60 * 60 * 1000L;   // screen off, 4 empty
    private static final long T_FG = 10 * 60 * 1000L;     // app visible / meeting: fallback tick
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

        // app open or a meeting running? the hub WebSocket already delivers
        // ads instantly — do nothing (and save every byte of radio)
        if (appBusy()) return;

        // Doze: network is restricted, the GET would fail and just burn
        // battery; missed ads are caught up on the first normal tick
        android.os.PowerManager pm =
                (android.os.PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
        if (pm != null && android.os.Build.VERSION.SDK_INT >= 23 && pm.isDeviceIdleMode())
            return;

        if (!isOnline(ctx)) {
            // no network — don't hammer; retry in 5 min
            scheduleNextIn(ctx, T_NO_NET, false);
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
            boolean wakeup;
            if (appBusy()) {
                // the hub socket handles delivery — a slow self-heal tick is
                // all we need (and the GET is skipped on fire anyway)
                interval = T_FG;
                wakeup = false;
            } else if (screenOn != lastScreenOn) {
                // screen state changed — back to the fastest tier
                emptyStreak = 0;
                lastScreenOn = screenOn;
                if (screenOn) { interval = T_FAST; wakeup = false; }
                else { interval = nightQuiet() ? T_OFF2 : T_OFF; wakeup = true; }
            } else if (screenOn) {
                interval = emptyStreak >= 10 ? T_SLOW : emptyStreak >= 5 ? T_MID : T_FAST;
                wakeup = false; // device is awake already — never ask for a wake
            } else {
                interval = emptyStreak >= 4 ? T_OFF3
                        : emptyStreak >= 2 ? T_OFF2
                        : (nightQuiet() ? T_OFF2 : T_OFF);
                if (nightQuiet() && interval < T_OFF2) interval = T_OFF2;
                wakeup = true;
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
            // extreme fallback: old-style inexact repeating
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

    /** 00:00-07:59 local time — the user is (hopefully) asleep. */
    private static boolean nightQuiet() {
        try {
            int h = Calendar.getInstance().get(Calendar.HOUR_OF_DAY);
            return h < 7;
        } catch (Exception e) { return false; }
    }

    /** Fire ONE poll right now (boot / app open) + book the next tick. */
    public static void pollNow(final Context ctx) {
        scheduleNext(ctx);
        if (appBusy()) return; // the hub socket already shows ads instantly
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
        if (token.length() == 0) return false; // logged out — nothing to fetch
        int lastId = sp.getInt("adLastId", 0);
        boolean got = false;

        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(BASE + "/api/broadcasts?after=" + lastId
                    + "&t=" + URLEncoder.encode(token, "UTF-8")).openConnection();
            c.setConnectTimeout(6000);
            c.setReadTimeout(6000);
            c.setUseCaches(false);
            c.setRequestProperty("Connection", "close"); // no lingering sockets
            if (c.getResponseCode() != 200) return false;

            BufferedReader r = new BufferedReader(
                    new InputStreamReader(c.getInputStream(), "UTF-8"));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = r.readLine()) != null) sb.append(line);
            r.close();

            // server returns the newest first (ORDER BY id DESC) — post them
            // OLDEST first so the adLastId dedup inside postAd (id must be
            // greater than the last shown id) lets every missed ad through
            JSONArray items = new JSONObject(sb.toString()).optJSONArray("items");
            if (items == null || items.length() == 0) return false;
            int newest = lastId;
            for (int i = items.length() - 1; i >= 0; i--) {
                JSONObject it = items.optJSONObject(i);
                if (it == null) continue;
                int id = it.optInt("id", 0);
                if (id > newest) newest = id; // advance even for web-only rows

                // audience filter: the app is Android — skip web-only ads
                String targets = it.optString("targets", "all");
                if (!("all".equals(targets) || "android".equals(targets))) continue;

                got = true;
                String title = it.optString("title", "iromeet");
                String body = it.optString("body", "");
                String image = it.optString("image", "");
                String url = it.optString("url", "");

                Bitmap bmp = null;
                try {
                    if (image != null && image.startsWith("https://")) bmp = fetchBitmap(image);
                } catch (Exception e) {}
                postAd(ctx, id, title, body, url, bmp);
            }
            if (newest > lastId) {
                sp.edit().putInt("adLastId", newest).apply();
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
     */
    public static void postAd(Context ctx, int id, String title, String body,
                              String url, Bitmap bmp) {
        try {
            SharedPreferences sp = prefs(ctx);
            if (id > 0) {
                synchronized (SHOWN_IDS) {
                    int last = sp.getInt("adLastId", 0);
                    if (id <= last || SHOWN_IDS.contains(id)) return; // already shown on this device
                    SHOWN_IDS.add(id);
                    while (SHOWN_IDS.size() > 50) {
                        java.util.Iterator<Integer> it = SHOWN_IDS.iterator();
                        if (it == null || !it.hasNext()) break;
                        it.next(); it.remove();
                    }
                }
                sp.edit().putInt("adLastId", id).apply();
            }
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
        } catch (Exception e) {}
    }
}
