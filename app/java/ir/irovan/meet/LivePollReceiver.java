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

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Broadcast-ad receiver — delivery paths:
 *
 *   1. app open     -> hub WebSocket (UserHub DO) pushes instantly, the web
 *                      layer calls AndroidIromeet.adNotify -> postAd here.
 *   2. app closed   -> this receiver polls
 *                      https://irovanai.cv/api/broadcasts?after=<adLastId>&t=<token>
 *                      on an ADAPTIVE schedule (v3.18) and posts every new ad
 *                      as a native notification with the big image
 *                      (BigPictureStyle), exactly like the instant path.
 *
 * v3.18 BATTERY FIX: the 24/7 AdPushService (persistent WebSocket) was
 * removed — it drained the battery and showed a permanent notification.
 * Instead the poll interval adapts to the screen state:
 *
 *   screen ON  -> every ~90 s  (device is already awake, network already up;
 *                               one tiny HTTPS GET costs almost nothing, ads
 *                               still arrive within about a minute)
 *   screen OFF -> every 15 min (4 radio wakes per hour instead of a
 *                               permanent radio connection all night)
 *
 * Each fire reschedules itself, so the interval always matches the CURRENT
 * screen state — no receiver for SCREEN_ON/OFF is needed.
 *
 * Dedup: the server only returns rows with id > adLastId; we store the newest
 * id in SharedPreferences ("adLastId") after every post. The web layer keeps
 * its own copy in localStorage, so no device ever sees an ad twice.
 *
 * Wiring (already in AndroidManifest.xml):
 *   <receiver android:name=".LivePollReceiver" android:exported="false"/>
 * and MainActivity.onCreate():  LivePollReceiver.pollNow(this);
 */
public class LivePollReceiver extends BroadcastReceiver {

    public static final long INTERVAL_ACTIVE = 90 * 1000L;   // screen on: ~90 s
    public static final long INTERVAL_IDLE = 15 * 60 * 1000L; // screen off: 15 min
    private static final int REQ_CODE = 707;
    private static final String BASE = MainActivity.URL_HOME; // https://irovanai.cv

    @Override
    public void onReceive(Context ctx, Intent intent) {
        // self-healing: always book the next tick (interval follows the
        // CURRENT screen state — this is what makes the schedule adaptive)
        scheduleNext(ctx);

        // if the app is open right now, the hub WebSocket already delivers
        // ads instantly — do not double-notify (and save the radio)
        if (MainActivity.inst != null) return;

        if (!isOnline(ctx)) return;

        // keep the process alive for the short HTTP call
        final PendingResult pr = goAsync();
        final Context c = ctx.getApplicationContext();
        new Thread(new Runnable() { public void run() {
            try { pollAndNotify(c); } catch (Exception e) {}
            finally { try { pr.finish(); } catch (Exception e) {} }
        }}).start();
    }

    /** Book ONE next poll; the interval adapts to the screen state. */
    public static void scheduleNext(Context ctx) {
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            long interval = INTERVAL_IDLE;
            try {
                android.os.PowerManager pm =
                        (android.os.PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
                if (pm != null && pm.isInteractive()) interval = INTERVAL_ACTIVE;
            } catch (Exception e) {}
            PendingIntent pi = PendingIntent.getBroadcast(ctx, REQ_CODE,
                    new Intent(ctx, LivePollReceiver.class),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            // setAndAllowWhileIdle: no special alarm permission, fires even in
            // Doze (rate-limited to 1 per 9 s per app — 90 s is far above it)
            am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    SystemClock.elapsedRealtime() + interval, pi);
        } catch (Exception e) {
            // extreme fallback: old-style inexact repeating
            try {
                AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
                PendingIntent pi = PendingIntent.getBroadcast(ctx, REQ_CODE,
                        new Intent(ctx, LivePollReceiver.class),
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                am.setInexactRepeating(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        SystemClock.elapsedRealtime() + INTERVAL_ACTIVE, INTERVAL_ACTIVE, pi);
            } catch (Exception e2) {}
        }
    }

    /** Fire ONE poll right now (app open / boot) + book the next tick. */
    public static void pollNow(final Context ctx) {
        scheduleNext(ctx);
        // app open? the WebView hub socket already shows ads instantly
        if (MainActivity.inst != null) return;
        try {
            final Context c = ctx.getApplicationContext();
            new Thread(new Runnable() { public void run() {
                try { pollAndNotify(c); } catch (Exception e) {}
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

    private static void pollAndNotify(Context ctx) {
        SharedPreferences sp = prefs(ctx);
        String token = sp.getString("token", "");
        if (token.length() == 0) return; // logged out — nothing to fetch
        int lastId = sp.getInt("adLastId", 0);

        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(BASE + "/api/broadcasts?after=" + lastId
                    + "&t=" + URLEncoder.encode(token, "UTF-8")).openConnection();
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            if (c.getResponseCode() != 200) return;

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
            if (items == null) return;
            int newest = lastId;
            for (int i = items.length() - 1; i >= 0; i--) {
                JSONObject it = items.optJSONObject(i);
                if (it == null) continue;
                int id = it.optInt("id", 0);
                // audience filter: the app is Android — skip web-only ads
                String targets = it.optString("targets", "all");
                if (!("all".equals(targets) || "android".equals(targets))) continue;

                String title = it.optString("title", "iromeet");
                String body = it.optString("body", "");
                String image = it.optString("image", "");
                String url = it.optString("url", "");

                Bitmap bmp = null;
                try {
                    if (image != null && image.startsWith("https://")) bmp = fetchBitmap(image);
                } catch (Exception e) {}
                notify(ctx, id, title, body, url, bmp);

                if (id > newest) newest = id;
            }
            if (newest > lastId) {
                sp.edit().putInt("adLastId", newest).apply();
            }
        } catch (Exception e) {
        } finally {
            if (c != null) try { c.disconnect(); } catch (Exception e) {}
        }
    }

    private static void notify(Context ctx, int id, String title, String text, String url, Bitmap bmp) {
        postAd(ctx, id, title, text, url, bmp);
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
     * Fetch the ad image over HTTPS and downscale it for BigPictureStyle.
     * Some image hosts (e.g. cdn.imgurl.ir) serve an INCOMPLETE TLS chain —
     * the leaf without the intermediate CA. Desktop browsers fetch the missing
     * certificate automatically, Android never does, so the first attempt can
     * fail with an SSL error. We retry once with a permissive check (image
     * fetch only — no cookies, no credentials, admin-supplied URL).
     */
    public static Bitmap fetchBitmap(String src) {
        if (src == null || !src.startsWith("http")) return null;
        Bitmap b = tryFetch(src);
        if (b == null) b = tryFetchInsecure(src);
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
        c.setConnectTimeout(8000);
        c.setReadTimeout(8000);
        c.setRequestProperty("User-Agent",
                "Mozilla/5.0 (Linux; Android) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36");
        return c;
    }

    private static Bitmap tryFetch(String src) {
        HttpURLConnection c = null;
        try {
            c = openImage(src);
            if (c.getResponseCode() != 200) return null;
            InputStream in = c.getInputStream();
            Bitmap b = BitmapFactory.decodeStream(in);
            in.close();
            return b;
        } catch (Exception e) {
            return null;
        } finally {
            if (c != null) try { c.disconnect(); } catch (Exception e) {}
        }
    }

    /** Retry image download without TLS chain/hostname verification. */
    private static Bitmap tryFetchInsecure(String src) {
        HttpURLConnection c = null;
        try {
            c = openImage(src);
            if (c instanceof javax.net.ssl.HttpsURLConnection) {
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
            Bitmap b = BitmapFactory.decodeStream(in);
            in.close();
            return b;
        } catch (Exception e) {
            return null;
        } finally {
            if (c != null) try { c.disconnect(); } catch (Exception e) {}
        }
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
