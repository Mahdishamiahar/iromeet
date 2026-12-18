package ir.irovan.meet;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;

import org.json.JSONObject;

/**
 * v3.30 — INSTANT broadcast delivery RESTORED (was removed in v3.18 for
 * battery reasons; the adaptive poll that replaced it proved too slow —
 * users want panel notifications the moment they are sent, like v3.13).
 *
 * v3.12 — INSTANT broadcast delivery for the APK, app open OR closed
 * (internet on). A persistent foreground service keeps one WebSocket open to
 * the server hub (wss://irovanai.cv/ws-hub/) around the clock — the same hub
 * the web app uses — so an ad sent from the admin panel arrives in a second,
 * as a native BigPicture notification.
 *
 *   foreground notification : silent, low-importance "iromeet is active"
 *   reconnect               : exponential backoff 3 s -> 60 s, reset after a
 *                             healthy (> 60 s) session
 *   dedup                   : LivePollReceiver.postAd skips ids already shown
 *                             (shared adLastId + in-memory set), so the hub
 *                             socket, the WebView socket and the 5-minute
 *                             poll never post the same ad twice
 *   started by              : MainActivity.onCreate, BootReceiver (boot),
 *                             START_STICKY (system restart after kill)
 *
 * The 5-minute poll (LivePollReceiver) stays as the Doze/net-off safety net.
 */
public class AdPushService extends Service {

    public static final String CH_SVC = "ir_svc2"; // new id in v3.13: channel names are frozen at creation, so the old suspicious-named channel is deleted below
    private static final int NOTIF_ID = 2001;

    public static volatile boolean running = false;
    /** v3.31: true while the hub socket is up — drives the status text. */
    public static volatile boolean connected = false;
    private Thread worker;
    private volatile WsClient ws;
    private volatile boolean fgShown = false; // persistent notification currently visible?
    /** v3.32: the token the CURRENT socket was opened with ("" = anonymous). */
    private volatile String curTok = "";
    private Handler watchdog;

    @Override
    public void onCreate() {
        super.onCreate();
        running = true;
        // NOTE: no startForeground here — whether this start needs a foreground
        // notification is decided in onStartCommand from the intent action, so
        // a plain startService (app open, v3.17) never flashes a notification.
        kickWorker();
        // v3.31 watchdog: if the app is NOT in use and the service is still a
        // plain background service (the onUserLeaveHint / screen-off "show"
        // was missed or blocked by an OEM), promote it to foreground within
        // 20 s — a background service is killed within minutes, a foreground
        // one (with its silent low-importance "iromeet" notification) keeps
        // the hub socket alive around the clock like v3.13 did.
        watchdog = new Handler(Looper.getMainLooper());
        watchdog.postDelayed(new Runnable() { public void run() {
            if (!running) return;
            if (!fgShown && (MainActivity.inst == null || !MainActivity.appFg)) {
                try { startForeground(NOTIF_ID, svcNotification()); fgShown = true; } catch (Exception e) {}
            }
            watchdog.postDelayed(this, 20000);
        }}, 20000);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        running = true;
        String act = intent != null ? intent.getAction() : null;
        // v3.17: "hide" = the app is open and in use — run as a plain
        // background service with NO persistent notification (the process is
        // alive anyway). Any other start (boot, START_STICKY restart,
        // LivePollReceiver self-heal, user left the app) calls startForeground:
        // there the notification is mandatory for Android to keep the 24/7
        // WebSocket alive.
        // v3.32: if the stored token changed since the socket was opened
        // (guest -> logged in), drop the current socket so the loop
        // reconnects with the real identity (still instantly, still ads-only)
        try {
            String tokNow = getSharedPreferences("iromeet", MODE_PRIVATE).getString("token", "");
            WsClient cur = ws;
            if (cur != null && !tokNow.equals(curTok)) try { cur.close(); } catch (Exception e) {}
        } catch (Exception e) {}
        if ("hide".equals(act)) {
            try { stopForeground(true); } catch (Exception e) {}
            fgShown = false;
        } else {
            startForeground(NOTIF_ID, svcNotification());
            fgShown = true;
        }
        kickWorker();
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        running = false;
        connected = false;
        if (watchdog != null) watchdog.removeCallbacksAndMessages(null);
        WsClient c = ws;
        if (c != null) try { c.close(); } catch (Exception e) {}
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) { return null; }

    private synchronized void kickWorker() {
        if (worker != null && worker.isAlive()) return;
        worker = new Thread(new Runnable() { public void run() { loop(); } }, "ad-push");
        worker.start();
    }

    private void loop() {
        long backoff = 3000;
        boolean anonFallback = false; // v3.32: stored token rejected (expired) — use the anon socket
        while (running) {
            String token = getSharedPreferences("iromeet", MODE_PRIVATE)
                    .getString("token", "");
            if (!token.equals(curTok)) anonFallback = false; // identity changed — try the token again
            curTok = token;
            long t0 = System.currentTimeMillis();
            try {
                // v3.32: guests WITHOUT an account get instant ads too — an
                // anonymous hub socket (?anon=1). Same for a device whose
                // stored token was rejected (expired): fall back to anon so
                // delivery stays instant instead of dying in a 401 loop.
                // After login the next onStartCommand sees the token change
                // and reconnects with the real identity.
                String url = MainActivity.URL_HOME.replace("https://", "wss://")
                        + ((token.length() == 0 || anonFallback)
                            ? "/ws-hub/?anon=1"
                            : "/ws-hub/?token=" + java.net.URLEncoder.encode(token, "UTF-8"));
                WsClient c = new WsClient(url, new WsClient.Listener() {
                    public void onMessage(String text) { handle(text); }
                    public void onClosed() {}
                });
                ws = c;
                connected = true;
                refreshSvcNotif();
                c.run(); // blocks until the socket closes
            } catch (Exception e) {
                anonFallback = String.valueOf(e.getMessage()).contains("401");
            }
            ws = null;
            connected = false;
            refreshSvcNotif();
            if (!running) return;
            // a connection that lived over a minute was healthy -> retry fast
            if (System.currentTimeMillis() - t0 > 60000) backoff = 3000;
            sleep(backoff);
            backoff = Math.min(backoff * 2, 60000);
        }
    }

    /** Hub message -> native ad notification (background thread is fine here). */
    private void handle(String text) {
        try {
            JSONObject m = new JSONObject(text);
            if (!"ad".equals(m.optString("type"))) return;
            String targets = m.optString("targets", "all");
            if (!("all".equals(targets) || "android".equals(targets))) return;
            int id = m.optInt("id", 0);
            String title = m.optString("title", "iromeet");
            String body = m.optString("body", "");
            String image = m.optString("image", "");
            String url = m.optString("url", "");
            Bitmap bmp = null;
            try {
                if (image.startsWith("https://")) bmp = LivePollReceiver.fetchBitmap(image);
            } catch (Exception e) {}
            // postAd dedups by id (adLastId + shown-set), fetches nothing twice,
            // and saves adLastId for the offline poll
            LivePollReceiver.postAd(this, id, title, body, url, bmp);
        } catch (Exception e) {}
    }

    private Notification svcNotification() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationManager nm = getSystemService(NotificationManager.class);
            try { nm.deleteNotificationChannel("ir_svc"); } catch (Exception e) {} // v3.12 leftover
            NotificationChannel ch = new NotificationChannel(CH_SVC,
                    "iromeet", NotificationManager.IMPORTANCE_MIN);
            ch.setDescription("سرویس اتصال دائمی برای دریافت اعلان‌های لحظه‌ای");
            ch.setShowBadge(false);
            ch.setSound(null, null);
            nm.createNotificationChannel(ch);
        }
        // deliberately bare: no Persian status text — just the app name, lowest
        // importance (bottom of the shade, silent, never on the lock screen)
        Notification.Builder b = MainActivity.nb(this, CH_SVC)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle("iromeet")
                // v3.31: one glance tells the user the instant channel is alive
                .setContentText(connected ? "اتصال لحظه‌ای فعال ✓" : "در حال اتصال…")
                .setOngoing(true)
                .setVisibility(Notification.VISIBILITY_SECRET);
        b.setPriority(Notification.PRIORITY_MIN);
        return b.build();
    }

    /** v3.31: re-post the persistent notification when the connection state flips. */
    private void refreshSvcNotif() {
        if (!fgShown) return;
        try { startForeground(NOTIF_ID, svcNotification()); } catch (Exception e) {}
    }

    private static void sleep(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException e) { }
    }
}
