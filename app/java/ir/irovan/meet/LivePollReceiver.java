package ir.irovan.meet;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.NetworkCapabilities;
import android.os.SystemClock;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;

import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Offline live-notification poll (مسیر ۲: اینترنت روشن ولی برنامه بسته).
 *
 * Every 5 minutes (inexact alarm, zero battery cost when idle) this asks the
 * Worker for queued live events of the logged-in user and posts them as
 * notifications. ZERO external libraries — pure framework APIs, so it drops
 * straight into the aapt2/ecj/d8 build with no new AARs and no Google Play
 * services requirement.
 *
 * Wiring (2 lines):
 *   1. app/AndroidManifest.xml:
 *        <receiver android:name="ir.irovan.meet.LivePollReceiver" android:exported="false"/>
 *   2. MainActivity.onCreate():  LivePollReceiver.scheduleNext(this);
 *
 * The receiver reschedules itself on every fire, so one scheduleNext() call
 * is enough for the lifetime of the installation.
 */
public class LivePollReceiver extends BroadcastReceiver {

    public static final long INTERVAL = 5 * 60 * 1000L; // 5 minutes
    private static final int REQ_CODE = 707;

    @Override
    public void onReceive(Context ctx, Intent intent) {
        // self-healing: always book the next tick
        scheduleNext(ctx);

        // if the app is open right now, the hub WebSocket already delivers
        // events instantly — do not double-notify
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

    public static void scheduleNext(Context ctx) {
        try {
            AlarmManager am = (AlarmManager) ctx.getSystemService(Context.ALARM_SERVICE);
            if (am == null) return;
            PendingIntent pi = PendingIntent.getBroadcast(ctx, REQ_CODE,
                    new Intent(ctx, LivePollReceiver.class),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            // inexact repeating: no special alarm permission needed, system may
            // batch it a few minutes inside Doze — fine for invite notifications
            am.setInexactRepeating(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    SystemClock.elapsedRealtime() + INTERVAL, INTERVAL, pi);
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

    private static void pollAndNotify(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences("iromeet", Context.MODE_PRIVATE);
        String token = sp.getString("token", "");
        if (token.length() == 0) return; // logged out — nothing to fetch

        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(
                    "https://irovan-meet.vipzexnet.workers.dev/api/live-pending?t="
                            + java.net.URLEncoder.encode(token, "UTF-8")).openConnection();
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            if (c.getResponseCode() != 200) return;

            BufferedReader r = new BufferedReader(
                    new InputStreamReader(c.getInputStream(), "UTF-8"));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = r.readLine()) != null) sb.append(line);
            r.close();

            JSONArray items = new JSONObject(sb.toString()).optJSONArray("items");
            if (items == null) return;
            for (int i = 0; i < items.length(); i++) {
                JSONObject it = items.optJSONObject(i);
                if (it == null) continue;
                notify(ctx,
                        it.optString("title", "iromeet"),
                        it.optString("body", ""),
                        it.optString("url", ""));
            }
        } catch (Exception e) {
        } finally {
            if (c != null) try { c.disconnect(); } catch (Exception e) {}
        }
    }

    private static void notify(Context ctx, String title, String text, String url) {
        try {
            Intent open = new Intent(ctx, MainActivity.class);
            open.putExtra(MainActivity.EXTRA_URL,
                    (url == null || url.length() == 0) ? MainActivity.URL_HOME : url);
            open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                    | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pi = PendingIntent.getActivity(ctx,
                    (String.valueOf(url).hashCode() & 0x7fffffff), open,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification n = MainActivity.nb(ctx, MainActivity.CH_MSG)
                    .setSmallIcon(R.mipmap.ic_launcher)
                    .setContentTitle(title)
                    .setContentText(text)
                    .setContentIntent(pi)
                    .setAutoCancel(true)
                    .setVibrate(new long[]{400, 200, 400, 200, 400})
                    .build();
            ((NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE))
                    .notify((int) (System.currentTimeMillis() % 100000), n);
        } catch (Exception e) {}
    }
}
