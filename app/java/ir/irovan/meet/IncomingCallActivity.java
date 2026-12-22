package ir.irovan.meet;

import android.app.Activity;
import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.media.AudioAttributes;
import android.media.MediaPlayer;
import android.media.RingtoneManager;
import android.telecom.Connection;
import android.telecom.DisconnectCause;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

public class IncomingCallActivity extends Activity {

    static final int RING_NOTIF_ID = 20;
    static IncomingCallActivity inst;
    static String curUrl;

    MediaPlayer player;
    Vibrator vib;
    final Handler h = new Handler();
    Runnable timeout;
    String name, url;
    boolean ended = false;

    // ---------- entry point from the JS bridge ----------
    public static void ring(Context c, String who, String u) {
        curUrl = u;
        // full-screen-intent notification: shows if the activity cannot be launched
        try {
            Intent act = new Intent(c, IncomingCallActivity.class)
                    .putExtra("name", who).putExtra("url", u)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent full = PendingIntent.getActivity(c, 21, act,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

            Intent accept = new Intent(c, MainActivity.class)
                    .putExtra(MainActivity.EXTRA_URL, u)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pa = PendingIntent.getActivity(c, 22, accept,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

            Intent decline = new Intent(c, IncomingCallActivity.class)
                    .putExtra("action", "decline")
                    .putExtra("name", who).putExtra("url", u)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            PendingIntent pd = PendingIntent.getActivity(c, 23, decline,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

            Notification n = MainActivity.nb(c, MainActivity.CH_CALL)
                    .setSmallIcon(R.mipmap.ic_launcher)
                    .setContentTitle(who == null ? "تماس ورودی" : who)
                    .setContentText("تماس ورودی — iromeet")
                    .setFullScreenIntent(full, true)
                    .setContentIntent(pa)
                    .addAction(android.R.drawable.ic_menu_call, "پاسخ", pa)
                    .addAction(android.R.drawable.ic_menu_close_clear_cancel, "رد", pd)
                    .setCategory(Notification.CATEGORY_CALL)
                    .setOngoing(true)
                    .build();
            NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
            nm.notify(RING_NOTIF_ID, n);
            c.startActivity(act);
        } catch (Exception e) {}
    }

    public static void dismissRinging() {
        if (inst != null) inst.endCall(false, false);
    }

    // ---------- activity ----------
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        inst = this;
        setupWindow();
        handleIntent(getIntent());
    }

    void setupWindow() {
        Window w = getWindow();
        if (Build.VERSION.SDK_INT >= 27) {
            setShowWhenLocked(true);
            setTurnScreenOn(true);
        } else {
            w.addFlags(WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED
                    | WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON
                    | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        }
        w.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
    }

    // v3.36: a second incoming call while this one is still ringing — re-ring
    // with the new caller instead of silently dropping it
    @Override
    protected void onNewIntent(Intent it) {
        super.onNewIntent(it);
        setIntent(it);
        if (it == null) return;
        if ("decline".equals(it.getStringExtra("action"))) { endCall(true, false); return; }
        h.removeCallbacks(timeout);
        stopRing();
        cancelRingNotif();
        ended = false;
        handleIntent(it);
    }

    void handleIntent(Intent it) {
        name = it.getStringExtra("name");
        url = it.getStringExtra("url");
        String action = it.getStringExtra("action");
        if ("decline".equals(action)) { // came from the notification Decline button
            endCall(true, false);
            return;
        }
        if (name == null) name = "تماس ورودی";
        if (url == null) url = curUrl;
        if (url == null) { endCall(false, false); return; }
        curUrl = url;

        buildUi();
        startRing();
        timeout = new Runnable() { public void run() { endCall(true, true); } }; // 45s no answer -> missed
        h.postDelayed(timeout, 45000);
    }

    void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER_HORIZONTAL);
        root.setBackgroundColor(Color.parseColor("#0d0d0f"));
        root.setPadding(dp(24), dp(64), dp(24), dp(48));

        TextView brand = new TextView(this);
        brand.setText("iromeet");
        brand.setTextColor(Color.parseColor("#8fc9f6"));
        brand.setTextSize(16);
        brand.setTypeface(Typeface.DEFAULT_BOLD);
        brand.setLetterSpacing(0.2f);
        root.addView(brand);
        root.addView(space(dp(48)));

        // avatar circle with the first letter of the caller name
        ImageView avatar = new ImageView(this);
        avatar.setImageDrawable(new ColorDrawable(Color.TRANSPARENT));
        final String letter = name == null || name.isEmpty() ? "?" : name.substring(0, 1);
        avatar.setImageDrawable(new android.graphics.drawable.Drawable() {
            @Override public void draw(Canvas cv) {
                Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
                int s = Math.max(cv.getWidth(), Math.max(cv.getHeight(), 1));
                p.setColor(Color.parseColor("#23233a"));
                cv.drawCircle(s / 2f, s / 2f, s / 2f, p);
                p.setColor(Color.parseColor("#9bb6f2"));
                p.setTextSize(s * 0.42f);
                p.setTextAlign(Paint.Align.CENTER);
                Paint.FontMetrics fm = p.getFontMetrics();
                float off = (fm.ascent + fm.descent) / 2f;
                cv.drawText(letter, s / 2f, s / 2f - off, p);
            }
            @Override public void setAlpha(int a) {}
            @Override public void setColorFilter(android.graphics.ColorFilter cf) {}
            @Override public int getOpacity() { return android.graphics.PixelFormat.TRANSLUCENT; }
            @Override public int getIntrinsicWidth() { return dp(140); }
            @Override public int getIntrinsicHeight() { return dp(140); }
        });
        root.addView(avatar, new LinearLayout.LayoutParams(dp(140), dp(140), Gravity.CENTER));
        root.addView(space(dp(24)));

        TextView tvName = new TextView(this);
        tvName.setText(name);
        tvName.setTextColor(Color.WHITE);
        tvName.setTextSize(26);
        tvName.setTypeface(Typeface.DEFAULT_BOLD);
        tvName.setGravity(Gravity.CENTER);
        root.addView(tvName, new LinearLayout.LayoutParams(-2, -2, Gravity.CENTER));

        TextView sub = new TextView(this);
        sub.setText("تماس ورودی…");
        sub.setTextColor(Color.parseColor("#9bb6f2"));
        sub.setTextSize(15);
        sub.setGravity(Gravity.CENTER);
        root.addView(sub, new LinearLayout.LayoutParams(-2, -2, Gravity.CENTER));
        root.addView(space(dp(64)));

        // buttons row
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER);
        row.addView(makeBtn("#e5484d", "رد کردن", new View.OnClickListener() {
            public void onClick(View v) { endCall(true, false); }
        }), btnParams(dp(80)));
        root.addView(row, new LinearLayout.LayoutParams(-2, -2, Gravity.CENTER));
        root.addView(space(dp(24)));
        row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER);
        row.addView(makeBtn("#2fbf71", "پاسخ دادن", new View.OnClickListener() {
            public void onClick(View v) { accept(); }
        }), btnParams(dp(80)));
        root.addView(row, new LinearLayout.LayoutParams(-2, -2, Gravity.CENTER));

        setContentView(root);
    }

    LinearLayout.LayoutParams btnParams(int s) {
        return new LinearLayout.LayoutParams(s, s);
    }
    LinearLayout.LayoutParams btnParamsWide() {
        return new LinearLayout.LayoutParams(-2, dp(52));
    }
    View space(int h) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(1, h));
        return v;
    }
    int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    View makeBtn(String color, final String label, final View.OnClickListener onClick) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(Color.WHITE);
        b.setTextSize(15);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setAllCaps(false);
        b.setPadding(0, 0, 0, 0);
        android.graphics.drawable.GradientDrawable gd = new android.graphics.drawable.GradientDrawable();
        gd.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        gd.setColor(Color.parseColor(color));
        b.setBackground(gd);
        b.setOnClickListener(onClick);
        return b;
    }

    void startRing() {
        try {
            Uri uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
            if (uri == null) uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION);
            player = new MediaPlayer();
            player.setDataSource(this, uri);
            player.setAudioAttributes(new AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build());
            player.setLooping(true);
            player.prepare();
            player.start();
        } catch (Exception e) { player = null; }
        try {
            vib = (Vibrator) getSystemService(VIBRATOR_SERVICE);
            if (vib != null) {
                long[] pattern = {0, 600, 400, 600, 400};
                if (Build.VERSION.SDK_INT >= 26)
                    vib.vibrate(VibrationEffect.createWaveform(pattern, 1));
                else vib.vibrate(pattern, 1);
            }
        } catch (Exception e) { vib = null; }
    }

    void stopRing() {
        try { if (player != null) { player.stop(); player.release(); } } catch (Exception e) {}
        player = null;
        try { if (vib != null) vib.cancel(); } catch (Exception e) {}
        vib = null;
    }

    void cancelRingNotif() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            nm.cancel(RING_NOTIF_ID);
        } catch (Exception e) {}
    }

    void accept() {
        try { if (CallService.active != null) CallService.active.setActive(); } catch (Exception e) {}
        endCall(false, false);
        Intent i = new Intent(this, MainActivity.class)
                .putExtra(MainActivity.EXTRA_URL, url)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        startActivity(i);
    }

    // missed=true -> user declined / timeout -> show "missed call"
    void endCall(boolean missed, boolean byTimeout) {
        if (ended) return;
        ended = true;
        if (inst == this) inst = null;
        stopRing();
        cancelRingNotif();
        if (missed) {
            // close the telecom call so the system logs the entry with the caller name
            try { if (CallService.active != null) CallService.markEnded(byTimeout ? DisconnectCause.MISSED : DisconnectCause.REJECTED); } catch (Exception e) {}
            showMissed();
        }
        finish();
    }

    void showMissed() {
        try {
            Intent back = new Intent(this, MainActivity.class)
                    .putExtra(MainActivity.EXTRA_URL, url)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            PendingIntent pb = PendingIntent.getActivity(this, 24, back,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification n = MainActivity.nb(this, MainActivity.CH_MISSED)
                    .setSmallIcon(R.mipmap.ic_launcher)
                    .setContentTitle("تماس بی‌پاسخ")
                    .setContentText("۱ تماس بی‌پاسخ از " + name)
                    .addAction(android.R.drawable.ic_menu_call, "تماس مجدد", pb)
                    .setContentIntent(pb)
                    .setAutoCancel(true)
                    .build();
            NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
            nm.notify(25, n);
        } catch (Exception e) {}
    }

    @Override
    protected void onDestroy() {
        h.removeCallbacks(timeout);
        if (inst == this) inst = null;
        stopRing();
        super.onDestroy();
    }
}
