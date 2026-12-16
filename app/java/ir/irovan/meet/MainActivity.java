package ir.irovan.meet;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.DialogInterface;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.provider.CallLog;
import android.provider.Settings;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.telecom.Connection;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccount;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Toast;

import java.util.ArrayList;

public class MainActivity extends Activity {

    public static final String EXTRA_URL = "ir_url";
    public static final String CH_MEETING = "ir_meeting";
    public static final String CH_CALL = "ir_call";
    public static final String CH_MISSED = "ir_missed";
    public static final String CH_MSG = "ir_msg";
    public static final String URL_HOME = "https://irovanai.cv";
    public static final String IR_NUMBER = "4766338"; // dialable "iromeet" (T9) — telecom rejects text addresses

    static MainActivity inst;
    WebView web;
    final Handler ui = new Handler(Looper.getMainLooper());
    PhoneAccountHandle callHandle;

    public static boolean lastIncoming; // the meeting was opened by answering an incoming call
    static long logId = -1;             // _id of the call-log row written at meeting start
    static long logStart;               // meeting start timestamp (for duration)
    static int logType;                 // OUTGOING / INCOMING type of the current row
    static String logTitle;
    static boolean askedCallLog;
    long callLogReqAt; // to detect whether the OS actually showed the permission dialog
    static int callLogTries;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        inst = this;
        createChannels();
        registerTelecom();
        requestNeededPerms();

        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        web.setWebViewClient(new WebViewClient());
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(final PermissionRequest req) {
                ui.post(new Runnable() { public void run() {
                    ArrayList<String> ok = new ArrayList<String>();
                    for (String r : req.getResources()) {
                        if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(r)) {
                            if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) ok.add(r);
                        } else if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(r)) {
                            if (checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) ok.add(r);
                        } else {
                            ok.add(r);
                        }
                    }
                    if (!ok.isEmpty()) req.grant(ok.toArray(new String[0])); else req.deny();
                }});
            }
        });
        web.addJavascriptInterface(new Bridge(), "AndroidIromeet");
        setContentView(web);

        String url = getIntent() != null ? getIntent().getStringExtra(EXTRA_URL) : null;
        web.loadUrl(url != null && url.startsWith("http") ? url : URL_HOME);
    }

    @Override
    protected void onNewIntent(Intent it) {
        super.onNewIntent(it);
        if (it == null) return;
        String url = it.getStringExtra(EXTRA_URL);
        if (url != null && url.startsWith("http")) {
            IncomingCallActivity.dismissRinging();
            web.loadUrl(url);
        }
    }

    @Override
    public void onBackPressed() {
        if (web != null && web.canGoBack()) web.goBack();
        else moveTaskToBack(true); // keep the meeting process alive in background
    }

    @Override
    protected void onDestroy() {
        inst = null;
        super.onDestroy();
    }

    void registerTelecom() {
        if (Build.VERSION.SDK_INT < 26) { callHandle = null; return; }
        try {
            TelecomManager tm = getSystemService(TelecomManager.class);
            callHandle = new PhoneAccountHandle(new ComponentName(this, CallService.class), "iromeet");
            // label = what the dialer shows as the SUBTITLE of our call-log
            // entries (Google Meet shows "Meet video call" exactly like this)
            PhoneAccount pa = new PhoneAccount.Builder(callHandle, "iromeet video call")
                    .setCapabilities(PhoneAccount.CAPABILITY_SELF_MANAGED | PhoneAccount.CAPABILITY_SUPPORTS_VIDEO_CALLING)
                    .setIcon(android.graphics.drawable.Icon.createWithResource(this, R.mipmap.ic_launcher))
                    .setShortDescription("iromeet video call")
                    .build();
            tm.registerPhoneAccount(pa);
        } catch (Exception e) { callHandle = null; }
    }

    void requestNeededPerms() {
        String[] want = new String[]{ Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO };
        ArrayList<String> need = new ArrayList<String>();
        for (String p : want) if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) need.add(p);
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
            need.add("android.permission.POST_NOTIFICATIONS");
        }
        if (!need.isEmpty()) requestPermissions(need.toArray(new String[0]), 1);

        // call-log permission (needed so meeting entries can be written into Recents)
        requestCallLogPerm();
    }

    // ask for the Call logs permission through the normal in-app dialog.
    // on some Android versions the dialog is not shown for this permission and
    // the request is denied instantly — then we fall back to the Settings screen
    void requestCallLogPerm() {
        ArrayList<String> cl = new ArrayList<String>();
        if (checkSelfPermission(Manifest.permission.READ_CALL_LOG) != PackageManager.PERMISSION_GRANTED) cl.add(Manifest.permission.READ_CALL_LOG);
        if (checkSelfPermission(Manifest.permission.WRITE_CALL_LOG) != PackageManager.PERMISSION_GRANTED) cl.add(Manifest.permission.WRITE_CALL_LOG);
        if (cl.isEmpty()) return;
        callLogReqAt = android.os.SystemClock.elapsedRealtime();
        try { requestPermissions(cl.toArray(new String[0]), 2); }
        catch (Exception e) { showCallLogDialog(); }
    }

    // on Android 10+ a non-default-dialer app cannot get CALL_LOG permissions
    // through the dialog (it is auto-denied), so guide the user to Settings
    void showCallLogDialog() {
        if (askedCallLog || isFinishing()) return;
        askedCallLog = true;
        try {
            new AlertDialog.Builder(this)
                .setTitle("ثبت جلسه در تماس‌ها")
                .setMessage("برای اینکه اسم جلسه در لیست «تماس‌ها» گوشی ثبت شود، باید مجوز «تلفن / Phone» فعال باشد. در صفحه تنظیمات، مجوز Phone را روشن کنید.")
                .setPositiveButton("رفتن به تنظیمات", new DialogInterface.OnClickListener() {
                    public void onClick(DialogInterface d, int w) {
                        try {
                            startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                    Uri.fromParts("package", getPackageName(), null)));
                        } catch (Exception e) {}
                    }
                })
                .setNegativeButton("بی‌خیال", null)
                .show();
        } catch (Exception e) {}
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] res) {
        super.onRequestPermissionsResult(code, perms, res);
        if (code == 2) {
            boolean ok = res != null;
            for (int i = 0; ok && i < res.length; i++) if (res[i] != PackageManager.PERMISSION_GRANTED) ok = false;
            if (!ok) {
                // if the callback came back instantly the OS never showed its dialog
                // (restricted permission) -> the only way left is the Settings screen.
                // otherwise the user saw the in-app dialog and denied it — after two
                // tries stop nagging and offer the Settings screen instead
                boolean dialogShown = android.os.SystemClock.elapsedRealtime() - callLogReqAt > 200;
                callLogTries++;
                if (!dialogShown || callLogTries >= 3) {
                    showCallLogDialog();
                } else {
                    ui.post(new Runnable() { public void run() { requestCallLogPerm(); }});
                }
            }
        }
    }

    void createChannels() {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel(CH_CALL, "تماس‌ها", NotificationManager.IMPORTANCE_HIGH));
        nm.createNotificationChannel(new NotificationChannel(CH_MISSED, "تماس بی‌پاسخ", NotificationManager.IMPORTANCE_DEFAULT));
        nm.createNotificationChannel(new NotificationChannel(CH_MEETING, "جلسه فعال", NotificationManager.IMPORTANCE_LOW));
        nm.createNotificationChannel(new NotificationChannel(CH_MSG, "پیام‌ها", NotificationManager.IMPORTANCE_DEFAULT));
    }

    public static Notification.Builder nb(android.content.Context c, String ch) {
        if (Build.VERSION.SDK_INT >= 26) return new Notification.Builder(c, ch);
        return new Notification.Builder(c).setPriority(Notification.PRIORITY_HIGH);
    }

    class Bridge {

        @JavascriptInterface
        public boolean meetingStart(String title) {
            Intent i = new Intent(MainActivity.this, MeetingService.class);
            String t = title == null || title.length() == 0 ? "iromeet" : title;
            i.putExtra("title", t);
            try {
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(i); else startService(i);
            } catch (Exception e) {}
            // if this meeting was opened from a telecom call, mark the call ACTIVE
            try { if (CallService.active != null) CallService.active.setActive(); } catch (Exception e) {}
            // write the meeting straight into the phone call log (Recents).
            // Telecom self-managed calls are only logged when the default dialer
            // supports it (Samsung does not), so we insert the entry ourselves.
            // Samsung Recents displays the NUMBER column (it ignores CACHED_NAME
            // for third-party rows), so the meeting label goes into NUMBER itself
            logTitle = t;
            logStart = System.currentTimeMillis();
            int type = lastIncoming ? CallLog.Calls.INCOMING_TYPE : CallLog.Calls.OUTGOING_TYPE;
            lastIncoming = false;
            // the row title = meeting name with Persian digits, so it is NOT a
            // real phone number (no call/SMS buttons — exactly like Google Meet
            // entries). Our PhoneAccount (set inside CallLogger.insert) makes
            // the dialer show the iromeet app icon + "iromeet video call"
            String label = CallLogger.toNonDialable(t);
            String number = label;
            // telecom route (native call integration). NOTE: only for a plain
            // outgoing meeting — when this meeting was opened by answering an
            // incoming call, that telecom call is already active and opening
            // another one would double-log the entry. The telecom row the system
            // logs itself only shows "iromeet"; at meetingStop we delete that
            // system row and keep OUR row with the meeting name.
            logType = type;
            if (Build.VERSION.SDK_INT >= 26 && callHandle != null
                    && CallService.outgoing == null && CallService.active == null) {
                try {
                    TelecomManager tm = getSystemService(TelecomManager.class);
                    Bundle ex = new Bundle();
                    ex.putParcelable(TelecomManager.EXTRA_PHONE_ACCOUNT_HANDLE, callHandle);
                    ex.putString("ir_label", label);
                    tm.placeCall(Uri.fromParts("tel", IR_NUMBER, null), ex);
                } catch (Exception e) {}
            }
            logId = CallLogger.insert(MainActivity.this, number, label, type, logStart, 0);
            if (logId <= 0) {
                ui.post(new Runnable() { public void run() { requestCallLogPerm(); }});
            }
            return true;
        }

        @JavascriptInterface
        public void meetingStop() {
            // close any telecom call (incoming path) and write the final duration
            // of this meeting into the call-log row created at meeting start
            try { if (CallService.active != null || CallService.outgoing != null) CallService.markEnded(DisconnectCause.LOCAL); } catch (Exception e) {}
            long dur = logStart > 0 ? (System.currentTimeMillis() - logStart) / 1000 : 0;
            if (logId > 0) {
                CallLogger.updateDuration(MainActivity.this, logId, dur);
                // the row the SYSTEM logged through telecom shows only the account
                // label ("iromeet") in Recents — the meeting name is missing there.
                // Delete the system row and KEEP our own row, which carries the
                // meeting title (CACHED_NAME + mirrored contact), like Google Meet
                if (logStart > 0) {
                    CallLogger.deleteOtherRows(MainActivity.this, IR_NUMBER, logStart - 60000, logId);
                }
            } else if (logTitle != null && logStart > 0) {
                String label = CallLogger.toNonDialable(logTitle);
                CallLogger.insert(MainActivity.this, label, label,
                        CallLog.Calls.OUTGOING_TYPE, logStart, dur);
            }
            logId = -1; logTitle = null; logStart = 0;
            Intent i = new Intent(MainActivity.this, MeetingService.class);
            i.setAction(MeetingService.ACTION_STOP);
            try { startService(i); } catch (Exception e) {}
        }

        @JavascriptInterface
        public void incomingCall(final String name, final String url) {
            ui.post(new Runnable() { public void run() {
                boolean done = false;
                // route the call through the Android telecom system so it rings on
                // the native call screen and gets logged in the phone call log with the name
                if (Build.VERSION.SDK_INT >= 26 && callHandle != null) {
                    try {
                        TelecomManager tm = getSystemService(TelecomManager.class);
                        Bundle inner = new Bundle();
                        inner.putString("ir_name", name);
                        inner.putString("ir_url", url);
                        Bundle ex = new Bundle();
                        ex.putBundle("ir_extras", inner);
                        ex.putParcelable(TelecomManager.EXTRA_INCOMING_CALL_ADDRESS,
                                Uri.fromParts("tel", IR_NUMBER, null));
                        tm.addNewIncomingCall(callHandle, ex);
                        done = true;
                    } catch (Exception e) { done = false; }
                }
                if (!done) IncomingCallActivity.ring(MainActivity.this, name, url);
            }});
        }

        @JavascriptInterface
        public void messageNotify(final String name, final String text) {
            ui.post(new Runnable() { public void run() {
                try {
                    Intent open = new Intent(MainActivity.this, MainActivity.class);
                    open.putExtra(EXTRA_URL, URL_HOME);
                    PendingIntent pi = PendingIntent.getActivity(MainActivity.this, 31, open,
                            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                    Notification n = nb(MainActivity.this, CH_MSG)
                            .setSmallIcon(R.mipmap.ic_launcher)
                            .setContentTitle(name == null ? "پیام" : name)
                            .setContentText(text == null ? "" : text)
                            .setContentIntent(pi)
                            .setAutoCancel(true)
                            .build();
                    NotificationManager nm = getSystemService(NotificationManager.class);
                    nm.notify((int) (System.currentTimeMillis() % 100000), n);
                } catch (Exception e) {}
            }});
        }

        @JavascriptInterface
        public void cancelRinging() {
            ui.post(new Runnable() { public void run() {
                // only cancel if the call is still ringing (not answered yet)
                try {
                    if (CallService.active != null && CallService.active.getState() == Connection.STATE_RINGING) {
                        CallService.markEnded(DisconnectCause.CANCELED);
                    }
                } catch (Exception e) {}
                try { IncomingCallActivity.dismissRinging(); } catch (Exception e) {}
            }});
        }

        @JavascriptInterface
        public void openInApp(final String url) {
            ui.post(new Runnable() { public void run() {
                // load a link INSIDE the app instead of leaving iromeet
                try { web.loadUrl(url); } catch (Exception e) {
                    try { openExternal(url); } catch (Exception e2) {}
                }
            }});
        }

        @JavascriptInterface
        public void openExternal(final String url) {
            ui.post(new Runnable() { public void run() {
                // open a link in the system browser
                try {
                    Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    MainActivity.this.startActivity(i);
                } catch (Exception e) {
                    try { web.loadUrl(url); } catch (Exception e2) {}
                }
            }});
        }

        @JavascriptInterface
        public void toast(String t) {
            ui.post(new Runnable() { public void run() {
                Toast.makeText(MainActivity.this, t, Toast.LENGTH_SHORT).show();
            }});
        }
    }
}
