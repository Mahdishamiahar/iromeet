package ir.irovan.meet;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.ClipData;
import android.content.DialogInterface;
import android.content.ComponentName;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.provider.CallLog;
import android.provider.MediaStore;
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
import android.media.projection.MediaProjectionManager;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.ValueCallback;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.app.PictureInPictureParams;
import android.content.res.Configuration;
import android.util.Rational;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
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

    // offline support: cached pages keep working without internet, plus a
    // banner / card telling the user to turn the internet back on
    ConnectivityManager cm;
    FrameLayout root;
    LinearLayout offlineCard;
    LinearLayout offlineBar;
    LinearLayout loadFailCard;
    Runnable loadFailAuto;
    LinearLayout vpnBar;
    boolean offlineShown;
    boolean vpnShown;
    Runnable netTicker;
    boolean ticking;
    Runnable barHide; // auto-dismisses the small offline banner after a few seconds

    // Google sign-in: the OAuth page runs in the SYSTEM browser (Google blocks
    // OAuth inside WebViews). The server redirects back to irovan://auth?t=<token>,
    // we store the token here and inject it into the WebView once home has loaded.
    String pendingToken;
    boolean tokenInjected;

    // v3.37: "still loading" watchdog state + deferred first-run prompts. The
    // web app calls AndroidIromeet.appReady() right after its first render; if
    // that has not happened 15 s after a load started, the native recovery card
    // replaces the blank screen (store reviewers read an endless loader as a
    // broken app — this is what got v3.33 rejected on Cafe Bazaar).
    volatile boolean webReady;
    Runnable webWatchdog;
    int loadTries;
    boolean firstRunDone;
    boolean beaconSentReady, beaconSentTimeout;

    // File uploads from the WebView: <input type="file"> only works when the
    // WebChromeClient implements onShowFileChooser and the result is relayed
    // back from onActivityResult. Without this every upload button (avatar,
    // chat file, presentation file) silently does nothing in the app.
    ValueCallback<Uri[]> filePathCallback;
    Uri cameraTmpUri; // camera output file (UploadProvider content URI)
    static final int FILE_CHOOSER_CODE = 3001;

    // v3.15: native screen sharing (WebView has no getDisplayMedia)
    static final int SCREEN_PROJ_CODE = 3002;
    static int projResultCode;       // MediaProjection consent result
    static Intent projData;

    // v3.16: YouTube-style Picture-in-Picture — while the user is INSIDE a
    // meeting, leaving the app (Home button / swipe) keeps the meeting video
    // running in a small floating window over other apps.
    static volatile boolean inMeeting; // set by the web app via meetingStart/meetingStop
    // v3.19: true while THIS activity is resumed — LivePollReceiver skips its
    // GET while it is true (the hub socket delivers ads instantly) and only
    // keeps a slow 10-min self-heal tick alive.
    static volatile boolean appFg;

    // v3.30 (restored from v3.17): the instant-push service runs WITHOUT its
    // persistent "iromeet" notification while the app is open and in use; it
    // is promoted to a foreground service (notification appears) only when
    // the user actually leaves the app or the screen turns off.
    android.content.BroadcastReceiver screenOffR;

    /** Send an action to AdPushService ("show" / "hide" persistent notification). */
    void adPush(String action) {
        try {
            Intent i = new Intent(this, AdPushService.class);
            i.setAction(action);
            if (Build.VERSION.SDK_INT >= 26 && !("hide".equals(action)))
                startForegroundService(i); // foreground start from onPause-like moments
            else
                startService(i);
        } catch (Exception e) { // some OEMs block FGS starts — plain start as fallback
            try { startService(new Intent(this, AdPushService.class).setAction(action)); } catch (Exception e2) {}
        }
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        overridePendingTransition(0, 0); // no animation lag between screens
        inst = this;
        // no white flash on launch / page loads — dark background everywhere
        getWindow().setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(0xFF0F172A));
        try { createChannels(); } catch (Throwable t) {}
        registerTelecom();
        // v3.37: runtime permissions and the battery prompt now run AFTER the page
        // has rendered (onWebReady) — a fresh install sees the app first, not dialogs

        web = new WebView(this);
        WebSettings s = web.getSettings();
        // v3.37: identify the app to the server, which then serves the real page
        // directly (no protected loader) and knows the version for diagnostics
        try { s.setUserAgentString(s.getUserAgentString() + " IromeetApp/" + appVersionCode()); } catch (Exception e) {}
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setMediaPlaybackRequiresUserGesture(false);
        // smoothness: hardware rendering, high render priority, and skip the
        // safe-browsing lookup so pages start loading instantly
        web.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        try { s.setRenderPriority(WebSettings.RenderPriority.HIGH); } catch (Exception e) {}
        try { if (Build.VERSION.SDK_INT >= 26) s.setSafeBrowsingEnabled(false); } catch (Exception e) {}
        web.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY);
        web.setBackgroundColor(0xFF0F172A);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {
                if (url != null) {
                    if (loadFailCard != null) loadFailCard.setVisibility(View.GONE);
                    // the OAuth return deep link from the system browser
                    if (url.startsWith("irovan://")) { handleGoogleReturn(url); return true; }
                    // Google sign-in button on the site: run the NATIVE
                    // Credential Manager flow (account picker inside the app,
                    // no browser). On any failure (no Play services, user
                    // cancels) it falls back to the system-browser OAuth flow.
                    if (url.startsWith("https://irovanai.cv/api/auth/google/start")) {
                        GoogleNativeSignIn.start(MainActivity.this, url);
                        return true;
                    }
                    Uri u = Uri.parse(url);
                    String h = u.getHost() == null ? "" : u.getHost().toLowerCase();
                    // Google blocks OAuth inside WebViews ("disallowed user agent") —
                    // hand the sign-in pages to the system browser
                    if (h.equals("accounts.google.com") || h.endsWith(".accounts.google.com")
                            || h.equals("accounts.youtube.com")) {
                        openInBrowser(url);
                        return true;
                    }
                }
                return false;
            }

            @Override
            public void onPageStarted(WebView v, String u, android.graphics.Bitmap icon) {
                loadStarted(); // v3.37: (re-)arm the "still loading" watchdog
            }

            @Override
            public void onPageFinished(WebView v, String u) {
                if (loadFailCard != null) loadFailCard.setVisibility(View.GONE);
                // inject the Google sign-in token into the app's local storage
                if (pendingToken != null && !tokenInjected && u != null && u.startsWith("https://irovanai.cv")) {
                    tokenInjected = true;
                    v.evaluateJavascript("try{localStorage.setItem('irovan_token','" + pendingToken + "');location.reload();}catch(e){}", null);
                    pendingToken = null;
                }
            }

            @Override
            public void onReceivedError(WebView v, WebResourceRequest rq, WebResourceError er) {
                // main page could not load (no cache available) -> show the
                // "turn the internet on" card
                if (rq != null && rq.isForMainFrame()) {
                    try { sendLaunchBeacon("error", er.getErrorCode() + " " + er.getDescription()); } catch (Throwable t) {}
                    ui.postDelayed(new Runnable() { public void run() {
                        if (!isOnline() && offlineCard != null) {
                            offlineCard.setVisibility(View.VISIBLE);
                            web.setVisibility(View.INVISIBLE);
                        } else if (isOnline() && loadFailCard != null
                                && offlineCard != null && offlineCard.getVisibility() != View.VISIBLE) {
                            // network is fine but the page itself failed (server
                            // error, blocked request, ...) -> offer a retry
                            showLoadFailCard();
                        }
                    }}, 500);
                }
            }
        });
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

            // v3.14: enable <input type="file"> — avatar / chat file / presentation uploads
            @Override
            public boolean onShowFileChooser(WebView wv, ValueCallback<Uri[]> cb, FileChooserParams params) {
                if (filePathCallback != null) filePathCallback.onReceiveValue(null);
                filePathCallback = cb;
                // the site's camera button (capture="user" avatar input): open
                // the system camera app directly when we have the permission
                if (params.isCaptureEnabled() && isImageAccept(params.getAcceptTypes())
                        && checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                    try {
                        if (launchCamera()) return true;
                    } catch (Exception e) { /* no camera app -> fall back to the picker */ }
                }
                try {
                    startActivityForResult(params.createIntent(), FILE_CHOOSER_CODE);
                    return true;
                } catch (Exception e) {
                    filePathCallback = null;
                    return false;
                }
            }
        });
        web.addJavascriptInterface(new Bridge(), "AndroidIromeet");
        buildUi();
        registerNet();
        // v3.30: screen off = the app is no longer really in use — keep the
        // push service foreground so OEM killers cannot cut the hub socket
        // overnight (this is what made v3.13 deliver instantly at night too)
        screenOffR = new android.content.BroadcastReceiver() { public void onReceive(android.content.Context c, Intent i) {
            if (!inMeeting) adPush("show");
        }};
        try { registerReceiver(screenOffR, new IntentFilter(Intent.ACTION_SCREEN_OFF)); } catch (Exception e) {}
        // v3.30: the 24/7 instant-push service is BACK (v3.18 had removed it
        // for battery drain and the replacement poll proved too slow). It
        // holds the hub WebSocket around the clock; while the app is open it
        // runs WITHOUT a notification (adPush("hide") in onResume / setUserId).
        // The adaptive poll stays as the Doze / net-off safety net.
        try { startService(new Intent(this, AdPushService.class)); }
        catch (Exception e) { try { startForegroundService(new Intent(this, AdPushService.class)); } catch (Exception e2) {} }
        // offline broadcast poll: keeps working even when the app is closed
        // (internet on) — see LivePollReceiver
        try { LivePollReceiver.scheduleNext(this); } catch (Throwable t) {}
        if (!isOnline()) applyOfflineMode(); // cache mode BEFORE the first load

        String url = getIntent() != null ? getIntent().getStringExtra(EXTRA_URL) : null;
        Uri dd = getIntent() != null ? getIntent().getData() : null;
        if (dd != null && "irovan".equals(dd.getScheme())) {
            handleGoogleReturn(dd.toString()); // Google sign-in return
        } else {
            loadAppUrl(url != null && url.startsWith("http") ? url : URL_HOME);
        }

        // store-flavor hook: the Bazaar build runs the bazaarUpdater check here,
        // the Myket build is a no-op (Myket finds updates on its own)
        try { StoreUpdateHelper.onAppReady(this); } catch (Throwable t) {}
    }

    @Override
    protected void onNewIntent(Intent it) {
        super.onNewIntent(it);
        if (it == null) return;
        Uri dd = it.getData();
        if (dd != null && "irovan".equals(dd.getScheme())) {
            handleGoogleReturn(dd.toString());
            return;
        }
        String url = it.getStringExtra(EXTRA_URL);
        if (url != null && url.startsWith("http")) {
            IncomingCallActivity.dismissRinging();
            loadAppUrl(url);
        }
    }

    @Override
    public void onBackPressed() {
        if (web != null && web.canGoBack()) web.goBack();
        else moveTaskToBack(true); // keep the meeting process alive in background
    }

    /** Open the system camera app; the photo is written into our cache via UploadProvider. */
    boolean launchCamera() {
        Uri out = UploadProvider.newCaptureUri();
        cameraTmpUri = out;
        Intent cam = new Intent(MediaStore.ACTION_IMAGE_CAPTURE);
        cam.putExtra(MediaStore.EXTRA_OUTPUT, out);
        // some camera apps read the grant from ClipData instead of the extra
        cam.setClipData(ClipData.newRawUri("photo", out));
        cam.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        startActivityForResult(cam, FILE_CHOOSER_CODE);
        return true;
    }

    static boolean isImageAccept(String[] types) {
        if (types == null || types.length == 0) return false;
        for (String t : types) {
            if (t != null && t.toLowerCase().startsWith("image/")) return true;
        }
        return false;
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == SCREEN_PROJ_CODE) {
            if (res != RESULT_OK || data == null) return; // user denied the consent dialog
            projResultCode = res;
            projData = new Intent(data); // private copy of the consent result
            try {
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(new Intent(this, ScreenShareService.class));
                else startService(new Intent(this, ScreenShareService.class));
            } catch (Exception e) {}
            return;
        }
        if (req != FILE_CHOOSER_CODE || filePathCallback == null) return;
        ValueCallback<Uri[]> cb = filePathCallback;
        filePathCallback = null;
        Uri[] out = null;
        if (res == RESULT_OK) {
            if (data != null && data.getData() != null) {
                out = new Uri[] { data.getData() }; // picked from gallery / documents UI
            } else if (cameraTmpUri != null) {
                // camera flow: the photo is the cache file the camera app wrote
                try {
                    File f = new File(getCacheDir(), "upload");
                    File[] list = f.listFiles();
                    if (list != null) for (File c : list) {
                        if (c.getName().equals(cameraTmpUri.getLastPathSegment()) && c.length() > 0) {
                            out = new Uri[] { cameraTmpUri };
                            break;
                        }
                    }
                } catch (Exception e) {}
            }
        }
        cameraTmpUri = null;
        cb.onReceiveValue(out);
    }

    /** Tell the web app (if a meeting is open) that native screen sharing ended. */
    static void notifyScreenStopped() {
        final MainActivity m = inst;
        if (m == null || m.web == null) return;
        m.ui.post(new Runnable() { public void run() {
            try {
                m.web.evaluateJavascript(
                    "try{window.dispatchEvent(new CustomEvent('ir-native-screen-stop'))}catch(e){}", null);
            } catch (Exception e) {}
        }});
    }

    @Override
    protected void onDestroy() {
        inst = null;
        appFg = false;
        try { if (screenOffR != null) unregisterReceiver(screenOffR); } catch (Exception e) {}
        super.onDestroy();
    }

    // ---- v3.16: Picture-in-Picture (like YouTube) ---------------------------

    /** PiP params shaped like the current WebView (portrait meeting page). */
    PictureInPictureParams pipParams() { return pipParams(true); }

    /** v3.37: autoEnter flag is parameterized — armed while a meeting is open,
     *  disarmed otherwise so the whole app never slides into a PiP window. */
    PictureInPictureParams pipParams(boolean autoEnter) {
        PictureInPictureParams.Builder b = new PictureInPictureParams.Builder();
        try {
            int w = root != null && root.getWidth() > 0 ? root.getWidth() : 9;
            int h = root != null && root.getHeight() > 0 ? root.getHeight() : 16;
            // guard against extreme ratios the OS rejects (PiP allows 2.39..1/2.39)
            Rational r = new Rational(w, h);
            float ratio = (float) w / (float) h;
            if (ratio > 2.39f) r = new Rational(239, 100);
            else if (ratio < 1f / 2.39f) r = new Rational(100, 239);
            b.setAspectRatio(r);
        } catch (Exception e) {
            try { b.setAspectRatio(new Rational(9, 16)); } catch (Exception e2) {}
        }
        if (Build.VERSION.SDK_INT >= 31) {
            try { b.setAutoEnterEnabled(autoEnter); } catch (Exception e) {}
        }
        return b.build();
    }

    /** v3.37 (YouTube-style auto-PiP): pre-register the PiP params with
     *  setPictureInPictureParams() WHILE the meeting is open. On Android 12+
     *  (Galaxy A55 runs Android 14) this is what makes the system slide the
     *  app into the floating window on Home/swipe-up WITHOUT the app asking.
     *  Building params only inside onUserLeaveHint is unreliable on One UI —
     *  Samsung sometimes drops the manual enter during the leave transition. */
    void pipArm(boolean armed) {
        if (Build.VERSION.SDK_INT < 26) return;
        try {
            if (armed && !isInPictureInPictureMode()) {
                setPictureInPictureParams(pipParams(true));
            } else if (!armed && Build.VERSION.SDK_INT >= 31) {
                setPictureInPictureParams(pipParams(false));
            }
        } catch (Exception e) {}
    }

    // fires when the user presses Home / opens another app WHILE this activity
    // is still the one running. If a meeting is open, slide it into a PiP
    // window exactly like YouTube does when leaving the video.
    @Override
    public void onUserLeaveHint() {
        super.onUserLeaveHint();
        if (Build.VERSION.SDK_INT >= 26 && inMeeting && !isInPictureInPictureMode()) {
            try { enterPictureInPictureMode(pipParams()); } catch (Exception e) {}
        }
        // v3.30: the user is leaving the app on purpose (Home / another app /
        // recents) — promote the push service to foreground so Android keeps
        // the hub WebSocket alive. During a meeting MeetingService already
        // holds the process foreground, so no second notification is needed.
        if (!inMeeting) adPush("show");
    }

    @Override
    public void onPictureInPictureModeChanged(boolean isInPip, Configuration cfg) {
        super.onPictureInPictureModeChanged(isInPip, cfg);
        final boolean in = isInPip;
        ui.post(new Runnable() { public void run() {
            // let the meeting page hide header / chat / control bar and show
            // just the video grid inside the small floating window
            try {
                web.evaluateJavascript(
                    "try{document.body.classList.toggle('ir-pip'," + in + ");" +
                    "window.dispatchEvent(new CustomEvent('ir-native-pip',{detail:" + in + "}))}catch(e){}", null);
            } catch (Exception e) {}
        }});
    }

    /** If the meeting ended while the app sits in the PiP window, close it. */
    void pipCloseIfFloating() {
        if (Build.VERSION.SDK_INT >= 26 && isInPictureInPictureMode()) {
            try { finish(); } catch (Exception e) {}
        }
    }

    /**
     * Samsung/Xiaomi-style ROMs kill background services aggressively. Ask
     * ONCE for the battery-optimization exemption so the instant-ad push
     * service survives; without it Android may cut the hub socket after a
     * while and ads fall back to the 5-minute poll.
     */
    void maybeBatteryPrompt() {
        try {
            android.content.SharedPreferences sp = getSharedPreferences("iromeet", MODE_PRIVATE);
            if (sp.getBoolean("batt_asked", false)) return;
            android.os.PowerManager pm = (android.os.PowerManager) getSystemService(POWER_SERVICE);
            if (pm != null && pm.isIgnoringBatteryOptimizations(getPackageName())) return;
            sp.edit().putBoolean("batt_asked", true).apply();
            runOnUiThread(new Runnable() { public void run() {
                try {
                    new AlertDialog.Builder(MainActivity.this)
                        .setTitle("اعلان‌های لحظه‌ای")
                        .setMessage("برای اینکه اعلان‌ها بدون تأخیر برسند، اجازه بده iromeet در پس‌زمینه فعال بماند (بهینه‌سازی باتری خاموش شود).")
                        .setPositiveButton("اجازه می‌دهم", new DialogInterface.OnClickListener() {
                            public void onClick(DialogInterface d, int w) {
                                try {
                                    startActivity(new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                            Uri.parse("package:" + getPackageName())));
                                } catch (Exception e) {
                                    try { startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)); } catch (Exception e2) {}
                                }
                            }})
                        .setNegativeButton("بعداً", null)
                        .show();
                } catch (Exception e) {}
            }});
        } catch (Exception e) {}
    }

    void handleGoogleReturn(String linkUrl) {
        // irovan://auth?t=<session token> — store the token and reload the home
        // page; onPageFinished then writes it into localStorage and refreshes
        try {
            Uri u = Uri.parse(linkUrl);
            String t = u.getQueryParameter("t");
            if (t == null || t.isEmpty()) {
                String f = u.getFragment();
                if (f != null && f.startsWith("t=")) t = f.substring(2);
            }
            if (t == null || t.isEmpty()) return;
            pendingToken = t;
            tokenInjected = false;
            loadAppUrl(URL_HOME);
        } catch (Exception e) {}
    }

    void openInBrowser(String linkUrl) {
        try {
            Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(linkUrl));
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            MainActivity.this.startActivity(i);
        } catch (Exception e) {
            loadAppUrl(linkUrl);
        }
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
        String[] want = new String[]{
                Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO,
                Manifest.permission.READ_CONTACTS, Manifest.permission.WRITE_CONTACTS };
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

    // ---- offline / connectivity ---------------------------------------------

    int dp(float v) { return Math.round(v * getResources().getDisplayMetrics().density); }

    // WebView inside a FrameLayout with:
    //  - a red banner at the bottom when the internet is off (cached pages
    //    still load and work underneath)
    //  - a centered card with a retry button when even the cache is empty
    void buildUi() {
        root = new FrameLayout(this);
        root.addView(web, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        offlineBar = new LinearLayout(this);
        offlineBar.setOrientation(LinearLayout.HORIZONTAL);
        offlineBar.setGravity(Gravity.CENTER);
        GradientDrawable barBg = new GradientDrawable();
        barBg.setColor(0xF2DC2626);
        barBg.setCornerRadius(dp(16));
        offlineBar.setBackground(barBg);
        TextView bt = new TextView(this);
        bt.setText("اینترنت خاموش است؛ لطفاً آن را روشن کنید");
        bt.setTextColor(0xFFFFFFFF);
        bt.setTextSize(13);
        bt.setPadding(dp(12), dp(6), dp(12), dp(6));
        offlineBar.addView(bt);
        offlineBar.setVisibility(View.GONE);

        // orange banner shown while a VPN is active — it can disturb the call
        vpnBar = new LinearLayout(this);
        vpnBar.setOrientation(LinearLayout.HORIZONTAL);
        vpnBar.setGravity(Gravity.CENTER);
        GradientDrawable vpnBg = new GradientDrawable();
        vpnBg.setColor(0xF2F59E0B);
        vpnBg.setCornerRadii(new float[]{ dp(14), dp(14), dp(14), dp(14), 0, 0, 0, 0 });
        vpnBar.setBackground(vpnBg);
        TextView vt = new TextView(this);
        vt.setText("برای عملکرد بهتر، فیلترشکن را خاموش کنید");
        vt.setTextColor(0xFF111827);
        vt.setTextSize(13);
        vt.setPadding(dp(10), dp(10), dp(10), dp(10));
        vpnBar.addView(vt);
        vpnBar.setVisibility(View.GONE);

        // both banners stacked at the bottom of the screen (offline banner is
        // a SMALL pill, centered, not full width — keeps the UI quiet)
        LinearLayout bottom = new LinearLayout(this);
        bottom.setOrientation(LinearLayout.VERTICAL);
        bottom.setGravity(Gravity.CENTER_HORIZONTAL);
        LinearLayout.LayoutParams vpnLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bottom.addView(vpnBar, vpnLp);
        LinearLayout.LayoutParams barLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        barLp.topMargin = dp(4);
        bottom.addView(offlineBar, barLp);
        root.addView(bottom, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM));

        offlineCard = new LinearLayout(this);
        offlineCard.setOrientation(LinearLayout.VERTICAL);
        offlineCard.setGravity(Gravity.CENTER);
        GradientDrawable cardBg = new GradientDrawable();
        cardBg.setColor(0xF60F172A);
        cardBg.setCornerRadius(dp(24));
        offlineCard.setBackground(cardBg);
        offlineCard.setPadding(dp(28), dp(28), dp(28), dp(28));

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        offlineCard.addView(logo, new LinearLayout.LayoutParams(dp(72), dp(72)));

        TextView t1 = new TextView(this);
        t1.setText("اینترنت خاموش است؛ لطفاً آن را روشن کنید");
        t1.setTextColor(0xFFFFFFFF);
        t1.setTextSize(19);
        t1.setTypeface(null, android.graphics.Typeface.BOLD);
        t1.setPadding(0, dp(16), 0, dp(6));
        offlineCard.addView(t1);

        TextView t2 = new TextView(this);
        t2.setText("برای استفاده از iromeet وای‌فای یا اینترنت موبایل را روشن کنید.");
        t2.setTextColor(0xFFCBD5E1);
        t2.setTextSize(14);
        t2.setGravity(Gravity.CENTER);
        offlineCard.addView(t2);

        Button retry = new Button(this);
        retry.setText("تلاش دوباره");
        retry.setTextColor(0xFFFFFFFF);
        retry.setTextSize(15);
        retry.setAllCaps(false);
        GradientDrawable rb = new GradientDrawable();
        rb.setColor(0xFF2563EB);
        rb.setCornerRadius(dp(14));
        retry.setBackground(rb);
        retry.setPadding(dp(24), dp(2), dp(24), dp(2));
        LinearLayout.LayoutParams rp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rp.topMargin = dp(18);
        retry.setLayoutParams(rp);
        retry.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { onRetry(); } });
        offlineCard.addView(retry);

        offlineCard.setVisibility(View.GONE);
        FrameLayout.LayoutParams cp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER);
        cp.leftMargin = dp(24);
        cp.rightMargin = dp(24);
        root.addView(offlineCard, cp);

        // recovery card for "network is fine but the page will not load":
        // server outage, blocked request, stuck loader, ... — the web loader
        // also calls AndroidIromeet.loadFail() when it gives up
        loadFailCard = new LinearLayout(this);
        loadFailCard.setOrientation(LinearLayout.VERTICAL);
        loadFailCard.setGravity(Gravity.CENTER);
        GradientDrawable lfBg = new GradientDrawable();
        lfBg.setColor(0xF60F172A);
        lfBg.setCornerRadius(dp(24));
        loadFailCard.setBackground(lfBg);
        loadFailCard.setPadding(dp(28), dp(28), dp(28), dp(28));

        TextView lf1 = new TextView(this);
        lf1.setText("ارتباط برقرار نشد");
        lf1.setTextColor(0xFFFFFFFF);
        lf1.setTextSize(19);
        lf1.setTypeface(null, android.graphics.Typeface.BOLD);
        lf1.setPadding(0, dp(6), 0, dp(6));
        loadFailCard.addView(lf1);

        TextView lf2 = new TextView(this);
        lf2.setText("صفحه بارگذاری نشد. به‌زودی خودمان دوباره تلاش می‌کنیم؛ یا همین حالا دکمه را بزنید.");
        lf2.setTextColor(0xFFCBD5E1);
        lf2.setTextSize(14);
        lf2.setGravity(Gravity.CENTER);
        loadFailCard.addView(lf2);

        Button lfRetry = new Button(this);
        lfRetry.setText("تلاش دوباره");
        lfRetry.setTextColor(0xFFFFFFFF);
        lfRetry.setTextSize(15);
        lfRetry.setAllCaps(false);
        GradientDrawable lfrb = new GradientDrawable();
        lfrb.setColor(0xFF2563EB);
        lfrb.setCornerRadius(dp(14));
        lfRetry.setBackground(lfrb);
        lfRetry.setPadding(dp(24), dp(2), dp(24), dp(2));
        LinearLayout.LayoutParams lfrp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lfrp.topMargin = dp(18);
        lfRetry.setLayoutParams(lfrp);
        lfRetry.setOnClickListener(new View.OnClickListener() { public void onClick(View v) { retryLoad(); } });
        loadFailCard.addView(lfRetry);

        loadFailCard.setVisibility(View.GONE);
        FrameLayout.LayoutParams lfp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER);
        lfp.leftMargin = dp(24);
        lfp.rightMargin = dp(24);
        root.addView(loadFailCard, lfp);

        setContentView(root);
    }

    boolean isOnline() {
        try {
            Network n = cm.getActiveNetwork();
            NetworkCapabilities c = cm.getNetworkCapabilities(n);
            return c != null
                    && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
        } catch (Exception e) { return false; }
    }

    // internet dropped: keep serving CACHED pages and show a SMALL banner
    // for a few seconds only (then it auto-hides so it does not annoy)
    void applyOfflineMode() {
        offlineShown = true;
        try { web.getSettings().setCacheMode(WebSettings.LOAD_CACHE_ELSE_NETWORK); } catch (Exception e) {}
        if (offlineBar != null) {
            offlineBar.setVisibility(View.VISIBLE);
            // dismiss after 4s — the full card still appears if the page really
            // cannot load, so the user is never left without a hint
            if (barHide == null) barHide = new Runnable() { public void run() {
                if (offlineShown && offlineBar != null) offlineBar.setVisibility(View.GONE);
            }};
            ui.removeCallbacks(barHide);
            ui.postDelayed(barHide, 4000);
        }
    }

    void onNetLost() { checkNet(); }

    // ONE place that keeps the UI in sync with the real network state.
    // called from the network callback AND from a 1-second ticker, so the
    // banners appear / disappear the very moment connectivity changes
    void checkNet() {
        if (isFinishing() || cm == null || offlineBar == null) return;
        if (isOnline()) {
            if (offlineShown) {
                // back online: kill the banners INSTANTLY, then refresh the page
                offlineShown = false;
                try { web.getSettings().setCacheMode(WebSettings.LOAD_DEFAULT); } catch (Exception e) {}
                offlineBar.setVisibility(View.GONE);
                offlineCard.setVisibility(View.GONE);
                if (loadFailCard != null) loadFailCard.setVisibility(View.GONE);
                web.setVisibility(View.VISIBLE);
                try { web.reload(); } catch (Exception e) {}
            }
        } else if (!offlineShown) {
            applyOfflineMode();
        }
        boolean vpn = isVpnActive();
        if (vpn != vpnShown) {
            vpnShown = vpn;
            vpnBar.setVisibility(vpn ? View.VISIBLE : View.GONE);
        }
    }

    // is any VPN network up right now?
    boolean isVpnActive() {
        try {
            for (Network n : cm.getAllNetworks()) {
                NetworkCapabilities c = cm.getNetworkCapabilities(n);
                if (c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return true;
            }
        } catch (Exception e) {}
        return false;
    }

    // page failed while the network is up — show the native recovery card and
    // schedule ONE automatic reload after 10 s (repeats only if it fails again)
    void showLoadFailCard() {
        if (loadFailCard == null || offlineCard == null) return;
        if (offlineCard.getVisibility() == View.VISIBLE) return; // offline card has priority
        loadFailCard.setVisibility(View.VISIBLE);
        if (loadFailAuto == null) loadFailAuto = new Runnable() { public void run() {
            // v3.37: at most 3 automatic reloads in a row; then the button is the way
            if (loadTries < 3 && loadFailCard != null && loadFailCard.getVisibility() == View.VISIBLE) {
                loadTries++;
                loadStarted();
                try { web.reload(); } catch (Exception e) {}
            }
        }};
        ui.removeCallbacks(loadFailAuto);
        ui.postDelayed(loadFailAuto, 10000);
    }

    void retryLoad() {
        loadTries = 0;
        if (loadFailCard != null) loadFailCard.setVisibility(View.GONE);
        if (loadFailAuto != null) ui.removeCallbacks(loadFailAuto);
        if (!isOnline()) {
            Toast.makeText(this, "اینترنت خاموش است؛ لطفاً آن را روشن کنید", Toast.LENGTH_LONG).show();
            return;
        }
        try { web.reload(); } catch (Exception e) {}
    }

    // ---- v3.37: load orchestration ---------------------------------------------
    int appVersionCode() {
        try { return getPackageManager().getPackageInfo(getPackageName(), 0).versionCode; }
        catch (Exception e) { return 0; }
    }

    /** Every navigation of the app page goes through here: the URL plus the app
     *  marker header (the server also recognises our User-Agent suffix). */
    void loadAppUrl(String url) {
        loadTries++;
        loadStarted();
        try {
            java.util.Map<String, String> h = new java.util.HashMap<String, String>();
            h.put("X-Iromeet-App", String.valueOf(appVersionCode()));
            web.loadUrl(url, h);
        } catch (Exception e) {
            try { web.loadUrl(url); } catch (Exception e2) {}
        }
    }

    /** Called when a page load starts: the page has 15 s to signal appReady(). */
    void loadStarted() {
        webReady = false;
        if (webWatchdog == null) webWatchdog = new Runnable() { public void run() {
            if (isFinishing() || webReady) return;
            if (offlineCard != null && offlineCard.getVisibility() == View.VISIBLE) return; // offline card has priority
            sendLaunchBeacon("timeout", "");
            showLoadFailCard();
        }};
        ui.removeCallbacks(webWatchdog);
        ui.postDelayed(webWatchdog, 15000);
    }

    /** The web app rendered: cancel the watchdog, then run the first-run prompts. */
    void onWebReady() {
        webReady = true;
        loadTries = 0;
        if (webWatchdog != null) ui.removeCallbacks(webWatchdog);
        if (loadFailCard != null) loadFailCard.setVisibility(View.GONE);
        sendLaunchBeacon("ready", "");
        if (firstRunDone) return;
        firstRunDone = true;
        ui.postDelayed(new Runnable() { public void run() {
            if (isFinishing()) return;
            try { requestNeededPerms(); } catch (Throwable t) {}
        }}, 1200);
        ui.postDelayed(new Runnable() { public void run() {
            if (isFinishing()) return;
            try { maybeBatteryPrompt(); } catch (Throwable t) {}
        }}, 4000);
    }

    /** Diagnostic ping (GET /api/app-launch) so a failed launch on a store
     *  reviewer's device leaves a trace the admin can read. Fire-and-forget,
     *  off the main thread, at most one "ready" and one "timeout" per process. */
    void sendLaunchBeacon(final String stage, final String err) {
        if ("ready".equals(stage)) { if (beaconSentReady) return; beaconSentReady = true; }
        if ("timeout".equals(stage)) { if (beaconSentTimeout) return; beaconSentTimeout = true; }
        new Thread(new Runnable() { public void run() {
            try {
                StringBuilder q = new StringBuilder(URL_HOME).append("/api/app-launch")
                        .append("?stage=").append(java.net.URLEncoder.encode(stage, "UTF-8"))
                        .append("&v=").append(appVersionCode())
                        .append("&model=").append(java.net.URLEncoder.encode(String.valueOf(Build.MODEL), "UTF-8"))
                        .append("&os=").append(java.net.URLEncoder.encode(String.valueOf(Build.VERSION.RELEASE), "UTF-8"))
                        .append("&sdk=").append(Build.VERSION.SDK_INT)
                        .append("&err=").append(java.net.URLEncoder.encode(String.valueOf(err), "UTF-8"));
                java.net.HttpURLConnection c = (java.net.HttpURLConnection) new java.net.URL(q.toString()).openConnection();
                c.setConnectTimeout(8000);
                c.setReadTimeout(8000);
                c.setRequestProperty("X-Iromeet-App", String.valueOf(appVersionCode()));
                c.getResponseCode();
                c.disconnect();
            } catch (Throwable t) {}
        }}, "launch-beacon").start();
    }

    void onRetry() {
        checkNet();
        if (offlineShown || !isOnline()) {
            Toast.makeText(this, "اینترنت خاموش است؛ لطفاً آن را روشن کنید", Toast.LENGTH_LONG).show();
        }
    }

    void registerNet() {
        cm = getSystemService(ConnectivityManager.class);
        try {
            cm.registerDefaultNetworkCallback(new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network n) {
                    ui.post(new Runnable() { public void run() { checkNet(); } });
                }
                @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
                    ui.post(new Runnable() { public void run() { checkNet(); } });
                }
                @Override public void onLost(Network n) {
                    ui.post(new Runnable() { public void run() { checkNet(); } });
                }
            });
        } catch (Exception e) {}
    }

    // safety net: even if the OS callbacks are late, a 1-second check while
    // the app is open keeps the banners in sync (VPN on/off, internet on/off)
    @Override
    protected void onResume() {
        super.onResume();
        appFg = true;
        adPush("hide"); // v3.30: app in use — no persistent "iromeet" notification
        // v3.29 (bug 3): the web layer skips bcCheckMissed on Android, so the
        // native poller is the ONLY catch-up path for missed ads. Fire ONE
        // poll right now (it also re-books the next tick internally) instead
        // of waiting up to a tick for ads that arrived while we were away.
        try { LivePollReceiver.pollNow(this); } catch (Throwable t) {}
        if (netTicker == null) netTicker = new Runnable() { public void run() {
            if (!ticking) return;
            try { checkNet(); } catch (Exception e) {}
            ui.postDelayed(this, 1000);
        }};
        ticking = true;
        ui.post(netTicker);
        // v3.37: (re-)arm auto-PiP — covers meetings opened before onResume and
        // processes where the activity was recreated mid-meeting
        if (inMeeting) ui.post(new Runnable() { public void run() { pipArm(true); }});
    }

    @Override
    protected void onPause() {
        ticking = false;
        appFg = false;
        // leaving the app: re-book the poller at the CURRENT screen-adaptive
        // interval (fast tier again) so background ads keep flowing
        try { LivePollReceiver.scheduleNext(this); } catch (Throwable t) {}
        super.onPause();
    }

    class Bridge {

        // store the session so LivePollReceiver can pull broadcast ads while
        // the app is closed (internet on). Called by the web app after login.
        @JavascriptInterface
        public void setUserId(String uid, String token) {
            try {
                getSharedPreferences("iromeet", MODE_PRIVATE).edit()
                        .putString("uid", uid == null ? "" : uid)
                        .putString("token", token == null ? "" : token)
                        .apply();
            } catch (Exception e) {}
            adPush("hide"); // v3.30: app in use — run the push service with NO persistent notification
        }

        // broadcast ad from the admin panel (instant path via the WebView's
        // hub socket). Native notification with the big picture; tap opens the
        // link inside the app. The web layer dedups by id (localStorage); the
        // native side dedups inside LivePollReceiver.postAd (adLastId), so the
        // same ad never shows twice even when the WebView socket and the
        // adaptive poll see it at the same moment.
        @JavascriptInterface
        public void adNotify(final int id, final String title, final String body,
                             final String image, final String url) {
            new Thread(new Runnable() { public void run() {
                android.graphics.Bitmap bmp = null;
                try {
                    if (image != null && image.startsWith("https://")) {
                        bmp = LivePollReceiver.fetchBitmap(image);
                    }
                } catch (Exception e) {}
                final android.graphics.Bitmap fb = bmp;
                ui.post(new Runnable() { public void run() {
                    LivePollReceiver.postAd(MainActivity.this, id, title, body, url, fb);
                }});
            }}).start();
        }

        @JavascriptInterface
        public boolean meetingStart(String title) {
            inMeeting = true; // v3.16: allow auto Picture-in-Picture on Home
            // v3.37: pre-register PiP params (autoEnterEnabled=true) NOW, so
            // Android 12+ slides the meeting into a floating window the moment
            // the user swipes home — exactly like YouTube
            ui.post(new Runnable() { public void run() { pipArm(true); }});
            Intent i = new Intent(MainActivity.this, MeetingService.class);
            String t = title == null || title.length() == 0 ? "iromeet" : title;
            i.putExtra("title", t);
            i.putExtra("start", System.currentTimeMillis()); // live duration in the notification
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
            // rows the SYSTEM logged itself for meetings that never got a proper
            // stop (app killed) only show "iromeet" + a SMS button — clean them
            try { CallLogger.deleteOtherRows(MainActivity.this, IR_NUMBER, logStart - 3600000L, 0); } catch (Exception e) {}
            // mirror the meeting into Contacts with the iromeet LOGO as the
            // contact photo — this is what makes the dialer show the app icon
            // on the call-log entry, exactly like Google Meet entries
            try { CallContacts.mirror(MainActivity.this, label); } catch (Exception e) {}
            // telecom route (native call integration). NOTE: only for a plain
            // outgoing meeting — when this meeting was opened by answering an
            // incoming call, that telecom call is already active and opening
            // another one would double-log the entry. The telecom row the system
            // logs itself only shows "iromeet"; at meetingStop we delete that
            // system row and keep OUR row with the meeting name.
            // v3.37: refresh the CHIP contact (number = IR_NUMBER, name = this
            // meeting) so One UI's in-call chip & call notification resolve the
            // telecom address to the meeting name + app logo instead of showing
            // a raw number with the stock green SIM-call icon.
            logType = type;
            if (Build.VERSION.SDK_INT >= 26 && callHandle != null
                    && CallService.outgoing == null && CallService.active == null) {
                try { CallContacts.mirrorChip(MainActivity.this, label); } catch (Exception e) {}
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
            inMeeting = false; // v3.16: no more auto Picture-in-Picture
            ui.post(new Runnable() { public void run() {
                pipArm(false); // v3.37: disarm auto-PiP right away
                pipCloseIfFloating();
            }});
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
        public void micState(boolean on) {
            // v3.36: web layer toggled the mic — update the ongoing meeting notification
            Intent i = new Intent(MainActivity.this, MeetingService.class);
            i.setAction(MeetingService.ACTION_MIC);
            i.putExtra("on", on);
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
                        // v3.37: chip contact = caller name so One UI shows the
                        // caller's name + app logo, not a raw number + green icon
                        try { CallContacts.mirrorChip(MainActivity.this, name); } catch (Exception e) {}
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

        // v3.37: the web app calls this right after its first render — cancels the
        // native "still loading" watchdog and runs the deferred first-run prompts
        @JavascriptInterface
        public void appReady() {
            ui.post(new Runnable() { public void run() { onWebReady(); }});
        }

        @JavascriptInterface
        public void loadFail() {
            ui.post(new Runnable() { public void run() { showLoadFailCard(); }});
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
                try { loadAppUrl(url); } catch (Exception e) {
                    try { openExternal(url); } catch (Exception e2) {}
                }
            }});
        }

        // v3.15: native screen sharing (WebView has no getDisplayMedia).
        // startScreenShare() opens the system consent dialog; when granted,
        // ScreenShareService mirrors the screen to a loopback HTTP server and
        // the web app reads /frame.jpg into a canvas.captureStream() track.
        @JavascriptInterface
        public void startScreenShare() {
            ui.post(new Runnable() { public void run() {
                try {
                    MediaProjectionManager mpm = (MediaProjectionManager)
                            getSystemService(MEDIA_PROJECTION_SERVICE);
                    startActivityForResult(mpm.createScreenCaptureIntent(), SCREEN_PROJ_CODE);
                } catch (Exception e) {}
            }});
        }

        @JavascriptInterface
        public void stopScreenShare() {
            Intent i = new Intent(MainActivity.this, ScreenShareService.class);
            i.setAction("stop");
            try { startService(i); } catch (Exception e) {}
        }

        @JavascriptInterface
        public int screenPort() { return ScreenShareService.port; }

        @JavascriptInterface
        public void openExternal(final String url) {
            ui.post(new Runnable() { public void run() {
                // open a link in the system browser
                try {
                    Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    MainActivity.this.startActivity(i);
                } catch (Exception e) {
                    try { loadAppUrl(url); } catch (Exception e2) {}
                }
            }});
        }

        @JavascriptInterface
        public void toast(String t) {
            ui.post(new Runnable() { public void run() {
                Toast.makeText(MainActivity.this, t, Toast.LENGTH_SHORT).show();
            }});
        }

        // open this app's page in the store it was installed from (flavor decides
        // whether that is Bazaar or Myket — see the per-flavor StoreUpdateHelper)
        @JavascriptInterface
        public void openStorePage() {
            ui.post(new Runnable() { public void run() {
                try { StoreUpdateHelper.openStorePage(MainActivity.this); } catch (Exception e) {}
            }});
        }
    }
}
