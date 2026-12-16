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
import android.content.ContentProviderOperation;
import android.content.ContentProviderResult;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.provider.CallLog;
import android.provider.ContactsContract;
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

import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Arrays;

import ir.myket.billingclient.IabHelper;
import ir.myket.billingclient.util.Inventory;
import ir.myket.billingclient.util.IabResult;
import ir.myket.billingclient.util.Purchase;

public class MainActivity extends Activity {

    public static final String EXTRA_URL = "ir_url";
    public static final String CH_MEETING = "ir_meeting";
    public static final String CH_CALL = "ir_call";
    public static final String CH_MISSED = "ir_missed";
    public static final String CH_MSG = "ir_msg";
    public static final String URL_HOME = "https://irovanai.cv";
    public static final String IR_NUMBER = "4766338"; // dialable "iromeet" (T9) — telecom rejects text addresses
    String pendingContactTitle;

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

    // ===== Myket in-app billing (official billing client SDK 2.3) =====
    // the developer-panel "public key" is an opaque id, NOT an RSA base64 blob:
    // our ir.myket.billingclient.util.Security override skips the local check and
    // every purchase is verified server-side (worker /api/premium/native)
    static final String MYKET_PUBLIC_KEY = "74ff8063-277e-4a1e-9145-a0135e08615a";
    IabHelper mHelper;
    String pendingSku;
    Purchase pendingPurchase;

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
        try { if (mHelper != null) { mHelper.dispose(); mHelper = null; } } catch (Exception e) {}
        super.onDestroy();
    }

    // ==================== Myket billing (native purchase flow) ====================
    void jsCall(final String js) {
        ui.post(new Runnable() { public void run() {
            try { if (web != null) web.evaluateJavascript(js, null); } catch (Exception e) {}
        }});
    }

    void jsMyketResult(boolean ok, String msg, boolean setupFailed, String sku, String data, String sig, String token) {
        try {
            JSONObject o = new JSONObject();
            o.put("ok", ok);
            o.put("msg", msg == null ? "" : msg);
            o.put("setupFailed", setupFailed);
            o.put("sku", sku == null ? "" : sku);
            o.put("data", data == null ? "" : data);
            o.put("sig", sig == null ? "" : sig);
            o.put("token", token == null ? "" : token);
            jsCall("try{if(window.myketResult)window.myketResult(" + o.toString() + ")}catch(e){}");
        } catch (Exception e) {}
    }

    void buyMyket(final String sku) {
        pendingSku = sku;
        try {
            if (mHelper == null) {
                mHelper = new IabHelper(this, MYKET_PUBLIC_KEY);
                mHelper.enableDebugLogging(false, "MyketBilling");
            }
            mHelper.startSetup(new IabHelper.OnIabSetupFinishedListener() {
                public void onIabSetupFinished(final IabResult result) {
                    ui.post(new Runnable() { public void run() {
                        if (!result.isSuccess()) {
                            // no Myket app / no Chrome / no billing service:
                            // the JS side falls back to the Myket web-payment link
                            jsMyketResult(false, "setup", true, sku, "", "", "");
                            return;
                        }
                        try {
                            mHelper.launchPurchaseFlow(MainActivity.this, sku,
                                new IabHelper.OnIabPurchaseFinishedListener() {
                                    public void onIabPurchaseFinished(IabResult res, Purchase purchase) {
                                        if (res.isFailure() || purchase == null) {
                                            // response 7 = already owned (not consumed yet):
                                            // deliver the owned purchase for server verification
                                            if (res.getResponse() == 7) { deliverOwned(sku); return; }
                                            jsMyketResult(false, res.getMessage(), false, sku, "", "", "");
                                            return;
                                        }
                                        deliverPurchase(purchase);
                                    }
                                }, "uid=app");
                        } catch (Exception e) {
                            jsMyketResult(false, "setup", true, sku, "", "", "");
                        }
                    }});
                }
            });
        } catch (Exception e) {
            jsMyketResult(false, "setup", true, sku, "", "", "");
        }
    }

    void deliverOwned(final String sku) {
        try {
            mHelper.queryInventoryAsync(true, Arrays.asList(sku), new IabHelper.QueryInventoryFinishedListener() {
                public void onQueryInventoryFinished(IabResult result, Inventory inv) {
                    try {
                        if (result.isFailure() || inv == null) { jsMyketResult(false, result.getMessage(), false, sku, "", "", ""); return; }
                        Purchase p = inv.getPurchase(sku);
                        if (p != null) deliverPurchase(p);
                        else jsMyketResult(false, "owned_missing", false, sku, "", "", "");
                    } catch (Exception e) {
                        jsMyketResult(false, "owned_err", false, sku, "", "", "");
                    }
                }
            });
        } catch (Exception e) {
            jsMyketResult(false, "owned_err", false, sku, "", "", "");
        }
    }

    void deliverPurchase(final Purchase purchase) {
        pendingPurchase = purchase;
        jsMyketResult(true, "", false, purchase.getSku(), purchase.getOriginalJson(), purchase.getSignature(), purchase.getToken());
    }

    // called by the web layer AFTER the server has verified the purchase and
    // activated the subscription; consuming lets the user buy again next period
    void consumePending(final String token) {
        try {
            if (mHelper == null) return;
            final Purchase p = pendingPurchase;
            if (p == null || token == null || !token.equals(p.getToken())) return;
            mHelper.consumeAsync(p, new IabHelper.OnConsumeFinishedListener() {
                public void onConsumeFinished(Purchase purchase, IabResult result) {
                    try { if (result.isSuccess()) pendingPurchase = null; } catch (Exception e) {}
                }
            });
        } catch (Exception e) {}
    }

    void registerTelecom() {
        if (Build.VERSION.SDK_INT < 26) { callHandle = null; return; }
        try {
            TelecomManager tm = getSystemService(TelecomManager.class);
            callHandle = new PhoneAccountHandle(new ComponentName(this, CallService.class), "iromeet");
            PhoneAccount pa = new PhoneAccount.Builder(callHandle, "iromeet")
                    .setCapabilities(PhoneAccount.CAPABILITY_SELF_MANAGED)
                    .setIcon(android.graphics.drawable.Icon.createWithResource(this, R.mipmap.ic_launcher))
                    .setShortDescription("iromeet")
                    .build();
            tm.registerPhoneAccount(pa);
        } catch (Exception e) { callHandle = null; }
    }

    void requestNeededPerms() {
        String[] want = new String[]{ Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO,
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

    // keep a single iromeet contact whose name mirrors the current meeting and whose
    // photo is the iromeet logo, so the dialer shows the icon next to the call entry
    void upsertContact(String title) {
        if (checkSelfPermission("android.permission.READ_CONTACTS") != PackageManager.PERMISSION_GRANTED
                || checkSelfPermission("android.permission.WRITE_CONTACTS") != PackageManager.PERMISSION_GRANTED) {
            pendingContactTitle = title;
            requestPermissions(new String[]{ "android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS" }, 7);
            return;
        }
        doUpsertContact(title);
    }

    void doUpsertContact(String title) {
        try {
            SharedPreferences sp = getSharedPreferences("iromeet", MODE_PRIVATE);
            long rawId = sp.getLong("rawId", -1);
            ArrayList<ContentProviderOperation> ops = new ArrayList<ContentProviderOperation>();
            if (rawId == -1) {
                ops.add(ContentProviderOperation.newInsert(ContactsContract.RawContacts.CONTENT_URI)
                        .withValue(ContactsContract.RawContacts.ACCOUNT_TYPE, null)
                        .withValue(ContactsContract.RawContacts.ACCOUNT_NAME, null).build());
                ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                        .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                        .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, "iromeet · " + title).build());
                ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                        .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                        .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.Phone.NUMBER, IR_NUMBER)
                        .withValue(ContactsContract.CommonDataKinds.Phone.TYPE, ContactsContract.CommonDataKinds.Phone.TYPE_MOBILE).build());
                // attach the iromeet logo as the contact photo -> the dialer shows it
                // next to the call-log entry, the way Google Meet shows its icon
                byte[] photo = iconBytes();
                if (photo != null) {
                    ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                            .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                            .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Photo.CONTENT_ITEM_TYPE)
                            .withValue(ContactsContract.CommonDataKinds.Photo.PHOTO, photo).build());
                }
                ContentProviderResult[] res = getContentResolver().applyBatch(ContactsContract.AUTHORITY, ops);
                if (res != null && res.length > 0 && res[0].uri != null) {
                    try { sp.edit().putLong("rawId", Long.parseLong(res[0].uri.getLastPathSegment())).apply(); } catch (Exception e2) {}
                }
            } else {
                // name update + make sure the logo photo exists on older contacts
                ops.add(ContentProviderOperation.newUpdate(ContactsContract.Data.CONTENT_URI)
                        .withSelection(ContactsContract.Data.RAW_CONTACT_ID + "=? AND " + ContactsContract.Data.MIMETYPE + "=?",
                                new String[]{ String.valueOf(rawId), ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE })
                        .withValue(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, "iromeet · " + title).build());
                boolean hasPhoto = false;
                try {
                    android.database.Cursor cur = getContentResolver().query(ContactsContract.Data.CONTENT_URI,
                            new String[]{ ContactsContract.Data._ID },
                            ContactsContract.Data.RAW_CONTACT_ID + "=? AND " + ContactsContract.Data.MIMETYPE + "=?",
                            new String[]{ String.valueOf(rawId), ContactsContract.CommonDataKinds.Photo.CONTENT_ITEM_TYPE }, null);
                    hasPhoto = cur != null && cur.moveToFirst();
                    if (cur != null) cur.close();
                } catch (Exception e2) {}
                if (!hasPhoto) {
                    byte[] photo = iconBytes();
                    if (photo != null) {
                        ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                                .withValue(ContactsContract.Data.RAW_CONTACT_ID, rawId)
                                .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Photo.CONTENT_ITEM_TYPE)
                                .withValue(ContactsContract.CommonDataKinds.Photo.PHOTO, photo).build());
                    }
                }
                getContentResolver().applyBatch(ContactsContract.AUTHORITY, ops);
            }
        } catch (Exception e) {}
    }

    byte[] iconBytes() {
        try {
            android.graphics.Bitmap bm = android.graphics.BitmapFactory.decodeResource(getResources(), R.mipmap.ic_launcher);
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            bm.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, bos);
            return bos.toByteArray();
        } catch (Exception e) { return null; }
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] res) {
        super.onRequestPermissionsResult(code, perms, res);
        if (code == 7 && pendingContactTitle != null) {
            boolean ok = res.length >= 2 && res[0] == PackageManager.PERMISSION_GRANTED && res[1] == PackageManager.PERMISSION_GRANTED;
            if (ok) { String t = pendingContactTitle; pendingContactTitle = null; doUpsertContact(t); }
        }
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
            String label = "iromeet · " + t;
            // like Google Meet: with contacts permission we mirror the meeting name
            // and the iromeet logo into the iromeet contact, so the dialer shows the
            // contact photo (icon) + name next to the call-log entry. Without it we
            // put the label into the NUMBER column (Samsung shows that as the title)
            String number = label;
            if (checkSelfPermission("android.permission.READ_CONTACTS") == PackageManager.PERMISSION_GRANTED
                    && checkSelfPermission("android.permission.WRITE_CONTACTS") == PackageManager.PERMISSION_GRANTED) {
                try { doUpsertContact(t); } catch (Exception e) {}
                number = IR_NUMBER;
            } else {
                try { upsertContact(t); } catch (Exception e) {} // asks for permission, applies once granted
            }
            // try the telecom route first: if this device logs self-managed calls
            // (like it does for Google Meet), the entry shows the iromeet icon from
            // our PhoneAccount — exactly the Meet look. Our own direct row below is
            // the fallback; at meeting end we drop it if telecom already logged one
            logType = type;
            if (Build.VERSION.SDK_INT >= 26 && callHandle != null && CallService.outgoing == null) {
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
                // if the system logged this call itself (telecom row with our number
                // created after the meeting started), remove our own row so the user
                // does not see the same call twice
                if (CallLogger.hasOtherRow(MainActivity.this, IR_NUMBER, logStart - 60000, logId)) {
                    CallLogger.deleteRow(MainActivity.this, logId);
                }
            } else if (logTitle != null && logStart > 0) {
                String label = "iromeet · " + logTitle;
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
                // web-payment fallback INSIDE the app: load the Myket payment
                // page in the same WebView so the user never leaves iromeet
                try { web.loadUrl(url); } catch (Exception e) {
                    try { openExternal(url); } catch (Exception e2) {}
                }
            }});
        }

        @JavascriptInterface
        public void openExternal(final String url) {
            ui.post(new Runnable() { public void run() {
                // open the Myket payment page in the system browser (keeps the
                // user's Myket login session, safer than paying inside the WebView)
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
        public void buyPlan(final String sku) {
            // native Myket billing client SDK purchase flow
            ui.post(new Runnable() { public void run() { buyMyket(sku); }});
        }

        @JavascriptInterface
        public void consumePlan(final String token) {
            ui.post(new Runnable() { public void run() { consumePending(token); }});
        }

        @JavascriptInterface
        public void toast(String t) {
            ui.post(new Runnable() { public void run() {
                Toast.makeText(MainActivity.this, t, Toast.LENGTH_SHORT).show();
            }});
        }
    }
}
