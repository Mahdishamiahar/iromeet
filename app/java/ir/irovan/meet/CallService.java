package ir.irovan.meet;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.telecom.Connection;
import android.telecom.ConnectionRequest;
import android.telecom.ConnectionService;
import android.telecom.DisconnectCause;
import android.telecom.PhoneAccountHandle;
import android.telecom.TelecomManager;
import android.telecom.VideoProfile;

public class CallService extends ConnectionService {

    public static Connection active;    // incoming call
    public static Connection outgoing;  // own meeting recorded as an outgoing call
    public static String pendingUrl;
    public static String pendingName;
    static boolean incomingAnswered;

    // own meeting -> outgoing telecom call so it shows in the phone call log with its name
    @Override
    public Connection onCreateOutgoingConnection(PhoneAccountHandle h, ConnectionRequest req) {
        Uri addr = req.getAddress();
        final Connection c = new Connection() {
            @Override
            public void onDisconnect() { markEnded(DisconnectCause.LOCAL); }
            @Override
            public void onAbort() { markEnded(DisconnectCause.CANCELED); }
            @Override
            public void onReject() { markEnded(DisconnectCause.REJECTED); }
            @Override
            public void onAnswer(int v) { try { setActive(); } catch (Exception e) {} }
        };
        try {
            c.setAddress(addr != null ? addr : Uri.fromParts("tel", "iromeet", null), TelecomManager.PRESENTATION_ALLOWED);
            // show the meeting label next to the call-log entry (like Google Meet)
            try {
                String lbl = req.getExtras() != null ? req.getExtras().getString("ir_label") : null;
                if (lbl != null && lbl.length() > 0) c.setCallerDisplayName(lbl, TelecomManager.PRESENTATION_ALLOWED);
            } catch (Exception e2) {}
            c.setVideoState(VideoProfile.STATE_BIDIRECTIONAL);
            c.setDialing();
        } catch (Exception e) {}
        outgoing = c;
        // go ACTIVE once the meeting UI is really up
        new android.os.Handler(android.os.Looper.getMainLooper()).postDelayed(new Runnable() {
            public void run() {
                try { if (outgoing == c && c.getState() == Connection.STATE_DIALING) c.setActive(); } catch (Exception e) {}
            }
        }, 1200);
        return c;
    }

    @Override
    public Connection onCreateIncomingConnection(PhoneAccountHandle h, ConnectionRequest req) {
        Bundle ex = req.getExtras() != null ? req.getExtras().getBundle("ir_extras") : null;
        pendingName = ex != null ? ex.getString("ir_name") : null;
        pendingUrl = ex != null ? ex.getString("ir_url") : null;
        if (pendingName == null || pendingName.length() == 0) pendingName = "تماس ورودی";
        if (pendingUrl == null) pendingUrl = "";

        Connection c = new Connection() {
            @Override
            public void onAnswer(int video) { answerCall(); }
            @Override
            public void onReject() { markEnded(DisconnectCause.REJECTED); }
            @Override
            public void onDisconnect() { markEnded(DisconnectCause.LOCAL); }
            @Override
            public void onAbort() { markEnded(DisconnectCause.MISSED); }
            @Override
            public void onShowIncomingCallUi() {
                // system asks us to show the incoming call UI (self-managed calls show their own UI)
                IncomingCallActivity.ring(CallService.this, pendingName, pendingUrl);
            }
        };
        try {
            c.setAddress(req.getAddress() != null ? req.getAddress()
                    : Uri.fromParts("tel", pendingName, null), TelecomManager.PRESENTATION_ALLOWED);
            c.setCallerDisplayName(pendingName, TelecomManager.PRESENTATION_ALLOWED);
            c.setVideoState(VideoProfile.STATE_BIDIRECTIONAL);
            c.setRinging();
        } catch (Exception e) {}
        active = c;
        incomingAnswered = false;
        return c;
    }

    // user answered (from our activity or the native call screen)
    static void answerCall() {
        incomingAnswered = true;
        MainActivity.lastIncoming = true;
        try { if (active != null) active.setActive(); } catch (Exception e) {}
        try { IncomingCallActivity.dismissRinging(); } catch (Exception e) {}
        CallService s = CallService.instance;
        if (s == null) return;
        Intent i = new Intent(s, MainActivity.class)
                .putExtra(MainActivity.EXTRA_URL,
                        (pendingUrl == null || pendingUrl.length() == 0) ? MainActivity.URL_HOME : pendingUrl)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        s.startActivity(i);
    }

    // end the telecom call; a rejected/missed/timed-out incoming call is written
    // into the call log as a missed entry (the system will not log it for us)
    static void markEnded(int cause) {
        try {
            Connection c = active;
            if (c != null) {
                if (!incomingAnswered && (cause == DisconnectCause.MISSED
                        || cause == DisconnectCause.REJECTED
                        || cause == DisconnectCause.CANCELED)) {
                    android.content.Context ctx = instance != null ? instance : MainActivity.inst;
                    if (ctx != null && !CallLogger.hasOtherRow(ctx, MainActivity.IR_NUMBER,
                            System.currentTimeMillis() - 60000, -1)) {
                        // Persian digits -> not a real number, no call/SMS buttons (like Meet)
                        String label = CallLogger.toNonDialable(
                                (pendingName == null || pendingName.length() == 0) ? "تماس ورودی" : pendingName);
                        CallLogger.insert(ctx, label, label,
                                android.provider.CallLog.Calls.MISSED_TYPE,
                                System.currentTimeMillis(), 0);
                    }
                }
                c.setDisconnected(new DisconnectCause(cause));
                c.destroy();
            }
        } catch (Exception e) {}
        active = null;
        incomingAnswered = false;
        try {
            Connection c = outgoing;
            if (c != null) {
                c.setDisconnected(new DisconnectCause(cause));
                c.destroy();
            }
        } catch (Exception e) {}
        outgoing = null;
        try { IncomingCallActivity.dismissRinging(); } catch (Exception e) {}
    }

    static CallService instance;

    @Override
    public void onCreate() { super.onCreate(); instance = this; }
    @Override
    public void onDestroy() { if (instance == this) instance = null; super.onDestroy(); }
}
