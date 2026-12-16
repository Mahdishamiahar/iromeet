package ir.irovan.meet;

import android.content.ComponentName;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.provider.CallLog;

// Writes meeting entries straight into the phone call log (Recents),
// exactly the way Google Meet does it:
//  - the row carries OUR PhoneAccount (component + id) so the dialer renders
//    the iromeet app icon and the "iromeet video call" subtitle on the entry
//  - the NUMBER column is the meeting name with its digits converted to
//    Persian digits, so it is NOT a dialable/SMS-able number — the dialer
//    then hides the call & message buttons (like Meet entries) and shows
//    only the overflow menu
public class CallLogger {

    public static boolean available(Context c) {
        try {
            return c.checkSelfPermission("android.permission.WRITE_CALL_LOG") == PackageManager.PERMISSION_GRANTED;
        } catch (Exception e) { return false; }
    }

    // '0'..'9' -> '۰'..'۹' : visually identical for Persian users but NOT a
    // phone number, so the dialer offers no call/SMS actions on the entry
    public static String toNonDialable(String s) {
        if (s == null) return s;
        StringBuilder b = new StringBuilder(s.length());
        for (char ch : s.toCharArray()) {
            if (ch >= '0' && ch <= '9') b.append((char) ('\u06F0' + (ch - '0')));
            else b.append(ch);
        }
        return b.toString();
    }

    // returns the _id of the inserted row, or -1 on failure (e.g. permission missing)
    public static long insert(Context c, String number, String name, int type, long date, long duration) {
        if (!available(c)) return -1;
        long id = insertRow(c, number, name, type, date, duration, true);
        if (id <= 0) id = insertRow(c, number, name, type, date, duration, false); // fallback without account columns
        return id;
    }

    private static long insertRow(Context c, String number, String name, int type, long date, long duration, boolean withAccount) {
        try {
            ContentValues cv = new ContentValues();
            cv.put(CallLog.Calls.NUMBER, number);
            cv.put(CallLog.Calls.CACHED_NAME, name);
            cv.put(CallLog.Calls.NUMBER_PRESENTATION, CallLog.Calls.PRESENTATION_ALLOWED);
            cv.put(CallLog.Calls.TYPE, type);
            cv.put(CallLog.Calls.DATE, date);
            cv.put(CallLog.Calls.DURATION, duration);
            try { cv.put(CallLog.Calls.NEW, 1); } catch (Exception e) {}
            // render as a video call (like Google Meet entries); ignored on some builds
            try { cv.put(CallLog.Calls.FEATURES, CallLog.Calls.FEATURES_VIDEO); } catch (Exception e) {}
            if (withAccount) {
                // attach OUR PhoneAccount -> dialer shows the iromeet app icon
                // and the account label ("iromeet video call") on this entry,
                // exactly how Google Meet entries render their logo + subtitle
                try {
                    cv.put(CallLog.Calls.PHONE_ACCOUNT_COMPONENT_NAME,
                            new ComponentName(c, CallService.class).flattenToString());
                    cv.put(CallLog.Calls.PHONE_ACCOUNT_ID, "iromeet");
                } catch (Exception e) {}
            }
            Uri u = c.getContentResolver().insert(CallLog.Calls.CONTENT_URI, cv);
            return u != null ? Long.parseLong(u.getLastPathSegment()) : -1;
        } catch (Exception e) { return -1; }
    }

    public static void updateDuration(Context c, long id, long duration) {
        if (id <= 0 || !available(c)) return;
        try {
            ContentValues cv = new ContentValues();
            cv.put(CallLog.Calls.DURATION, duration);
            c.getContentResolver().update(CallLog.Calls.CONTENT_URI, cv,
                    CallLog.Calls._ID + "=?", new String[]{ String.valueOf(id) });
        } catch (Exception e) {}
    }

    public static boolean canRead(Context c) {
        try {
            return c.checkSelfPermission("android.permission.READ_CALL_LOG") == PackageManager.PERMISSION_GRANTED;
        } catch (Exception e) { return false; }
    }

    // true if another call-log row with this number exists since the given time
    // (i.e. the system logged the call through telecom itself)
    public static boolean hasOtherRow(Context c, String number, long sinceMs, long excludeId) {
        if (!canRead(c)) return false;
        try {
            android.database.Cursor cur = c.getContentResolver().query(CallLog.Calls.CONTENT_URI,
                    new String[]{ CallLog.Calls._ID },
                    CallLog.Calls.NUMBER + "=? AND " + CallLog.Calls.DATE + ">=? AND " + CallLog.Calls._ID + "<>?",
                    new String[]{ number, String.valueOf(sinceMs), String.valueOf(excludeId) }, null);
            boolean found = cur != null && cur.moveToFirst();
            if (cur != null) cur.close();
            return found;
        } catch (Exception e) { return false; }
    }

    public static void deleteRow(Context c, long id) {
        if (id <= 0 || !available(c)) return;
        try {
            c.getContentResolver().delete(CallLog.Calls.CONTENT_URI,
                    CallLog.Calls._ID + "=?", new String[]{ String.valueOf(id) });
        } catch (Exception e) {}
    }

    // delete the rows the SYSTEM logged itself for this meeting (telecom rows
    // only carry the PhoneAccount label "iromeet" in Recents), keep our own row
    // which has the meeting name. excludeId = our row (never deleted).
    public static void deleteOtherRows(Context c, String number, long sinceMs, long excludeId) {
        if (!available(c)) return;
        try {
            c.getContentResolver().delete(CallLog.Calls.CONTENT_URI,
                    CallLog.Calls._ID + "<>? AND " + CallLog.Calls.NUMBER + " IN (?, ?) AND " + CallLog.Calls.DATE + ">=?",
                    new String[]{ String.valueOf(excludeId), number, "iromeet", String.valueOf(sinceMs) });
        } catch (Exception e) {}
    }
}
