package ir.irovan.meet;

import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.provider.CallLog;

// Writes meeting entries straight into the phone call log (Recents).
// Needed because the system only logs Telecom self-managed calls when the
// default dialer opts in (Samsung does not), so we insert the rows ourselves.
public class CallLogger {

    public static boolean available(Context c) {
        try {
            return c.checkSelfPermission("android.permission.WRITE_CALL_LOG") == PackageManager.PERMISSION_GRANTED;
        } catch (Exception e) { return false; }
    }

    // returns the _id of the inserted row, or -1 on failure (e.g. permission missing)
    public static long insert(Context c, String number, String name, int type, long date, long duration) {
        if (!available(c)) return -1;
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
    // (i.e. the system logged the call through telecom itself -> drop our own row)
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
