package ir.irovan.meet;

import android.content.ContentProviderOperation;
import android.content.ContentValues;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.provider.ContactsContract;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;

// Mirrors each meeting into the phone's Contacts exactly the way Google Meet
// does it, so the DIALER can decorate the call-log entry:
//  - a contact named "iromeet · <meeting title>" whose PHONE NUMBER is the
//    (non-dialable) meeting label -> the dialer matches the call-log row to
//    this contact and shows the name + PHOTO (the iromeet LOGO) on the entry
//  - because the number is NOT a real phone number (it contains letters), the
//    dialer hides the call & SMS buttons on the entry (like Meet entries)
//  - same meeting title -> same contact is reused (no duplicates)
public class CallContacts {

    public static boolean canWrite(Context c) {
        try {
            return c.checkSelfPermission("android.permission.WRITE_CONTACTS") == PackageManager.PERMISSION_GRANTED
                && c.checkSelfPermission("android.permission.READ_CONTACTS") == PackageManager.PERMISSION_GRANTED;
        } catch (Exception e) { return false; }
    }

    // create or refresh the contact for this meeting label; safe to call often
    public static void mirror(Context c, String label) {
        if (c == null || label == null || label.length() == 0 || !canWrite(c)) return;
        try {
            byte[] photo = logoBytes(c);
            long rawId = findRawContact(c, label);
            upsertContact(c, rawId, label, label, photo);
        } catch (Exception e) {}
    }

    // v3.37: the ACTIVE-MEETING chip contact. Samsung's in-call chip and call
    // notification resolve the telecom ADDRESS (tel:IR_NUMBER) against the
    // user's Contacts. Keeping a contact whose NUMBER = IR_NUMBER and whose
    // NAME/PHOTO = current meeting name + app logo makes One UI show the
    // meeting name and the iromeet icon instead of a raw number with the
    // stock green handset — i.e. the active meeting no longer looks like a
    // normal SIM call. Refreshed right before every outgoing/incoming telecom
    // call so the chip always carries the CURRENT meeting or caller name.
    public static void mirrorChip(Context c, String label) {
        if (c == null || label == null || label.length() == 0 || !canWrite(c)) return;
        try {
            String number = MainActivity.IR_NUMBER;
            if (number == null || number.length() == 0) return;
            byte[] photo = logoBytes(c);
            long rawId = findRawContact(c, number);
            upsertContact(c, rawId, label, number, photo);
        } catch (Exception e) {}
    }

    // shared create-or-update: refreshes name + number + photo on one raw contact
    // (applyBatch throws checked RemoteException/OperationApplicationException;
    // callers wrap the call in try/catch)
    private static void upsertContact(Context c, long rawId, String name, String number, byte[] photo) throws Exception {
        ArrayList<ContentProviderOperation> ops = new ArrayList<ContentProviderOperation>();
        if (rawId <= 0) {
            // fresh local contact (no account = saved on the device)
            ops.add(ContentProviderOperation.newInsert(ContactsContract.RawContacts.CONTENT_URI)
                    .withValue(ContactsContract.RawContacts.ACCOUNT_TYPE, null)
                    .withValue(ContactsContract.RawContacts.ACCOUNT_NAME, null).build());
            ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                    .withValue(ContactsContract.Data.MIMETYPE,
                            ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, name).build());
            ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                    .withValue(ContactsContract.Data.MIMETYPE,
                            ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.Phone.NUMBER, number)
                    .withValue(ContactsContract.CommonDataKinds.Phone.TYPE,
                            ContactsContract.CommonDataKinds.Phone.TYPE_CUSTOM)
                    .withValue(ContactsContract.CommonDataKinds.Phone.LABEL, "iromeet")
                    .withValue(ContactsContract.CommonDataKinds.Phone.IS_PRIMARY, 1).build());
            ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                    .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                    .withValue(ContactsContract.Data.MIMETYPE,
                            ContactsContract.CommonDataKinds.Photo.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.Photo.PHOTO, photo).build());
        } else {
            // existing contact for the same number: refresh name (+ number) + photo
            ops.add(ContentProviderOperation.newUpdate(ContactsContract.Data.CONTENT_URI)
                    .withSelection(ContactsContract.Data.RAW_CONTACT_ID + "=? AND "
                            + ContactsContract.Data.MIMETYPE + "=?",
                            new String[]{ String.valueOf(rawId),
                                    ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE })
                    .withValue(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, name).build());
            ops.add(ContentProviderOperation.newUpdate(ContactsContract.Data.CONTENT_URI)
                    .withSelection(ContactsContract.Data.RAW_CONTACT_ID + "=? AND "
                            + ContactsContract.Data.MIMETYPE + "=?",
                            new String[]{ String.valueOf(rawId),
                                    ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE })
                    .withValue(ContactsContract.CommonDataKinds.Phone.NUMBER, number).build());
            // remove any old photo, then write the current logo
            ops.add(ContentProviderOperation.newDelete(ContactsContract.Data.CONTENT_URI)
                    .withSelection(ContactsContract.Data.RAW_CONTACT_ID + "=? AND "
                            + ContactsContract.Data.MIMETYPE + "=?",
                            new String[]{ String.valueOf(rawId),
                                    ContactsContract.CommonDataKinds.Photo.CONTENT_ITEM_TYPE }).build());
            ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                    .withValue(ContactsContract.Data.RAW_CONTACT_ID, rawId)
                    .withValue(ContactsContract.Data.MIMETYPE,
                            ContactsContract.CommonDataKinds.Photo.CONTENT_ITEM_TYPE)
                    .withValue(ContactsContract.CommonDataKinds.Photo.PHOTO, photo).build());
        }
        c.getContentResolver().applyBatch(ContactsContract.AUTHORITY, ops);
    }

    // raw contact id whose Phone.NUMBER equals the label, or -1
    static long findRawContact(Context c, String label) {
        Cursor cur = null;
        try {
            cur = c.getContentResolver().query(
                    ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                    new String[]{ ContactsContract.CommonDataKinds.Phone.RAW_CONTACT_ID },
                    ContactsContract.CommonDataKinds.Phone.NUMBER + "=?",
                    new String[]{ label }, null);
            if (cur != null && cur.moveToFirst()) return cur.getLong(0);
        } catch (Exception e) {
        } finally { if (cur != null) try { cur.close(); } catch (Exception e) {} }
        return -1;
    }

    // the iromeet launcher logo as a compressed JPEG blob (256x256)
    static byte[] logoBytes(Context c) {
        try {
            Bitmap src = BitmapFactory.decodeResource(c.getResources(), R.mipmap.ic_launcher);
            Bitmap b = Bitmap.createBitmap(256, 256, Bitmap.Config.ARGB_8888);
            Canvas cv = new Canvas(b);
            cv.drawBitmap(src == null ? b : scale(src, 256), 0, 0, null);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            b.compress(Bitmap.CompressFormat.JPEG, 90, out);
            return out.toByteArray();
        } catch (Exception e) {
            try {
                // last resort: a 1x1 transparent blob so the insert still works
                Bitmap b = Bitmap.createBitmap(1, 1, Bitmap.Config.ARGB_8888);
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                b.compress(Bitmap.CompressFormat.JPEG, 90, out);
                return out.toByteArray();
            } catch (Exception e2) { return new byte[0]; }
        }
    }

    static Bitmap scale(Bitmap src, int size) {
        int w = src.getWidth(), h = src.getHeight();
        if (w == h) return src;
        int d = Math.max(w, h);
        Bitmap out = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888);
        Canvas cv = new Canvas(out);
        cv.drawBitmap(src, (size - w) / 2f, (size - h) / 2f, null);
        return out;
    }
}
