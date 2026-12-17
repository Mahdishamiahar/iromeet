package ir.irovan.meet;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.IOException;

/**
 * Minimal content provider for the WebView camera-capture upload flow
 * (the "take photo" avatar button on the site).
 *
 * Why not androidx.core's FileProvider: androidx.core is only dexed into the
 * Bazaar flavor; the Myket flavor would crash with ClassNotFound. This tiny
 * in-repo provider serves files from our own cacheDir/upload/, so the system
 * camera app can WRITE the captured photo there (via the granted
 * content:// URI) and the WebView can read it back afterwards.
 */
public class UploadProvider extends ContentProvider {

    public static final String AUTHORITY = "ir.irovan.meet.files";

    /** New cache file the camera app should write the photo into. */
    public static Uri newCaptureUri() {
        File dir = new File(MainActivity.inst.getCacheDir(), "upload");
        if (!dir.exists()) dir.mkdirs();
        File f = new File(dir, "capture-" + System.currentTimeMillis() + ".jpg");
        return Uri.parse("content://" + AUTHORITY + "/" + f.getName());
    }

    /** Cache file backing a content:// URI (path-traversal safe). */
    private File fileFor(Uri uri) {
        String name = uri.getLastPathSegment();
        if (name == null) return null;
        name = name.replace("/", "_").replace("\\", "_").replace("..", "_");
        return new File(new File(getContext().getCacheDir(), "upload"), name);
    }

    @Override public boolean onCreate() { return true; }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws java.io.FileNotFoundException {
        File f = fileFor(uri);
        if (f == null) throw new java.io.FileNotFoundException(uri.toString());
        if (mode != null && mode.contains("w") && !f.exists()) {
            try {
                f.getParentFile().mkdirs();
                f.createNewFile();
            } catch (IOException e) {
                throw new java.io.FileNotFoundException("cannot create " + f.getName());
            }
        }
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.parseMode(mode));
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String sel, String[] args, String sort) {
        // WebView calls this to learn the display name / size of the picked file
        String[] cols = (projection != null && projection.length > 0)
                ? projection
                : new String[] { OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE };
        File f = fileFor(uri);
        MatrixCursor c = new MatrixCursor(cols, 1);
        Object[] row = new Object[cols.length];
        for (int i = 0; i < cols.length; i++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[i])) row[i] = (f != null) ? f.getName() : "photo.jpg";
            else if (OpenableColumns.SIZE.equals(cols[i])) row[i] = (f != null && f.exists()) ? f.length() : 0L;
            else row[i] = null;
        }
        c.addRow(row);
        return c;
    }

    @Override public String getType(Uri uri) { return "image/jpeg"; }
    @Override public Uri insert(Uri uri, ContentValues v) { return null; }
    @Override public int delete(Uri uri, String s, String[] a) {
        File f = fileFor(uri);
        return (f != null && f.exists() && f.delete()) ? 1 : 0;
    }
    @Override public int update(Uri uri, ContentValues v, String s, String[] a) { return 0; }
}
