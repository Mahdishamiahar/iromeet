package ir.irovan.meet;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;

import com.farsitel.bazaar.updater.BazaarUpdater;
import com.farsitel.bazaar.updater.NewVersionState;
import com.farsitel.bazaar.updater.NewVersionStateResult;

/**
 * BAZAAR FLAVOR. Store-side update support for the Cafe Bazaar release:
 *  - onAppReady: asks Bazaar (through its UpdateCheckService, via the official
 *    bazaarUpdater SDK 1.2.0) whether a newer version exists. If Bazaar already
 *    downloaded it, the one-tap install flow is opened; otherwise the user gets
 *    a native dialog whose button opens the app page inside Bazaar.
 *  - openStorePage: JS bridge target (AndroidIromeet.openStorePage) that opens
 *    this app's Bazaar page, falling back to the web page when Bazaar is absent.
 *
 * The SDK's retrieveScope() falls back to GlobalScope because MainActivity is
 * a plain android.app.Activity (no androidx LifecycleOwner), which is fine here.
 * Nothing in this class may touch Myket; Bazaar rejects APKs shipping other
 * stores' SDKs, and the Myket flavor builds its own StoreUpdateHelper instead.
 */
public class StoreUpdateHelper {

    public static void onAppReady(final Activity a) {
        // give the WebView a moment to settle so the dialog never competes
        // with the splash/loading screen
        new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
            public void run() {
                try {
                    BazaarUpdater.getNewVersionState(a, result -> {
                        handleState(a, result);
                    });
                } catch (Throwable t) { /* never break the app over an update check */ }
            }
        }, 3000L);
    }

    private static void handleState(final Activity a, NewVersionStateResult result) {
        if (result == null) return;
        final int state;
        try { state = result.getState().ordinal(); } catch (Throwable t) { return; }
        try {
            if (state == NewVersionState.NEW_VERSION_DOWNLOADED.ordinal()) {
                // Bazaar holds the APK already — straight to the install dialog
                BazaarUpdater.installDownloadedUpdate(a);
            } else if (state == NewVersionState.NEW_VERSION_AVAILABLE.ordinal()) {
                showUpdateDialog(a);
            }
            // NO_NEW_VERSION / UNKNOWN / error: stay silent
        } catch (Throwable t) {}
    }

    private static void showUpdateDialog(final Activity a) {
        if (a.isFinishing() || a.isDestroyed()) return;
        try {
            new AlertDialog.Builder(a)
                    .setTitle("به‌روزرسانی iromeet")
                    .setMessage("نسخه جدیدتری از iromeet در کافه‌بازار منتشر شده است. الان به‌روزرسانی می‌کنید؟")
                    .setPositiveButton("به‌روزرسانی", (d, w) -> {
                        try { BazaarUpdater.updateApplication(a); } catch (Throwable t) { openStorePage(a); }
                    })
                    .setNegativeButton("بعداً", null)
                    .setCancelable(true)
                    .show();
        } catch (Throwable t) {}
    }

    public static void openStorePage(Activity a) {
        try {
            Intent i = new Intent(Intent.ACTION_VIEW,
                    Uri.parse("bazaar://details/modal?id=" + a.getPackageName()));
            i.setPackage("com.farsitel.bazaar");
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            a.startActivity(i);
            return;
        } catch (Throwable t) {}
        // Bazaar not installed -> open the web page of the app on cafebazaar.ir
        try {
            a.startActivity(new Intent(Intent.ACTION_VIEW,
                    Uri.parse("https://cafebazaar.ir/app/?id=" + a.getPackageName())));
        } catch (Throwable t) {}
    }
}
