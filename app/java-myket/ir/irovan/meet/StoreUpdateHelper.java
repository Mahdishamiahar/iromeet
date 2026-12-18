package ir.irovan.meet;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;

/**
 * MYKET FLAVOR. Store-side support for the Myket release.
 *
 * Myket has no service-bind update-check SDK equivalent to Bazaar's
 * bazaarUpdater: the Myket client itself detects newer versions of installed
 * apps and offers the update there, so no update SDK ships inside the APK
 * (and it must NOT ship Bazaar's SDK either — both stores reject APKs that
 * carry the rival store's SDK, which is exactly why two flavors exist).
 *
 *  - onAppReady: nothing to do; Myket handles update discovery itself.
 *  - openStorePage: JS bridge target (AndroidIromeet.openStorePage) that opens
 *    this app's page inside the Myket client, falling back to myket.ir web
 *    page when Myket is absent.
 */
public class StoreUpdateHelper {

    public static void onAppReady(Activity a) {
        // Myket detects available updates on its own; nothing to check here.
    }

    public static void openStorePage(Activity a) {
        try {
            Intent i = new Intent(Intent.ACTION_VIEW,
                    Uri.parse("myket://application?id=" + a.getPackageName()));
            i.setPackage("ir.mservices.market"); // Myket client package
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            a.startActivity(i);
            return;
        } catch (Throwable t) {}
        // Myket not installed -> open the web page of the app on myket.ir
        try {
            a.startActivity(new Intent(Intent.ACTION_VIEW,
                    Uri.parse("https://myket.ir/app/" + a.getPackageName())));
        } catch (Throwable t) {}
    }
}
