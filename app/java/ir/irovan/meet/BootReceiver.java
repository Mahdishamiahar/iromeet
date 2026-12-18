package ir.irovan.meet;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * v3.18: rebooks the adaptive ad-poll alarms after a reboot / app update.
 * The 24/7 push service is gone (battery drain), so polling is the only
 * background delivery path — BOOT_COMPLETED lets us schedule the first alarm
 * even though the app itself is background.
 */
public class BootReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context ctx, Intent intent) {
        String a = intent == null || intent.getAction() == null ? "" : intent.getAction();
        boolean boot = Intent.ACTION_BOOT_COMPLETED.equals(a)
                || "android.intent.action.QUICKBOOT_POWERON".equals(a)
                || "android.intent.action.MY_PACKAGE_REPLACED".equals(a);
        if (!boot) return;
        LivePollReceiver.scheduleNext(ctx);
        LivePollReceiver.pollNow(ctx);
    }
}
