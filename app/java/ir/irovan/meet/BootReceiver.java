package ir.irovan.meet;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Restarts the instant-ad push service after a reboot, so the hub WebSocket
 * (and the 5-minute offline poll) survive a phone restart without the user
 * having to open the app first. BOOT_COMPLETED is an exemption that lets an
 * app start a foreground service from the background.
 */
public class BootReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(Context ctx, Intent intent) {
        String a = intent == null || intent.getAction() == null ? "" : intent.getAction();
        boolean boot = Intent.ACTION_BOOT_COMPLETED.equals(a)
                || "android.intent.action.QUICKBOOT_POWERON".equals(a)
                || "android.intent.action.MY_PACKAGE_REPLACED".equals(a);
        if (!boot) return;
        try {
            if (android.os.Build.VERSION.SDK_INT >= 26)
                ctx.startForegroundService(new Intent(ctx, AdPushService.class));
            else
                ctx.startService(new Intent(ctx, AdPushService.class));
        } catch (Exception e) { // some OEMs still block background starts — poll fallback covers it
            try { ctx.startService(new Intent(ctx, AdPushService.class)); } catch (Exception e2) {}
        }
        LivePollReceiver.scheduleNext(ctx);
    }
}
