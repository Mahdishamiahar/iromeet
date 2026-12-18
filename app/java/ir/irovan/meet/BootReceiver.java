package ir.irovan.meet;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * v3.30: restarts BOTH background delivery paths after a reboot / app update:
 *  1. AdPushService — the 24/7 foreground WebSocket that delivers panel ads
 *     in ~1 second (restored in v3.30 after the adaptive poll proved too
 *     slow; BOOT_COMPLETED is an exemption that lets an app start a
 *     foreground service from the background).
 *  2. LivePollReceiver — the adaptive poll stays as the Doze / net-off
 *     safety net and pulls anything the socket missed.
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
        LivePollReceiver.pollNow(ctx);
    }
}
