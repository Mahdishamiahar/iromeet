package ir.irovan.meet;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

public class MeetingService extends Service {

    public static final String ACTION_STOP = "ir_iromeet_stop";
    public static final String ACTION_MIC = "ir_iromeet_mic"; // v3.36: mic state from the web bridge

    static long startAt;                 // meeting start (for the live duration)
    static boolean micOn = true;         // last mic state reported by the web layer
    static String title = "iromeet";

    @Override
    public int onStartCommand(Intent it, int flags, int id) {
        if (it != null && ACTION_STOP.equals(it.getAction())) {
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        if (it != null && ACTION_MIC.equals(it.getAction())) {
            // the web app toggled the mic — refresh the ongoing notification only
            micOn = it.getBooleanExtra("on", true);
            postNotification();
            return START_NOT_STICKY;
        }
        title = it != null ? it.getStringExtra("title") : null;
        if (title == null || title.length() == 0) title = "iromeet";
        startAt = it != null ? it.getLongExtra("start", System.currentTimeMillis()) : System.currentTimeMillis();
        micOn = true;
        postNotification();

        if (Build.VERSION.SDK_INT >= 30) {
            startForeground(11, buildNotification(),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE |
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA);
        } else {
            startForeground(11, buildNotification());
        }
        return START_STICKY;
    }

    // Ongoing "meeting in progress" notification: live duration (chronometer),
    // the current mic state and a tap target that returns to the meeting
    Notification buildNotification() {
        PendingIntent pi = PendingIntent.getActivity(this, 10,
                new Intent(this, MainActivity.class)
                        .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        return MainActivity.nb(this, MainActivity.CH_MEETING)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle(title)
                .setContentText(micOn
                        ? "میکروفن روشن — برای بازگشت به جلسه ضربه بزنید"
                        : "میکروفن خاموش — برای بازگشت به جلسه ضربه بزنید")
                .setUsesChronometer(true)   // live elapsed time next to the title
                .setWhen(startAt)
                .setOnlyAlertOnce(true)
                .setOngoing(true)
                .setContentIntent(pi)
                .build();
    }

    // Silent in-place update of the ongoing notification (mic toggle)
    void postNotification() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            nm.notify(11, buildNotification());
        } catch (Exception e) {}
    }

    @Override
    public IBinder onBind(Intent i) { return null; }
}
