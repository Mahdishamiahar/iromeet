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

    @Override
    public int onStartCommand(Intent it, int flags, int id) {
        if (it != null && ACTION_STOP.equals(it.getAction())) {
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }
        String title = it != null ? it.getStringExtra("title") : null;
        if (title == null || title.length() == 0) title = "iromeet";

        PendingIntent pi = PendingIntent.getActivity(this, 10,
                new Intent(this, MainActivity.class),
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification n = MainActivity.nb(this, MainActivity.CH_MEETING)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle(title)
                .setContentText("جلسه در جریان است — برای بازگشت ضربه بزنید")
                .setOngoing(true)
                .setContentIntent(pi)
                .build();

        if (Build.VERSION.SDK_INT >= 30) {
            startForeground(11, n,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE |
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA);
        } else {
            startForeground(11, n);
        }
        return START_STICKY;
    }

    @Override
    public IBinder onBind(Intent i) { return null; }
}
