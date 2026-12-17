package ir.irovan.meet;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.graphics.Bitmap;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.util.DisplayMetrics;
import android.view.WindowManager;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;

/**
 * v3.15: native screen sharing for the APK.
 *
 * Android WebView does not implement navigator.mediaDevices.getDisplayMedia,
 * so the site's share-screen button can never work inside the app. This
 * service bridges the gap:
 *   1. the user grants the system MediaProjection consent dialog
 *      (launched by MainActivity's bridge startScreenShare())
 *   2. this foreground service (type mediaProjection) mirrors the screen
 *      into an ImageReader at up to 1280px
 *   3. a tiny loopback HTTP server (127.0.0.1, ephemeral port) serves the
 *      latest frame as /frame.jpg  (CORS: *, no-store)
 *   4. the web app polls that URL into a <canvas> and uses
 *      canvas.captureStream() as the outgoing WebRTC video track — the
 *      meeting pipeline (replaceTrack) stays exactly the same as desktop
 *
 * The loopback server is loopback-only and never leaves the device.
 */
public class ScreenShareService extends Service {

    static volatile int port = 0;      // loopback server port, 0 = not running
    static volatile boolean running = false;

    MediaProjection projection;
    VirtualDisplay display;
    ImageReader reader;
    ServerSocket server;
    HandlerThread frameThread;
    Handler frameHandler;

    Bitmap latest;              // newest mirrored frame (owned by the UI-less frame handler)
    final Object latestLock = new Object();
    static final String CH = "ir_share";

    @Override
    public IBinder onBind(Intent i) { return null; }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && "stop".equals(intent.getAction())) { stopSharing(); return START_NOT_STICKY; }
        if (running) return START_STICKY;

        Notification n = buildNotification();
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(56, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION);
        } else {
            startForeground(56, n);
        }

        MediaProjectionManager mpm = (MediaProjectionManager) getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        try {
            projection = mpm.getMediaProjection(MainActivity.projResultCode, MainActivity.projData);
        } catch (Exception e) {
            stopSharing();
            return START_NOT_STICKY;
        }
        if (projection == null) { stopSharing(); return START_NOT_STICKY; }

        projection.registerCallback(new MediaProjection.Callback() {
            @Override public void onStop() { stopSharing(); }
        }, new Handler(getMainLooper()));

        frameThread = new HandlerThread("ir-screen-share");
        frameThread.start();
        frameHandler = new Handler(frameThread.getLooper());

        // mirror size: cap the longer side at 1280, keep the aspect ratio
        DisplayMetrics dm = getResources().getDisplayMetrics();
        int w = dm.widthPixels, h = dm.heightPixels;
        float scale = Math.min(1f, 1280f / Math.max(w, h));
        w = Math.max(2, Math.round(w * scale) / 2 * 2);
        h = Math.max(2, Math.round(h * scale) / 2 * 2);

        startLoopbackServer();

        try {
            reader = ImageReader.newInstance(w, h, android.graphics.PixelFormat.RGBA_8888, 4);
            reader.setOnImageAvailableListener(new ImageReader.OnImageAvailableListener() {
                @Override public void onImageAvailable(ImageReader r) {
                    Image img = null;
                    try {
                        img = r.acquireLatestImage();
                        if (img == null) return;
                        copyToBitmap(img);
                    } catch (Exception e) {
                    } finally {
                        if (img != null) try { img.close(); } catch (Exception e) {}
                    }
                }
            }, frameHandler);

            display = projection.createVirtualDisplay("irovan-share",
                    w, h, Math.round(dm.densityDpi * scale),
                    DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                    reader.getSurface(), null, frameHandler);
            running = true;
        } catch (Exception e) {
            stopSharing();
        }
        return START_STICKY;
    }

    /** Copy an RGBA_8888 image into the latest bitmap (handles row padding). */
    void copyToBitmap(Image img) {
        Image.Plane p = img.getPlanes()[0];
        int w = img.getWidth(), h = img.getHeight();
        ByteBuffer buf = p.getBuffer();
        buf.rewind();
        int rowStride = p.getRowStride();
        Bitmap b;
        if (rowStride == w * 4) {
            b = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
            b.copyPixelsFromBuffer(buf);
        } else {
            byte[] packed = new byte[w * h * 4];
            byte[] row = new byte[w * 4];
            for (int y = 0; y < h; y++) {
                buf.position(y * rowStride);
                buf.get(row);
                System.arraycopy(row, 0, packed, y * w * 4, w * 4);
            }
            b = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
            b.copyPixelsFromBuffer(ByteBuffer.wrap(packed));
        }
        synchronized (latestLock) {
            if (latest != null && !latest.isRecycled()) latest.recycle();
            latest = b;
        }
    }

    byte[] encodeLatest() {
        synchronized (latestLock) {
            if (latest == null || latest.isRecycled()) return null;
            ByteArrayOutputStream out = new ByteArrayOutputStream(96 * 1024);
            latest.compress(Bitmap.CompressFormat.JPEG, 55, out);
            return out.toByteArray();
        }
    }

    /** Minimal HTTP server on 127.0.0.1 serving the latest frame. */
    void startLoopbackServer() {
        Thread t = new Thread(new Runnable() { public void run() {
            try {
                server = new ServerSocket(0, 64, InetAddress.getByName("127.0.0.1"));
                server.setReuseAddress(true);
                port = server.getLocalPort();
                while (!server.isClosed()) {
                    final Socket s;
                    try { s = server.accept(); } catch (Exception e) { break; }
                    new Thread(new Runnable() { public void run() { serve(s); } }).start();
                }
            } catch (Exception e) {
                port = 0;
            }
        }}, "ir-share-server");
        t.setDaemon(true);
        t.start();
    }

    void serve(Socket s) {
        try {
            s.setSoTimeout(4000);
            InputStream in = s.getInputStream();
            OutputStream out = s.getOutputStream();
            // read and discard the request head
            StringBuilder head = new StringBuilder();
            int c, last = -1;
            while ((c = in.read()) != -1) {
                head.append((char) c);
                if (last == '\r' && c == '\n' && head.length() >= 4
                        && head.substring(head.length() - 4).equals("\r\n\r\n")) break;
                last = c;
                if (head.length() > 8192) break;
            }
            String req = head.toString();
            if (req.startsWith("GET /status")) {
                write(out, 200, "application/json", "{\"running\":true}".getBytes());
            } else if (req.startsWith("GET /frame.jpg")) {
                byte[] jpg = encodeLatest();
                if (jpg == null) { write(out, 503, "text/plain", "no frame".getBytes()); }
                else write(out, 200, "image/jpeg", jpg);
            } else {
                write(out, 404, "text/plain", "not found".getBytes());
            }
            out.flush();
            s.close();
        } catch (SocketTimeoutException e) {
            try { s.close(); } catch (Exception e2) {}
        } catch (Exception e) {
            try { s.close(); } catch (Exception e2) {}
        }
    }

    void write(OutputStream out, int status, String ct, byte[] body) throws IOException {
        String h = "HTTP/1.1 " + status + " OK\r\n"
                + "Content-Type: " + ct + "\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Access-Control-Allow-Origin: *\r\n"
                + "Cache-Control: no-store, no-cache\r\n"
                + "Connection: close\r\n\r\n";
        out.write(h.getBytes());
        out.write(body);
    }

    Notification buildNotification() {
        NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
        NotificationChannel ch = new NotificationChannel(CH, "اشتراک صفحه",
                NotificationManager.IMPORTANCE_LOW);
        ch.setShowBadge(false);
        try { nm.createNotificationChannel(ch); } catch (Exception e) {}
        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(this, CH)
                : new Notification.Builder(this);
        return b.setContentTitle("اشتراک صفحه فعال است")
                .setContentText("صفحه شما در جلسه نمایش داده می‌شود")
                .setSmallIcon(R.mipmap.ic_launcher)
                .setOngoing(true)
                .build();
    }

    void stopSharing() {
        running = false;
        try { if (display != null) display.release(); } catch (Exception e) {}
        display = null;
        try { if (reader != null) reader.close(); } catch (Exception e) {}
        reader = null;
        try { if (projection != null) projection.stop(); } catch (Exception e) {}
        projection = null;
        try { if (server != null && !server.isClosed()) server.close(); } catch (Exception e) {}
        server = null;
        port = 0;
        synchronized (latestLock) {
            if (latest != null) latest.recycle();
            latest = null;
        }
        try { if (frameThread != null) frameThread.quitSafely(); } catch (Exception e) {}
        frameThread = null;
        try { stopForeground(true); } catch (Exception e) {}
        try { stopSelf(); } catch (Exception e) {}
        MainActivity.notifyScreenStopped();
    }

    @Override
    public void onDestroy() {
        if (running || projection != null) stopSharing();
        super.onDestroy();
    }
}
