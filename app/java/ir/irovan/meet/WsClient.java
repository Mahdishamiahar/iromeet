package ir.irovan.meet;

import android.util.Base64;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Minimal RFC 6455 WebSocket client — no external libraries (the APK is built
 * without Gradle, so we hand-roll the protocol over an SSLSocket).
 *
 * Supports what the iromeet hub (Cloudflare WebSocket + Durable Object) needs:
 *   - TLS + HTTP/1.1 Upgrade handshake
 *   - client frames MUST be masked (RFC 6455 requirement)
 *   - fragmented messages, ping -> automatic pong, close
 *   - client-side ping every 25 s (keeps NAT/keepalive alive and lets us
 *     detect a dead connection via the read timeout)
 *
 * Usage (blocking):  new WsClient(url, listener).run();  — run() returns after
 * the socket is closed; the caller then reconnects with backoff.
 */
public class WsClient {

    public interface Listener {
        /** Called on the socket thread for every text message. */
        void onMessage(String text);
        /** Called once when the socket is (or becomes) closed. */
        void onClosed();
    }

    private final String host, path;
    private final int port;
    private final boolean tls;
    private final Listener listener;

    private volatile java.net.Socket sock;
    private volatile boolean open = false;
    private OutputStream out;
    private final Object writeLock = new Object();
    private Thread pinger;

    /** @param wsUrl "wss://host[:port]/path?query"  (plain ws:// is rejected) */
    public WsClient(String wsUrl, Listener listener) {
        String rest = wsUrl;
        boolean tlsIn = true;
        if (rest.startsWith("wss://")) { rest = rest.substring(6); }
        else if (rest.startsWith("https://")) { rest = rest.substring(8); }
        else if (rest.startsWith("ws://")) { rest = rest.substring(5); tlsIn = false; }
        else if (rest.startsWith("http://")) { rest = rest.substring(7); tlsIn = false; }
        int slash = rest.indexOf('/');
        String hp = slash < 0 ? rest : rest.substring(0, slash);
        String p = slash < 0 ? "/" : rest.substring(slash);
        if (hp.contains("@")) hp = hp.substring(hp.indexOf('@') + 1); // strip creds
        String h = hp;
        int pt = tlsIn ? 443 : 80;
        int colon = hp.indexOf(':');
        if (colon >= 0) {
            h = hp.substring(0, colon);
            try { pt = Integer.parseInt(hp.substring(colon + 1)); } catch (Exception e) {}
        }
        this.host = h; this.port = pt; this.path = p; this.tls = tlsIn;
        this.listener = listener;
    }

    public boolean isOpen() { return open; }

    /** Politely ask the socket to shut down (from another thread). */
    public void close() {
        open = false;
        try { if (sock != null) sock.close(); } catch (Exception e) {}
    }

    /** Blocking: handshake, serve the socket until closed. */
    public void run() {
        java.net.Socket raw = null;
        try {
            if (tls) {
                SSLSocket s = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                        .createSocket(host, port);
                s.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
                s.startHandshake();
                raw = s;
            } else {
                // plain ws:// — only used for local tests; the production hub is
                // always wss:// (https)
                raw = new java.net.Socket(host, port);
            }
            sock = raw;
            raw.setSoTimeout(15000);

            InputStream in = raw.getInputStream();
            out = raw.getOutputStream();

            // ---- HTTP/1.1 upgrade ----
            byte[] keyBytes = new byte[16];
            new SecureRandom().nextBytes(keyBytes);
            String key = Base64.encodeToString(keyBytes, Base64.NO_WRAP);
            String req =
                "GET " + path + " HTTP/1.1\r\n" +
                "Host: " + host + (port != 443 && port != 80 ? ":" + port : "") + "\r\n" +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                "Sec-WebSocket-Key: " + key + "\r\n" +
                "Sec-WebSocket-Version: 13\r\n" +
                "Origin: https://irovanai.cv\r\n" +
                "User-Agent: iromeet-android\r\n\r\n";
            out.write(req.getBytes("UTF-8"));
            out.flush();

            // ---- read the 101 response (headers end at CRLFCRLF) ----
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            int state = 0;
            while (state < 4) {
                int b = in.read();
                if (b < 0) throw new java.io.IOException("handshake EOF");
                head.write(b);
                if ((b == '\r' && (state == 0 || state == 2))) state++;
                else if (b == '\n' && (state == 1 || state == 3)) state++;
                else state = 0;
            }
            String hs = head.toString("UTF-8");
            if (!hs.startsWith("HTTP/1.1 101") && !hs.startsWith("HTTP/1.0 101")) {
                throw new java.io.IOException("handshake rejected: " +
                        (hs.length() > 60 ? hs.substring(0, 60) : hs));
            }

            sock.setSoTimeout(45000); // idle watchdog (pings keep it fed)
            open = true;

            // ---- keepalive pinger ----
            pinger = new Thread(new Runnable() { public void run() {
                while (open) {
                    try { Thread.sleep(25000); } catch (InterruptedException e) { return; }
                    if (!open) return;
                    try { sendFrame(0x9, "ir".getBytes("UTF-8")); } // ping
                    catch (Exception e) { try { closeSocket(); } catch (Exception e2) {} return; }
                }
            }}, "ws-ping");
            pinger.start();

            // ---- read loop ----
            StringBuilder msg = new StringBuilder();
            boolean fragmenting = false;
            while (open) {
                int b0 = in.read();
                if (b0 < 0) break;
                boolean fin = (b0 & 0x80) != 0;
                int op = b0 & 0x0f;
                int b1 = in.read();
                if (b1 < 0) break;
                long len = b1 & 0x7f;
                if (len == 126) {
                    len = ((in.read() & 0xff) << 8) | (in.read() & 0xff);
                } else if (len == 127) {
                    len = 0;
                    for (int i = 0; i < 8; i++) len = (len << 8) | (in.read() & 0xff);
                }
                byte[] payload = new byte[(int) Math.min(len, 4 * 1024 * 1024)];
                int off = 0;
                while (off < payload.length) {
                    int n = in.read(payload, off, payload.length - off);
                    if (n < 0) throw new java.io.IOException("EOF in frame");
                    off += n;
                }

                switch (op) {
                    case 0x1: case 0x2: case 0x0: // text / binary / continuation
                    {
                        String part = new String(payload, "UTF-8");
                        if (op == 0x0) { // continuation
                            if (!fragmenting) continue;
                            msg.append(part);
                            if (fin) {
                                fragmenting = false;
                                String done = msg.toString();
                                msg.setLength(0);
                                if (listener != null) try { listener.onMessage(done); } catch (Exception e) {}
                            }
                        } else if (fin) { // single-frame text
                            if (listener != null && op == 0x1) try { listener.onMessage(part); } catch (Exception e) {}
                        } else { // start of a fragmented message
                            fragmenting = true;
                            msg.setLength(0);
                            msg.append(part);
                        }
                        break;
                    }
                    case 0x8: // close
                        try { sendFrame(0x8, payload.length <= 2 ? payload : new byte[0]); } catch (Exception e) {}
                        open = false;
                        break;
                    case 0x9: // ping -> pong
                        try { sendFrame(0xA, payload); } catch (Exception e) { open = false; }
                        break;
                    case 0xA: // pong
                    default:  // anything else we ignore
                        break;
                }
            }
        } catch (java.io.InterruptedIOException e) {
            // read timeout -> the connection is dead
        } catch (Exception e) {
            // connect / handshake / IO failure -> caller reconnects with backoff
        } finally {
            open = false;
            if (pinger != null) pinger.interrupt();
            closeSocket();
            if (listener != null) try { listener.onClosed(); } catch (Exception e) {}
        }
    }

    /** Send a masked client frame. */
    private void sendFrame(int op, byte[] payload) throws Exception {
        if (out == null) throw new java.io.IOException("not connected");
        synchronized (writeLock) {
            ByteArrayOutputStream h = new ByteArrayOutputStream();
            h.write(0x80 | op); // FIN + opcode
            int n = payload.length;
            if (n < 126) {
                h.write(0x80 | n);
            } else if (n < 65536) {
                h.write(0x80 | 126);
                h.write((n >> 8) & 0xff); h.write(n & 0xff);
            } else {
                h.write(0x80 | 127);
                for (int i = 7; i >= 0; i--) h.write((int) (((long) n >> (8 * i)) & 0xff));
            }
            byte[] mask = new byte[4];
            new SecureRandom().nextBytes(mask);
            h.write(mask);
            byte[] masked = new byte[n];
            for (int i = 0; i < n; i++) masked[i] = (byte) (payload[i] ^ mask[i & 3]);
            out.write(h.toByteArray());
            out.write(masked);
            out.flush();
        }
    }

    private void closeSocket() {
        try { if (sock != null) sock.close(); } catch (Exception e) {}
        sock = null;
        out = null;
    }
}
