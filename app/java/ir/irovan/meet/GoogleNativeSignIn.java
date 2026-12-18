package ir.irovan.meet;

import android.app.Activity;

import androidx.credentials.CredentialManager;
import androidx.credentials.CustomCredential;
import androidx.credentials.CredentialManagerCallback;
import androidx.credentials.GetCredentialRequest;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.exceptions.GetCredentialException;

import com.google.android.libraries.identity.googleid.GetGoogleIdOption;
import com.google.android.libraries.identity.googleid.GoogleIdTokenCredential;

import org.json.JSONObject;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;

/**
 * Native "Sign in with Google" through the Android Credential Manager
 * (androidx.credentials 1.3.0 + googleid 1.1.1), following Google's SiWG
 * implementation guide.
 *
 * Flow:
 *   1. the web sign-in button navigates to /api/auth/google/start, which the
 *      WebViewClient intercepts and routes here
 *   2. GetGoogleIdOption (serverClientId = our WEB OAuth client id) opens the
 *      Google account picker inside the app — no browser hop, no WebView OAuth
 *   3. the resulting Google ID token is POSTed to the Worker
 *      (/api/auth/google/idtoken) which verifies it against Google's JWKS
 *      (RS256, iss, aud, exp, email_verified) and answers with the same 7-day
 *      session token the browser flow uses
 *   4. MainActivity.pendingToken is set; onPageFinished injects it into
 *      localStorage exactly like the browser deep-link path
 *
 * Any failure (no Google Play services, account picker cancelled, network
 * error) falls back to the proven system-browser OAuth flow, so sign-in never
 * breaks.
 */
public class GoogleNativeSignIn {

    // WEB OAuth client id — also the expected `aud` of the ID token server-side
    public static final String WEB_CLIENT_ID =
            "585968616857-bp9ahkm4cdr8i31s65f2jd2v04hm5h78.apps.googleusercontent.com";
    private static final String VERIFY_URL = "https://irovanai.cv/api/auth/google/idtoken";

    static boolean busy = false;

    /** Called from the WebViewClient when the site starts a Google sign-in. */
    public static void start(final MainActivity act, final String fallbackUrl) {
        if (busy) return; // a picker is already open — ignore double taps
        busy = true;
        try {
            CredentialManager cm = CredentialManager.create(act);
            GetGoogleIdOption opt = new GetGoogleIdOption.Builder()
                    .setServerClientId(WEB_CLIENT_ID)
                    // false -> always show the account picker (matches the
                    // browser flow's prompt=select_account behaviour)
                    .setFilterByAuthorizedAccounts(false)
                    .build();
            GetCredentialRequest req = new GetCredentialRequest.Builder()
                    .addCredentialOption(opt)
                    .build();
            cm.getCredentialAsync(act, req, null, Executors.newSingleThreadExecutor(),
                    new CredentialManagerCallback<GetCredentialResponse, GetCredentialException>() {
                        @Override public void onResult(GetCredentialResponse r) {
                            handleResult(act, r);
                        }
                        @Override public void onError(GetCredentialException e) {
                            busy = false;
                            fallback(act, fallbackUrl);
                        }
                    });
        } catch (Throwable t) {
            busy = false;
            fallback(act, fallbackUrl);
        }
    }

    private static void handleResult(final MainActivity act, GetCredentialResponse r) {
        try {
            androidx.credentials.Credential c = r.getCredential();
            if (!(c instanceof CustomCredential)) { busy = false; return; }
            CustomCredential cc = (CustomCredential) c;
            if (!GoogleIdTokenCredential.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL.equals(cc.getType())) {
                busy = false; return;
            }
            final GoogleIdTokenCredential gic = GoogleIdTokenCredential.createFrom(cc.getData());
            final String idToken = gic.getIdToken();
            if (idToken == null || idToken.isEmpty()) { busy = false; return; }
            // send the ID token to our Worker for verification + session
            new Thread(new Runnable() { public void run() {
                final String token = verifyOnServer(idToken);
                busy = false;
                if (token == null) return; // web page still shows sign-in; user can retry (browser fallback)
                act.ui.post(new Runnable() { public void run() {
                    try {
                        // same path as the browser deep-link return:
                        // onPageFinished writes the token into localStorage
                        act.pendingToken = token;
                        act.tokenInjected = false;
                        act.web.loadUrl(MainActivity.URL_HOME);
                    } catch (Exception e) {}
                }});
            }}).start();
        } catch (Throwable t) {
            busy = false;
        }
    }

    /** POST {credential} to the Worker; returns the session token or null. */
    private static String verifyOnServer(String idToken) {
        HttpURLConnection con = null;
        try {
            con = (HttpURLConnection) new URL(VERIFY_URL).openConnection();
            con.setRequestMethod("POST");
            con.setRequestProperty("Content-Type", "application/json");
            con.setConnectTimeout(15000);
            con.setReadTimeout(15000);
            con.setDoOutput(true);
            OutputStream os = con.getOutputStream();
            os.write(new JSONObject().put("credential", idToken).toString()
                    .getBytes(StandardCharsets.UTF_8));
            os.close();
            int code = con.getResponseCode();
            java.io.InputStream is = code >= 400 ? con.getErrorStream() : con.getInputStream();
            if (is == null) return null;
            StringBuilder sb = new StringBuilder();
            byte[] buf = new byte[4096];
            int n;
            while ((n = is.read(buf)) > 0) sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
            is.close();
            if (code != 200) return null;
            JSONObject j = new JSONObject(sb.toString());
            if (!j.optBoolean("ok") || j.optString("token").isEmpty()) return null;
            return j.getString("token");
        } catch (Throwable t) {
            return null;
        } finally {
            try { if (con != null) con.disconnect(); } catch (Throwable t) {}
        }
    }

    private static void fallback(final MainActivity act, String fallbackUrl) {
        try { act.openInBrowser(fallbackUrl); } catch (Throwable t) {}
    }
}
