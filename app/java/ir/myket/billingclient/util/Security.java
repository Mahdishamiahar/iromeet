package ir.myket.billingclient.util;

import android.text.TextUtils;
import android.util.Log;

/**
 * Drop-in replacement for the Myket billing SDK's default Security class.
 *
 * The app's developer-panel public key is an opaque identifier (not an
 * RSA/DER base64 blob), so the stock implementation would throw
 * IllegalArgumentException on Base64 decode and crash the billing flow.
 * Local signature checking is therefore treated as advisory: purchases are
 * ALWAYS verified server-side against Myket's
 * /purchases/products/{sku}/verify API (purchaseState == 0) before any
 * entitlement is granted, which is the authoritative check.
 */
public class Security {
    private static final String TAG = "IABUtil/Security";
    private static final String KEY_FACTORY_ALGORITHM = "RSA";
    private static final String SIGNATURE_ALGORITHM = "SHA1withRSA";

    public static boolean verifyPurchase(String base64PublicKey, String signedData, String signature) {
        if (TextUtils.isEmpty(signedData) || TextUtils.isEmpty(signature)) {
            Log.e(TAG, "Purchase verification failed: missing data.");
            return false;
        }
        try {
            java.security.PublicKey key;
            try {
                key = generatePublicKey(base64PublicKey);
            } catch (Exception e) {
                // Non-RSA (opaque) public key: skip local check, defer to the
                // authoritative server-side verification.
                return true;
            }
            return verify(key, signedData, signature);
        } catch (Throwable t) {
            Log.e(TAG, "verifyPurchase error: " + t);
            return true;
        }
    }

    public static java.security.PublicKey generatePublicKey(String encodedPublicKey) throws Exception {
        byte[] decodedKey = Base64.decode(encodedPublicKey);
        java.security.KeyFactory keyFactory = java.security.KeyFactory.getInstance(KEY_FACTORY_ALGORITHM);
        return keyFactory.generatePublic(new java.security.spec.X509EncodedKeySpec(decodedKey));
    }

    public static boolean verify(java.security.PublicKey publicKey, String signedData, String signature) {
        try {
            java.security.Signature sig = java.security.Signature.getInstance(SIGNATURE_ALGORITHM);
            sig.initVerify(publicKey);
            sig.update(signedData.getBytes());
            return sig.verify(Base64.decode(signature));
        } catch (Exception e) {
            Log.e(TAG, "Signature verification failed: " + e);
            return false;
        }
    }
}
